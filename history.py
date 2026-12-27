"""Bounded observation history. No endpoint names, configuration URIs or credentials."""
import collections
import datetime as dt
import re

MAX_RECORDS = 1000
MAX_AGE_DAYS = 7
MAX_SAMPLES = 6
MAX_RUNS = 16
SCOPES = ('github_actions', 'local')
ID_RE = re.compile(r'^[0-9a-f]{24}$')
VALID_RESULTS = frozenset({
    'passed', 'invalid_or_unsupported_config', 'endpoint_dns_failed',
    'endpoint_not_public', 'core_start', 'https_proxy_dns', 'https_target_dns',
    'https_connect_failed', 'https_http_error', 'https_timeout', 'https_tls_error',
    'https_certificate_error', 'https_proxy_handshake', 'https_request_failed',
    'https_response_invalid', 'https_unstable', 'exit_disagreement',
    'region_excluded', 'local_setup_or_probe_failed', 'unknown',
})

def _time(value):
    try:
        date = dt.datetime.fromisoformat(value)
        return date.astimezone(dt.timezone.utc) if date.tzinfo else None
    except (ValueError, TypeError):
        return None

def _safe_samples(items, cutoff):
    result = []
    if not isinstance(items, list): return result
    for sample in items:
        if not isinstance(sample, dict): continue
        stamp = _time(sample.get('at'))
        if stamp is None or stamp < cutoff: continue
        status = sample.get('result')
        if status not in VALID_RESULTS: continue
        udp = sample.get('udp_dns_ok')
        result.append({'at':stamp.isoformat(timespec='seconds'), 'result':status,
                       'udp_dns_ok':udp if status == 'passed' and isinstance(udp,bool) else None})
    return sorted(result, key=lambda x:x['at'])[-MAX_SAMPLES:]

def _safe_runs(items, cutoff):
    result = []
    if not isinstance(items,list): return result
    for run in items:
        if not isinstance(run,dict): continue
        stamp = _time(run.get('at'))
        if stamp is None or stamp < cutoff: continue
        attempted, passed = run.get('attempted'), run.get('passed')
        if type(attempted) is not int or type(passed) is not int or not 0 <= passed <= attempted: continue
        raw_failures = run.get('failures',{})
        failures = {k:v for k,v in raw_failures.items() if k in VALID_RESULTS and k != 'passed' and type(v) is int and v >= 0} if isinstance(raw_failures,dict) else {}
        result.append({'at':stamp.isoformat(timespec='seconds'), 'attempted':attempted, 'passed':passed, 'failures':failures})
    return sorted(result,key=lambda x:x['at'])[-MAX_RUNS:]

def record(previous, observations, scope, now):
    """Store up to 7 days of actual observations, independently by scope.

    Repeated identical timestamps replace earlier entries, avoiding inflated
    counts if a run is retried. Unobserved IDs are not classified as failures.
    A configuration fingerprint is not a guarantee of stable identity or access.
    """
    if scope not in SCOPES: raise ValueError('unsupported observation scope')
    current = _time(now)
    if current is None: raise ValueError('timezone-aware timestamp required')
    now = current.isoformat(timespec='seconds')
    cutoff = current - dt.timedelta(days=MAX_AGE_DAYS)
    original = previous if isinstance(previous,dict) else {}
    clean = {'version':1, 'scopes':{}}
    for key in SCOPES:
        groups = original.get('scopes',{})
        group = groups.get(key,{}) if isinstance(groups,dict) else {}
        if not isinstance(group,dict): group={}
        nodes = {}
        raw_nodes = group.get('observations',{})
        if isinstance(raw_nodes,dict):
            for ident, items in raw_nodes.items():
                if not ID_RE.fullmatch(ident): continue
                samples = _safe_samples(items,cutoff)
                if samples: nodes[ident]=samples
        runs = _safe_runs(group.get('runs',[]),cutoff)
        if key == scope:
            latest = {}
            failures = collections.Counter()
            passed = 0
            attempted = 0
            for observation in observations:
                ident, result = observation.get('id'),observation.get('result')
                if not isinstance(ident,str) or not ID_RE.fullmatch(ident) or result not in VALID_RESULTS: continue
                attempted += 1
                if result == 'passed': passed += 1
                else: failures[result]+=1
                udp = observation.get('udp_dns_ok')
                item = {'at':now,'result':result,'udp_dns_ok':udp if result=='passed' and isinstance(udp,bool) else None}
                # A configuration can be tested twice under conflicting
                # source labels; retain an observed success over a failure.
                if ident not in latest or item['result']=='passed': latest[ident]=item
            for ident, item in latest.items():
                nodes[ident] = [s for s in nodes.get(ident,[]) if s['at']!=now]+[item]
                nodes[ident] = sorted(nodes[ident],key=lambda x:x['at'])[-MAX_SAMPLES:]
            runs = [r for r in runs if r['at']!=now]+[{'at':now,'attempted':attempted,'passed':passed,'failures':dict(failures)}]
            runs = sorted(runs,key=lambda x:x['at'])[-MAX_RUNS:]
        nodes = dict(sorted(nodes.items(),key=lambda kv:(kv[1][-1]['at'],kv[0]),reverse=True)[:MAX_RECORDS])
        if nodes or runs or key == scope:
            clean['scopes'][key]={'observations':nodes,'runs':runs}
    return clean

def summarize(history, scope):
    group = history['scopes'].get(scope,{})
    nodes = group.get('observations',{})
    states = collections.Counter(samples[-1]['result'] for samples in nodes.values())
    return {'scope':scope,'tracked_configurations':len(nodes),'latest_observation_counts':dict(states),
            'recent_runs':group.get('runs',[]),
            'retention_days':MAX_AGE_DAYS,'max_configurations':MAX_RECORDS,
            'note':'Observed in this environment only; untested configurations are not failures. This is not a phone reachability measurement.'}
