"""Bounded observation history. No endpoint names, configuration URIs or credentials."""
import collections
import datetime as dt
import re

MAX_RECORDS = 1000
MAX_AGE_DAYS = 7
MAX_SAMPLES = 24
MAX_RUNS = 16
SCOPES = ('github_actions', 'local', 'local_declared_direct', 'local_declared_upstream_vpn')
ID_RE = re.compile(r'^[0-9a-f]{24}$')
VALID_RESULTS = frozenset({
    'passed', 'invalid_or_unsupported_config', 'endpoint_dns_failed',
    'endpoint_not_public', 'core_start', 'https_proxy_dns', 'https_target_dns',
    'https_connect_failed', 'https_http_error', 'https_timeout', 'https_tls_error',
    'https_certificate_error', 'https_proxy_handshake', 'https_request_failed',
    'https_response_invalid', 'https_unstable', 'exit_disagreement',
    'region_excluded', 'local_setup_or_probe_failed', 'unknown',
    'endpoint_ipv6_route_unavailable',
})
SERVICE_NAMES = ('google', 'chatgpt', 'gemini')
SERVICE_FAILURES = frozenset({
    'https_proxy_dns', 'https_target_dns', 'https_connect_failed',
    'https_timeout', 'https_tls_error', 'https_certificate_error',
    'https_proxy_handshake', 'https_request_failed', 'https_response_invalid',
})
# A missing runner route is not evidence about the remote node's availability.
ENVIRONMENT_SKIPS = frozenset({'endpoint_ipv6_route_unavailable'})

def safe_services(value):
    """Allow only fixed service names and sanitized HTTP observations."""
    if not isinstance(value, dict): return {}
    result = {}
    for name in SERVICE_NAMES:
        item = value.get(name)
        if not isinstance(item, dict): continue
        code = item.get('http_code')
        status = item.get('status')
        if type(code) is int and 100 <= code <= 599:
            status = f'http_{code // 100}xx'
        elif isinstance(status,str) and status in SERVICE_FAILURES:
            code = None
        else:
            continue
        ms = item.get('ms')
        result[name] = {'status': status, 'http_code': code,
                        'ms': ms if type(ms) is int and 0 <= ms <= 20000 else None}
    return result

def _sample(item, at, status):
    udp = item.get('udp_dns_ok')
    result = {'at':at, 'result':status,
              'udp_dns_ok':udp if status == 'passed' and isinstance(udp,bool) else None}
    if status == 'passed':
        for field in ('endpoint_family', 'exit_family'):
            family = item.get(field)
            if type(family) is int and family in (4,6): result[field] = family
        services = safe_services(item.get('services'))
        if services: result['services'] = services
    return result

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
        result.append(_sample(sample, stamp.isoformat(timespec='seconds'), status))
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
    clean = {'version':2, 'scopes':{}}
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
                item = _sample(observation, now, result)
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

def stability(history, scope, ident):
    """Observed success in the retained window, not continuous uptime.

    A gap or a skipped environment-specific test provides no evidence of
    success or failure. Keep all timestamps in UTC and label counts honestly.
    """
    samples = history.get('scopes',{}).get(scope,{}).get('observations',{}).get(ident,[])
    measured = [s for s in samples if s['result'] not in ENVIRONMENT_SKIPS]
    passes = [s for s in measured if s['result'] == 'passed']
    streak = []
    for sample in reversed(measured):
        if sample['result'] != 'passed': break
        streak.append(sample)
    def span(items):
        if len(items)<2: return 0.0
        times=[_time(s['at']) for s in items]
        return round((max(times)-min(times)).total_seconds()/3600, 2)
    return {
        'first_observed_at':samples[0]['at'] if samples else None,
        'last_observed_at':samples[-1]['at'] if samples else None,
        'first_pass_at':passes[0]['at'] if passes else None,
        'last_pass_at':passes[-1]['at'] if passes else None,
        'observed_attempts':len(measured), 'observed_passes':len(passes),
        'observed_success_rate':round(len(passes)/len(measured),3) if measured else None,
        'observed_pass_span_hours':span(passes),
        'recent_success_samples':len(streak),
        'recent_success_span_hours':span(streak),
        'environment_skips':len(samples)-len(measured),
    }

def summarize(history, scope):
    group = history['scopes'].get(scope,{})
    nodes = group.get('observations',{})
    states = collections.Counter(samples[-1]['result'] for samples in nodes.values())
    return {'scope':scope,'tracked_configurations':len(nodes),'latest_observation_counts':dict(states),
            'recent_runs':group.get('runs',[]),
            'retention_days':MAX_AGE_DAYS,'max_configurations':MAX_RECORDS,
            'max_observations_per_configuration':MAX_SAMPLES,
            'note':'Observed in this environment only; untested configurations are not failures. Local network modes are operator declarations, not VPN detection. CI is not a phone reachability measurement.'}
