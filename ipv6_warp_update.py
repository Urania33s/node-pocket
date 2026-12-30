"""One-shot IPv6 ingress verification, with an explicit WARP vantage.

Discovery happens before temporary WARP registration. Test only configured,
publicly offered subscription sources. Never publish candidates that did not
complete the actual proxy round trip.
"""
import base64
import collections
import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

from update import SOURCES, REGIONS, fetch, atomic, deduplicate_publication, summarize_quality
from ipv6_update import candidates, valid_ipv6, MAX_PROBES, MAX_PER_REGION, WORKERS
from probe import probe, outbound, rank_verified, relabel, reality_candidate
from history import record, stability, summarize

# These shards are advertised for public subscription use in the same existing
# provider's output/README.md. No new private subscriptions or credentials.
# Bound source expansion to the first shard of each chosen region and two
# additional documented shards for the larger JP and US catalogs.
EXPANDED = {f'au-catalog-{region}-{i:04d}': (
    region, f'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/{region}/v2ray-base64-{i:04d}.txt')
    for region in REGIONS for i in range(1, (4 if region in ('US','JP') else 2))}
# Prefer the provider's announced higher-quality stable shards, plus the
# additional country shards that have a meaningful number of domain entries.
STABLE_SOURCES = {f'au-stable-{i:04d}': (None,
    f'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/stable/v2ray-base64-{i:04d}.txt')
    for i in (1,2,3)}
ADDITIONAL = {f'au-catalog-{region}-{i:04d}': (region,
    f'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/{region}/v2ray-base64-{i:04d}.txt')
    for region,i in (('JP',4),('US',7),('US',8))}
WARP_SOURCES = {**STABLE_SOURCES, **SOURCES, **EXPANDED, **ADDITIONAL}
FEEDBACK = pathlib.Path('ipv6-phone-feedback.json')
MAX_MEDIAN_MS = 2000
CONFIRM_DELAY_SECONDS = 12
OUT = pathlib.Path('public')
STATE = pathlib.Path('ipv6-warp-state.json')
SUBSCRIPTION = OUT/'ipv6-warp-subscription.txt'
STATUS = OUT/'ipv6-warp-status.json'
# This history file belongs only to the WARP lane. The original history
# implementation's github_actions scope is used solely within this file.
HISTORY_SCOPE = 'github_actions'

def previous():
    return json.loads(STATE.read_text(encoding='utf-8')) if STATE.exists() else {}

def warp_trace():
    """Return a public IPv6 address only on explicit WARP confirmation."""
    try:
        r=subprocess.run(['curl','--disable','-6','--noproxy','*','--silent','--show-error',
                          '--fail','--connect-timeout','5','--max-time','10','--max-filesize','16384',
                          'https://www.cloudflare.com/cdn-cgi/trace'],
                         capture_output=True,timeout=12,check=True)
        fields=dict(line.split('=',1) for line in r.stdout.decode().splitlines() if '=' in line)
        addr=fields.get('ip','')
        if fields.get('warp') not in ('on','plus') or not valid_ipv6(addr):
            return None
        return str(ipaddress.IPv6Address(addr))
    except (OSError,ValueError,TypeError,UnicodeError,subprocess.SubprocessError):
        return None

def recent_phone_failures():
    """Only anonymous, user-reported observations; not a permanent ban."""
    if not FEEDBACK.exists():return set()
    now=dt.datetime.now(dt.timezone.utc)
    found=set()
    for item in json.loads(FEEDBACK.read_text(encoding='utf-8')).get('observations',[]):
        try:
            age=(now-dt.datetime.fromisoformat(item['observed_at'])).total_seconds()
            if 0<=age<=48*3600 and item.get('result')=='user_reported_unreachable':
                found.add(item['id'])
        except (ValueError,TypeError,KeyError):continue
    return found

def prioritize_inputs(results, suppressed):
    """Use REALITY on hosts that offer it; allow other protocols elsewhere."""
    def host_of(n):
        try:return outbound(n['uri'])['server'].lower()
        except (ValueError,KeyError,TypeError,UnicodeError,AttributeError):return None
    reality_hosts={host_of(n) for name,rows,error in results for n in rows
                   if n['id'] not in suppressed and reality_candidate(n)}
    reality_hosts.discard(None)
    filtered=[]
    for name,rows,error in results:
        keep=[n for n in rows if n['id'] not in suppressed and
              (host_of(n) not in reality_hosts or reality_candidate(n))]
        filtered.append((name,keep,error))
    return filtered

def accepted_transport(verified,warp_ip):
    return bool(verified and verified.get('endpoint_family')==6 and verified.get('exit_ip')!=warp_ip)

def service_ok(result, name):
    """Actual 2xx/3xx HTTP response; not proof of authenticated availability."""
    code=result.get('services',{}).get(name,{}).get('http_code')
    return type(code) is int and (200<=code<300 if name=='google' else 200<=code<400)

def quality_reason(result):
    if result.get('https_median_ms',float('inf'))>MAX_MEDIAN_MS:
        return 'baseline_slow'
    if not service_ok(result,'google'):
        return 'google_no_successful_http'
    if not any(service_ok(result,name) for name in ('chatgpt','gemini')):
        return 'no_ai_successful_http'
    return None

def confirm_reason(first,second):
    if first['exit_ip']!=second['exit_ip'] or first['region']!=second['region']:
        return 'exit_changed'
    reason=quality_reason(second)
    if reason:return reason
    if not any(service_ok(first,name) and service_ok(second,name) for name in ('chatgpt','gemini')):
        return 'no_same_ai_service_twice'
    return None

def fetch_source(item):
    name,spec=item
    if name not in STABLE_SOURCES:
        return fetch(name,spec)
    # The stable catalog is intentionally global and does not reliably include
    # a country label. Reuse the parser's configured-region input exclusively
    # to parse the connection identity, then immediately remove that temporary
    # value. Only a successful proxy exit lookup assigns a real country.
    result_name,rows,error=fetch(name,(REGIONS[0],spec[1]))
    return result_name,[{**node,'region':None} for node in rows],error

def prepare(path):
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(fetch_source,WARP_SOURCES.items()))
    suppressed=recent_phone_failures()
    preferred=prioritize_inputs(results,suppressed)
    picked,discovery=candidates(preferred,previous(),int(time.time()//3600))
    discovery.update(reality_candidates=sum(reality_candidate(n) for n,_ in picked),
                     recently_reported_phone_failures=len(suppressed))
    data={'created_at':int(time.time()),'picked':picked,'discovery':discovery,
          'sources':{name:{'accepted':len(rows),'error':error} for name,rows,error in results}}
    path=pathlib.Path(path)
    # Private temporary file, never uploaded or committed.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as file:
        json.dump(data,file)
    print(json.dumps({'prepared_count':len(picked),'discovery':discovery,'sources':data['sources']}))

def report_base(data, prev):
    return {'checked_at':dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),
            'scope':'github_actions_warp','requirement':'WARP-backed IPv6 ingress, real HTTPS proxy checks; phone reachability is separate.',
            'last_successful_publication':prev.get('last_successful_publication'),
            'subscription_exists':SUBSCRIPTION.exists(),'retained_previous_subscription':SUBSCRIPTION.exists(),
            'discovery':data['discovery'],'sources':data['sources']}

def verify(path):
    data=json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    age=time.time()-data['created_at']
    if not 0<=age<=900:
        raise ValueError('prepared candidates expired')
    picked=data['picked']
    if len(picked)>MAX_PROBES:
        raise ValueError('probe budget exceeded')
    prev=previous()
    report=report_base(data,prev)
    if not picked:
        report.update(status='no_eligible_ipv6_candidates',attempted=0,passed=0,current_subscription_qualified=False)
        atomic(STATUS,json.dumps(report,indent=2));print(json.dumps(report));return 0
    warp_ip=warp_trace()
    if not warp_ip:
        report.update(status='warp_ipv6_route_unavailable',attempted=0,passed=0,current_subscription_qualified=False)
        atomic(STATUS,json.dumps(report,indent=2));print(json.dumps(report));return 0
    print('WARP_IPV6_TRACE=VERIFIED')
    binary=os.environ.get('SING_BOX') or shutil.which('sing-box')
    if not binary:
        raise RuntimeError('sing-box unavailable')
    for node,address in picked:
        if not valid_ipv6(address):
            raise ValueError('unsafe pinned endpoint')
        outbound(node['uri'])
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        checked=list(pool.map(lambda pair:probe(pair[0],binary,REGIONS,pinned_ipv6=pair[1]),picked))
    # A tunnel that vanished during testing must not accidentally classify
    # every proxy as dead or generate a new public subscription.
    if not warp_trace():
        report.update(status='warp_ipv6_route_lost',attempted=len(picked),passed=0,discarded_observations=True)
        atomic(STATUS,json.dumps(report,indent=2));print(json.dumps(report));return 0
    successful=[]; observations=[]; failures=collections.Counter()
    rejected=collections.Counter()
    first_passed=[]
    observation_by_id={}
    for pair,(verified,error) in zip(picked,checked):
        node,address=pair
        if accepted_transport(verified,warp_ip):
            observation_by_id[node['id']]={'id':node['id'],'result':'passed','udp_dns_ok':verified['udp_dns_ok'],
                                 **{key:verified[key] for key in ('endpoint_family','exit_family','services')}}
            reason=quality_reason(verified)
            if reason:
                rejected[reason]+=1
            else:
                first_passed.append((pair,verified))
        else:
            result=error or 'unknown'
            failures[result]+=1
            observation_by_id[node['id']]={'id':node['id'],'result':result,'udp_dns_ok':None}
    first_transport_passed=sum(v['result']=='passed' for v in observation_by_id.values())
    if first_passed:
        time.sleep(CONFIRM_DELAY_SECONDS)
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            second_results=list(pool.map(lambda item:probe(item[0][0],binary,REGIONS,pinned_ipv6=item[0][1]),first_passed))
        if not warp_trace():
            report.update(status='warp_ipv6_route_lost',attempted=len(picked),passed=0,discarded_observations=True)
            atomic(STATUS,json.dumps(report,indent=2));print(json.dumps(report));return 0
        for ((node,address),first),(second,error) in zip(first_passed,second_results):
            if not accepted_transport(second,warp_ip):
                rejected['second_round_transport_failed']+=1
                observation_by_id[node['id']]={'id':node['id'],'result':error or 'unknown','udp_dns_ok':None}
                continue
            reason=confirm_reason(first,second)
            if reason:
                rejected[reason]+=1
                continue
            # Keep the more conservative latency and the actual second round
            # service results; attach both rounds to the candidate's diagnostics.
            result={**second,'https_median_ms':max(first['https_median_ms'],second['https_median_ms']),
                    'https_spread_ms':max(first['https_spread_ms'],second['https_spread_ms']),
                    'udp_dns_ok':first['udp_dns_ok'] and second['udp_dns_ok'],
                    'confirmation':{'rounds':2,'delay_seconds':CONFIRM_DELAY_SECONDS,
                         'both_google_http_success':True,
                         'both_ai_http_success':[name for name in ('chatgpt','gemini') if service_ok(first,name) and service_ok(second,name)]}}
            successful.append(result)
            observation_by_id[node['id']]={'id':node['id'],'result':'passed','udp_dns_ok':result['udp_dns_ok'],
                                         **{key:result[key] for key in ('endpoint_family','exit_family','services')}}
    observations=list(observation_by_id.values())
    history=record(prev.get('probe_history',{}),observations,HISTORY_SCOPE,report['checked_at'])
    for node in successful:
        node['stability']=stability(history,HISTORY_SCOPE,node['id'])
    current=rank_verified(successful,REGIONS,MAX_PER_REGION,report['checked_at'])
    current,audit=deduplicate_publication(current)
    selected=[n for region in REGIONS for n in current['regions'][region]['nodes']]
    report.update(attempted=len(picked),passed=len(successful),first_round_transport_passed=first_transport_passed,
                  second_round_attempted=len(first_passed),quality_rejections=dict(rejected),failures=dict(failures),
                  quality=summarize_quality(successful,selected),deduplication=audit,
                  history=summarize(history,HISTORY_SCOPE),status='published' if selected else 'no_qualified_ipv6_nodes',
                  current_subscription_qualified=bool(selected),
                  qualification={'max_https_median_ms':MAX_MEDIAN_MS,'required_rounds':2,'minimum_gap_seconds':CONFIRM_DELAY_SECONDS,
                                 'google':'2xx in both rounds','ai':'same ChatGPT or Gemini 2xx/3xx in both rounds'},
                  confirmations=[{'id':n['id'],**n['confirmation']} for n in selected])
    if selected:
        encoded=base64.b64encode(('\n'.join(relabel(n) for n in selected)+'\n').encode()).decode()
        atomic(SUBSCRIPTION,encoded+'\n')
        current.update(probe_history=history,last_successful_publication=report['checked_at'])
        atomic(STATE,json.dumps(current,indent=2))
        report.update(last_successful_publication=report['checked_at'],subscription_exists=True,
                      retained_previous_subscription=False)
    else:
        atomic(STATE,json.dumps({**prev,'probe_history':history},indent=2))
    atomic(STATUS,json.dumps(report,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k not in ('quality','history','deduplication')}))
    return 0

if __name__=='__main__':
    if len(sys.argv)!=3 or sys.argv[1] not in ('prepare','verify'):
        sys.exit('Usage: ipv6_warp_update.py prepare|verify temporary-path')
    sys.exit(prepare(sys.argv[2]) if sys.argv[1]=='prepare' else verify(sys.argv[2]))
