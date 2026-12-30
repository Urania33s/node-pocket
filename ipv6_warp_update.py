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
from probe import probe, outbound, rank_verified, relabel
from history import record, stability, summarize

# These shards are advertised for public subscription use in the same existing
# provider's output/README.md. No new private subscriptions or credentials.
# Bound source expansion to the first shard of each chosen region and two
# additional documented shards for the larger JP and US catalogs.
EXPANDED = {f'au-catalog-{region}-{i:04d}': (
    region, f'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/{region}/v2ray-base64-{i:04d}.txt')
    for region in REGIONS for i in range(1, (4 if region in ('US','JP') else 2))}
WARP_SOURCES = {**SOURCES, **EXPANDED}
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

def prepare(path):
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(lambda item:fetch(*item),WARP_SOURCES.items()))
    picked,discovery=candidates(results,previous(),int(time.time()//3600))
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
        report.update(status='no_eligible_ipv6_candidates',attempted=0,passed=0)
        atomic(STATUS,json.dumps(report,indent=2));print(json.dumps(report));return 0
    warp_ip=warp_trace()
    if not warp_ip:
        report.update(status='warp_ipv6_route_unavailable',attempted=0,passed=0)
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
    for (node,address),(verified,error) in zip(picked,checked):
        # The real outbound is pinned; skip an ambiguous result equal to the
        # direct WARP egress to avoid mistaking the test tunnel for a node.
        if verified and verified.get('endpoint_family')==6 and verified.get('exit_ip')!=warp_ip:
            successful.append(verified)
            observations.append({'id':node['id'],'result':'passed','udp_dns_ok':verified['udp_dns_ok'],
                                 **{key:verified[key] for key in ('endpoint_family','exit_family','services')}})
        else:
            result=error or 'unknown'
            failures[result]+=1
            observations.append({'id':node['id'],'result':result,'udp_dns_ok':None})
    history=record(prev.get('probe_history',{}),observations,HISTORY_SCOPE,report['checked_at'])
    for node in successful:
        node['stability']=stability(history,HISTORY_SCOPE,node['id'])
    current=rank_verified(successful,REGIONS,MAX_PER_REGION,report['checked_at'])
    current,audit=deduplicate_publication(current)
    selected=[n for region in REGIONS for n in current['regions'][region]['nodes']]
    report.update(attempted=len(picked),passed=len(successful),failures=dict(failures),
                  quality=summarize_quality(successful,selected),deduplication=audit,
                  history=summarize(history,HISTORY_SCOPE),status='published' if selected else 'no_verified_ipv6_nodes')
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
