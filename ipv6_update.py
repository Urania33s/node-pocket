"""Independent, bounded IPv6-ingress lane for the existing authorized feeds."""
import base64
import collections
import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
import pathlib
import shutil
import socket
import subprocess
import time

from update import SOURCES, REGIONS, fetch, atomic, deduplicate_publication, summarize_quality, observation_scope
from probe import probe, outbound, rank_verified, relabel, reality_candidate
from history import record, stability, summarize

MAX_DNS_HOSTS = 120
MAX_PROBES = 24
MAX_PER_REGION = 5
WORKERS = 8

def valid_ipv6(value):
    try:
        addr=ipaddress.IPv6Address(value)
        return addr.is_global and not addr.ipv4_mapped and not addr.scope_id
    except (ValueError,TypeError):
        return False

def direct_ipv6_https():
    """Require a genuine direct HTTPS IPv6 response, not merely a route."""
    try:
        response=subprocess.run(
            ['curl','--disable','--ipv6','--noproxy','*','--silent','--show-error',
             '--fail','--connect-timeout','5','--max-time','10','--max-filesize','16384',
             'https://www.cloudflare.com/cdn-cgi/trace'],
            capture_output=True,timeout=12,check=True)
        fields=dict(line.split('=',1) for line in response.stdout.decode().splitlines() if '=' in line)
        return valid_ipv6(fields.get('ip',''))
    except (OSError,ValueError,TypeError,UnicodeError,subprocess.SubprocessError):
        return False

def resolve_host(host):
    """Resolve AAAA only; never silently fall back to IPv4."""
    if valid_ipv6(host):
        return [str(ipaddress.IPv6Address(host))], 'literal_ipv6'
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [],'literal_not_ipv6'
    try:
        addresses={row[4][0] for row in socket.getaddrinfo(host,None, socket.AF_INET6, socket.SOCK_STREAM)}
    except socket.gaierror as err:
        if err.errno in (socket.EAI_NONAME, getattr(socket,'EAI_NODATA',socket.EAI_NONAME)):
            return [],'no_aaaa'
        return [],'dns_error'
    except OSError:
        return [],'dns_error'
    if any(not valid_ipv6(a) for a in addresses):
        return [],'non_public_ipv6'
    return sorted(str(ipaddress.IPv6Address(a)) for a in addresses), 'aaaa' if addresses else 'no_aaaa'

def candidates(results, previous, epoch):
    """Prefer domain endpoints first; rotate bounded host discovery."""
    prior={n['id'] for group in previous.get('regions',{}).values() for n in group.get('nodes',[])}
    by_host=collections.defaultdict(dict)
    for name,rows,error in results:
        for index,node in enumerate(rows):
            try:
                ob=outbound(node['uri'])
                host=ob['server'].lower()
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    literal=False
                else:
                    if not valid_ipv6(host):
                        continue
                    literal=True
            except (ValueError,KeyError,TypeError,UnicodeError,AttributeError):
                continue
            group=by_host[host]
            item=group.setdefault(node['id'],{**node,'host':host,'literal':literal,'sources':[],'rank':index})
            item['sources'].append(name)
            item['rank']=min(item['rank'],index)
    ordered=sorted(by_host,key=lambda h:(not any(n['id'] in prior for n in by_host[h].values()),valid_ipv6(h),h))
    known=[h for h in ordered if any(n['id'] in prior for n in by_host[h].values())]
    known_set=set(known)
    fresh=[h for h in ordered if h not in known_set]
    # Retest known hosts, reserving room for both hostname and literal discovery.
    domain=[h for h in fresh if not valid_ipv6(h)]
    literals=[h for h in fresh if valid_ipv6(h)]
    def rotate(rows):
        if not rows:return rows
        i=(epoch*MAX_DNS_HOSTS)%len(rows)
        return rows[i:]+rows[:i]
    domain, literals=rotate(domain),rotate(literals)
    fresh=[]
    queues=[collections.deque(domain),collections.deque(literals)]
    while any(queues) and len(fresh)<MAX_DNS_HOSTS:
        for i in (0,0,0,1):
            if queues[i]:fresh.append(queues[i].popleft())
    keep=min(len(known),MAX_DNS_HOSTS//2)
    hosts=(known[:keep]+fresh+known[keep:])[:MAX_DNS_HOSTS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        resolved=list(pool.map(resolve_host,hosts))
    ready=[]
    outcomes=collections.Counter()
    for host,(addresses,state) in zip(hosts,resolved):
        outcomes[state]+=1
        if not addresses:continue
        rows=sorted(by_host[host].values(),key=lambda n:(n['id'] not in prior,not reality_candidate(n),-len(n['sources']),n['rank'],n['id']))
        # Retain hostname in URI; pin just the actual test connection to IPv6.
        known_rows=[n for n in rows if n['id'] in prior]
        if known_rows and epoch%4!=3:
            chosen=known_rows[epoch%len(known_rows)]
        else:
            fresh_rows=[n for n in rows if n['id'] not in prior] or rows
            chosen=fresh_rows[epoch%len(fresh_rows)]
        ready.append((chosen,addresses[epoch%len(addresses)]))
    ready.sort(key=lambda pair:(pair[0]['id'] not in prior,pair[0]['literal'],not reality_candidate(pair[0]),-len(pair[0]['sources']),pair[0]['rank']))
    picked=[]
    prefixes=collections.Counter()
    for n,address in ready:
        prefix=str(ipaddress.IPv6Network((address,64),strict=False))
        if prefixes[prefix]>=1:continue
        prefixes[prefix]+=1
        picked.append((n,address))
        if len(picked)>=MAX_PROBES:break
    return picked, {'eligible_hosts':len(by_host),'dns_hosts_sampled':len(hosts),
                    'resolution':dict(outcomes),'eligible_ipv6_hosts_sampled':len(ready)}

def main():
    out=pathlib.Path('public')
    state=pathlib.Path('ipv6-state.json')
    status=out/'ipv6-status.json'
    subscription=out/'ipv6-subscription.txt'
    now=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
    scope=observation_scope()
    prev=json.loads(state.read_text(encoding='utf-8')) if state.exists() else {}
    report={'checked_at':now,'scope':scope,'requirement':'IPv6 ingress, real HTTPS proxy checks; phone reachability is separate.',
            'last_successful_publication':prev.get('last_successful_publication'),'subscription_exists':subscription.exists()}
    if not direct_ipv6_https():
        report.update(status='environment_ipv6_unavailable',attempted=0,passed=0,retained_previous_subscription=subscription.exists())
        atomic(status,json.dumps(report,indent=2)); print(json.dumps(report)); return 0
    binary=os.environ.get('SING_BOX') or shutil.which('sing-box')
    if not binary:
        report.update(status='sing_box_unavailable',attempted=0,passed=0,retained_previous_subscription=subscription.exists())
        atomic(status,json.dumps(report,indent=2));print(json.dumps(report)); return 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(lambda item:fetch(*item),SOURCES.items()))
    picked,discovery=candidates(results,prev,int(time.time()//3600))
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        checked=list(pool.map(lambda pair:probe(pair[0],binary,REGIONS,pinned_ipv6=pair[1]),picked))
    successful=[]; observations=[]; failures=collections.Counter()
    for (node,address),(verified,error) in zip(picked,checked):
        if verified and verified.get('endpoint_family')==6:
            successful.append(verified)
            observations.append({'id':node['id'],'result':'passed','udp_dns_ok':verified['udp_dns_ok'],
                                 **{key:verified[key] for key in ('endpoint_family','exit_family','services')}})
        else:
            result=error or 'not_ipv6_ingress'
            failures[result]+=1
            observations.append({'id':node['id'],'result':result,'udp_dns_ok':None})
    history=record(prev.get('probe_history',{}),observations,scope,now)
    for node in successful:
        node['stability']=stability(history,scope,node['id'])
    current=rank_verified(successful,REGIONS,MAX_PER_REGION,now)
    current,audit=deduplicate_publication(current)
    selected=[n for region in REGIONS for n in current['regions'][region]['nodes']]
    report.update(discovery=discovery,attempted=len(picked),passed=len(successful),failures=dict(failures),
                  sources={name:{'accepted':len(rows),'error':error} for name,rows,error in results},
                  quality=summarize_quality(successful,selected),deduplication=audit,
                  history=summarize(history,scope),status='published' if selected else 'no_verified_ipv6_nodes')
    if selected:
        # Keep the original domain/SNI. The device may resolve a different address.
        encoded=base64.b64encode(('\n'.join(relabel(n) for n in selected)+'\n').encode()).decode()
        atomic(subscription,encoded+'\n')
        current.update(probe_history=history,last_successful_publication=now)
        atomic(state,json.dumps(current,indent=2))
        report.update(last_successful_publication=now,subscription_exists=True,retained_previous_subscription=False)
    else:
        atomic(state,json.dumps({**prev,'probe_history':history},indent=2))
        report.update(retained_previous_subscription=subscription.exists())
    atomic(status,json.dumps(report,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k not in ('quality','history','deduplication')}))
    return 0

if __name__=='__main__':raise SystemExit(main())
