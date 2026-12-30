"""Node Pocket: aggregate explicitly public subscriptions."""
import base64, collections, concurrent.futures, datetime as dt, hashlib, ipaddress, json, os, pathlib, re, socket, urllib.parse as url, urllib.request, urllib.error

REGIONS = ('US','CA','SG','JP','TW','KR')
LIMIT = 10
MAX_BYTES = 4 * 1024 * 1024
SCHEMES = ('vless','vmess','trojan','ss')
SOURCES = {**{f'au-{r}': (r, f'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-{r}.txt') for r in REGIONS}, 'free-nodes': (None, 'https://735754647.github.io/Free-Nodes/v2ray-raw.txt')}
FLAGS = {'🇺🇸':'US','🇨🇦':'CA','🇸🇬':'SG','🇯🇵':'JP','🇹🇼':'TW','🇰🇷':'KR'}
NAMES = {'美国':'US','加拿大':'CA','新加坡':'SG','日本':'JP','台湾':'TW','臺灣':'TW','韩国':'KR','韓國':'KR'}

def decode64(s):
    s = ''.join(s.split()); return base64.b64decode(s + '=' * (-len(s)%4), altchars=b'-_', validate=True).decode('utf-8')

def decode_feed(s):
    s = s.strip().lstrip('\ufeff')
    if not any(f'{p}://' in s for p in SCHEMES): s = decode64(s)
    return [line.strip() for line in s.splitlines() if line.strip() and len(line)<16384]

def public_host(host):
    if not host or len(host)>253 or host.lower().rstrip('.').endswith(('.local','.localhost','.internal','.lan','.home.arpa')): return False
    try: return ipaddress.ip_address(host).is_global
    except ValueError: return '.' in host and bool(re.fullmatch(r'[A-Za-z0-9.-]+',host))

def parse(line, region=None):
    try:
        scheme = line.split('://',1)[0].lower()
        if scheme not in SCHEMES or any(c.isspace() for c in line): return None
        if scheme == 'vmess':
            cfg=json.loads(decode64(line.split('://',1)[1])); name=str(cfg.pop('ps',''))
            host=str(cfg['add']); port=int(cfg['port']); cfg['port']=port
            if not cfg.get('id') or str(cfg.get('allowInsecure','')).lower() in ('1','true'): return None
            key=scheme+json.dumps(cfg,sort_keys=True,separators=(',',':'))
        else:
            p=url.urlsplit(line); name=url.unquote(p.fragment); host=p.hostname; port=p.port
            q=url.parse_qsl(p.query,keep_blank_values=True)
            if any(k.lower() in ('allowinsecure','insecure','skip-cert-verify','skipcertverify') and v.lower() in ('1','true','yes') for k,v in q): return None
            if not p.username: return None
            key=url.urlunsplit((scheme,p.netloc,p.path,url.urlencode(sorted(q)),''))
        if not public_host(host) or not 1<=port<=65535: return None
        if not region:
            for token,r in {**FLAGS,**NAMES}.items():
                if token in name: region=r; break
            if not region:
                m=re.match(r'^(US|CA|SG|JP|TW|KR)(?:\b|[_-])',name,re.I); region=m.group(1).upper() if m else None
        if region not in REGIONS: return None
        return {'id':hashlib.sha256(key.encode()).hexdigest()[:24], 'region':region,'uri':line,'host':host.lower()}
    except (ValueError, KeyError, TypeError, UnicodeError, AttributeError): return None

def fetch(name, spec):
    region, address=spec
    try:
        request=urllib.request.Request(address,headers={'User-Agent':'NodePocket/1.0','Accept':'text/plain, */*;q=0.1'})
        with urllib.request.urlopen(request,timeout=15) as response:
            if url.urlsplit(response.geturl()).scheme!='https': return name,[],'feed_insecure_redirect'
            raw=response.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES: return name,[],'feed_oversize'
        try:
            lines=decode_feed(raw.decode('utf-8'))
        except (ValueError, UnicodeError):
            return name,[],'feed_invalid_payload'
        rows={}
        for line in lines:
            n=parse(line,region)
            if n and n['id'] not in rows: rows[n['id']]=n
        if not rows: return name,[],'feed_no_eligible_entries'
        return name,list(rows.values()),None
    except urllib.error.HTTPError as error:
        return name,[],f'feed_http_{error.code}'
    except urllib.error.URLError as error:
        if isinstance(error.reason, (TimeoutError, socket.timeout)): return name,[],'feed_timeout'
        if isinstance(error.reason, socket.gaierror): return name,[],'feed_dns_failed'
        return name,[],'feed_connection_failed'
    except TimeoutError:
        return name,[],'feed_timeout'
    except OSError:
        return name,[],'feed_connection_failed'
    except Exception:
        return name,[],'feed_unclassified_error'

def atomic(path, data):
    path.parent.mkdir(parents=True,exist_ok=True); tmp=path.with_suffix(path.suffix+'.tmp'); tmp.write_text(data,encoding='utf-8'); os.replace(tmp,path)

def select(results, previous, now):
    old=previous.get('regions',{}); regions={}; summary={}; source_stats={}; candidates={r:{} for r in REGIONS}
    for name,rows,error in results:
        source_stats[name]={'accepted':len(rows),'error':error}
        for rank,n in enumerate(rows):
            bucket=candidates[n['region']]; item=bucket.setdefault(n['id'],{**n,'sources':[],'rank':rank})
            item['sources'].append(name); item['rank']=min(item['rank'],rank)
    for r in REGIONS:
        last=old.get(r,{}); prior={x['id']:x for x in last.get('nodes',[])}
        pool=list(candidates[r].values())
        for n in pool:
            n['seen']=min(30,prior.get(n['id'],{}).get('seen',0)+1)
        pool.sort(key=lambda n:(-len(n['sources']),-min(n['seen'],3),n['rank'],n['id']))
        selected=[]; hosts=collections.Counter()
        for n in pool:
            if hosts[n['host']]>=3: continue
            selected.append(n); hosts[n['host']]+=1
            if len(selected)>=LIMIT: break
        floor=min(3,len(prior))
        if prior and (not selected or len(selected)<floor):
            regions[r]=last; summary[r]={'count':len(prior),'retained':True,'last_good':last.get('last_good')}
        else:
            regions[r]={'nodes':selected,'last_good':now if selected else None}; summary[r]={'count':len(selected),'retained':False,'last_good':now if selected else None}
    return {'regions':regions}, {'checked_at':now,'sources':source_stats,'regions':summary,'quality':'upstream tested only; phone reachability unknown; seen = feed persistence, not measured uptime'}


def configuration_fingerprint(uri):
    """Exact configuration identity, excluding only a display label."""
    scheme, body = uri.split('://', 1)
    if scheme == 'vmess':
        cfg = json.loads(decode64(body))
        cfg.pop('ps', None)
        key = 'vmess://' + json.dumps(cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    else:
        # Preserve raw connection fields, including query order and repeated keys.
        key = uri.split('#', 1)[0]
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


def deduplicate_publication(current):
    """Rebuild the publication-wide identity set on every refresh.

    Never use previous fingerprints as a blacklist: one existing copy must
    survive each refresh, including after local state is removed.
    """
    seen = set()
    regions = {}
    total = 0
    for region, group in current['regions'].items():
        nodes = []
        for node in group['nodes']:
            total += 1
            fingerprint = configuration_fingerprint(node['uri'])
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            nodes.append(node)
        regions[region] = {**group, 'nodes': nodes,
                           'last_good': group.get('last_good') if nodes else None}
    audit = {'version': 1, 'input_count': total, 'retained_count': len(seen),
             'duplicates_removed': total - len(seen)}
    # Store only hashes and counts in the audit, never additional node URIs.
    return {**current, 'regions': regions, 'deduplication': {
        **audit, 'fingerprints': sorted(seen)}}, audit

def observation_scope():
    if os.environ.get('GITHUB_ACTIONS')=='true': return 'github_actions'
    # Never infer a direct connection from a successful local proxy check.
    return {'direct':'local_declared_direct','upstream_vpn':'local_declared_upstream_vpn'}.get(
        os.environ.get('NODE_POCKET_LOCAL_NETWORK'), 'local')

def summarize_quality(verified, selected):
    from history import SERVICE_NAMES, safe_services
    def summarize_nodes(nodes):
        service_counts={name:collections.Counter() for name in SERVICE_NAMES}
        for n in nodes:
            observations=safe_services(n.get('services'))
            for name in SERVICE_NAMES:
                service_counts[name][observations.get(name,{}).get('status','not_tested')]+=1
        return {'count':len(nodes),
                'endpoint_ipv6':sum(n.get('endpoint_family')==6 for n in nodes),
                'exit_ipv6':sum(n.get('exit_family')==6 for n in nodes),
                'vless_reality':sum(n.get('protocol')=='vless' and n.get('reality',False) for n in nodes),
                'services':{name:dict(c) for name,c in service_counts.items()}}
    return {'verified':summarize_nodes(verified),
            'selected':summarize_nodes(selected),
            'selected_nodes':[
                {'id':n['id'],'region':n['region'],'endpoint_family':n.get('endpoint_family'),
                 'exit_family':n.get('exit_family'),'protocol':n.get('protocol'),
                 'reality':n.get('reality',False),'https_median_ms':n['https_median_ms'],
                 'udp_dns_ok':n['udp_dns_ok'],'stability':n.get('stability',{}),
                 'services':safe_services(n.get('services'))}
                for n in selected],
            'note':'Service tests are public HTTPS HEAD responses, without credentials or redirects. HTTP responses, including 403/429, do not establish login or model availability. Endpoint and exit families describe the baseline check; services may use different exits.'}

def log_report(report):
    # Per-configuration details remain in status.json, keeping CI logs compact.
    print(json.dumps({**report,'quality_v3':{k:v for k,v in report['quality_v3'].items()
                    if k!='selected_nodes'}},ensure_ascii=True))

def main():
    out=pathlib.Path('public'); state=pathlib.Path('state.json'); now=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
    prev=json.loads(state.read_text(encoding='utf-8')) if state.exists() else {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(lambda item:fetch(*item),SOURCES.items()))
    from probe import verified_candidates, rank_verified, relabel
    import shutil
    binary=os.environ.get('SING_BOX') or shutil.which('sing-box')
    if not binary: print('sing-box required for real verification'); return 1
    verified, checks, observations=verified_candidates(results,REGIONS,prev,binary,per_region=int(os.environ.get('NODE_POCKET_PROBE_LIMIT','24')))
    from history import record, summarize, stability
    scope=observation_scope()
    history=record(prev.get('probe_history',{}),observations,scope,now)
    for node in verified:
        node['stability']=stability(history,scope,node['id'])
    current=rank_verified(verified,REGIONS,LIMIT,now)
    current, dedup_audit = deduplicate_publication(current)
    current['probe_history']=history
    selected=[n for r in REGIONS for n in current['regions'][r]['nodes']]
    nodes=[relabel(n) for n in selected]
    report={'checked_at':now,'sources':{name:{'accepted':len(rows),'error':err} for name,rows,err in results},'probe':checks, 'probe_history':summarize(history,scope), 'deduplication':dedup_audit,
            'regions':{r:{'count':len(current['regions'][r]['nodes']),'udp_dns_ok':sum(n['udp_dns_ok'] for n in current['regions'][r]['nodes'])} for r in REGIONS},
            'quality':'Two HTTPS exit observations and explicit country database lookup; same IP and country required; global exit IP dedupe; UDP DNS test only; CI latency not phone latency.',
            'quality_v3':summarize_quality(verified,selected)}
    if not nodes:
        report['retained_previous_subscription']=True
        # The previous published configuration stays intact. Only diagnostic
        # observations are changed; a failed refresh is still observable.
        atomic(state,json.dumps({**prev,'probe_history':history},ensure_ascii=False,indent=2))
        atomic(out/'status.json',json.dumps(report,ensure_ascii=False,indent=2))
        log_report(report); print('No verified nodes; previous subscription preserved'); return 0
    encoded=base64.b64encode(('\n'.join(nodes)+'\n').encode()).decode()
    atomic(out/'subscription.txt',encoded+'\n'); atomic(state,json.dumps(current,ensure_ascii=False,indent=2)); atomic(out/'status.json',json.dumps(report,ensure_ascii=False,indent=2))
    log_report(report); return 0

if __name__=='__main__': raise SystemExit(main())
