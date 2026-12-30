"""Bounded, independent proxy checks; no account credentials or user traffic."""
import base64, concurrent.futures, ipaddress, json, os, pathlib, random, shutil, socket, statistics, struct, subprocess, tempfile, time
from urllib.parse import urlsplit, parse_qsl, unquote
from history import SERVICE_NAMES, ENVIRONMENT_SKIPS

SERVICE_URLS = {
    'google': 'https://www.google.com/generate_204',
    'chatgpt': 'https://chatgpt.com/',
    'gemini': 'https://gemini.google.com/',
}

class IPv6RouteUnavailable(OSError):
    pass

def b64(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)).decode()

def outbound(uri):
    p=urlsplit(uri); kind=p.scheme.lower()
    if kind=='vmess':
        v=json.loads(b64(uri.split('://',1)[1]))
        host=v['add']; port=int(v['port']); q={'type':v.get('net','tcp'),'host':v.get('host',''),'path':v.get('path',''),'sni':v.get('sni',''),'fp':v.get('fp',''),'security':v.get('tls',''),'alpn':v.get('alpn','')}
        ob={'type':kind,'uuid':v['id'],'security':v.get('scy') or 'auto','alter_id':int(v.get('aid') or 0)}
        if v.get('type') not in (None,'','none','tcp'): raise ValueError('unsupported vmess header')
    else:
        host=p.hostname; port=p.port; q=dict(parse_qsl(p.query))
        if kind=='vless':
            if q.get('encryption','none')!='none': raise ValueError('unsupported encryption')
            ob={'type':kind,'uuid':unquote(p.username or '')}
            if q.get('flow'): ob['flow']=q['flow']
        elif kind=='trojan':
            ob={'type':kind,'password':unquote(p.username or '')}
        elif kind=='ss':
            if q.get('plugin'): raise ValueError('unsupported plugin')
            user=unquote(p.username or '')
            auth=user+':'+unquote(p.password) if p.password is not None else b64(user)
            method,password=auth.split(':',1)
            ob={'type':'shadowsocks','method':method,'password':password}
        else: raise ValueError('unsupported scheme')
    if not host or not port: raise ValueError('missing endpoint')
    if any(str(q.get(k,'')).lower() in ('1','true','yes') for k in ('allowInsecure','insecure','skip-cert-verify')): raise ValueError('insecure')
    ob.update(server=host,server_port=port,tag='candidate')
    security=q.get('security','').lower()
    if kind=='trojan' and security not in ('','tls','reality'): raise ValueError('unsupported TLS')
    if kind!='ss' and (security in ('tls','reality') or kind=='trojan'):
        tls={'enabled':True,'server_name':q.get('sni') or host,'insecure':False}
        if q.get('alpn'): tls['alpn']=q['alpn'].split(',')
        if q.get('fp'): tls['utls']={'enabled':True,'fingerprint':q['fp']}
        if security=='reality':
            tls['utls']={'enabled':True,'fingerprint':q.get('fp') or 'chrome'}
            tls['reality']={'enabled':True,'public_key':q['pbk'],'short_id':q.get('sid','')}
        ob['tls']=tls
    transport=q.get('type','tcp').lower()
    if q.get('headerType') not in (None,'','none'): raise ValueError('unsupported header')
    if transport in ('ws','httpupgrade'):
        ob['transport']={'type':transport,'path':q.get('path') or '/'}
        if q.get('host'):
            if transport=='httpupgrade': ob['transport']['host']=q['host']
            else: ob['transport']['headers']={'Host':q['host']}
        if transport=='ws' and '?ed=' in ob['transport']['path']:
            path,ed=ob['transport']['path'].split('?ed=',1)
            ob['transport'].update(path=path,max_early_data=int(ed),early_data_header_name='Sec-WebSocket-Protocol')
    elif transport=='grpc':
        ob['transport']={'type':'grpc','service_name':q.get('serviceName') or q.get('path') or ''}
    elif transport not in ('tcp','raw',''): raise ValueError('unsupported transport')
    return ob

def ipv6_route_available():
    """Check the local IPv6 route without sending a packet.

    Having a route does not guarantee that the next connection will succeed.
    """
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.connect(('2001:4860:4860::8888',53,0,0))
        return True
    except OSError:
        return False

def safe_resolve(host, port):
    addresses={item[4][0] for item in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
        raise ValueError('non-public endpoint')
    v4=sorted(a for a in addresses if ipaddress.ip_address(a).version==4)
    v6=sorted(a for a in addresses if ipaddress.ip_address(a).version==6)
    if v6 and ipv6_route_available(): return v6[0]
    if v4: return v4[0]
    raise IPv6RouteUnavailable('no local IPv6 route')

def config_for(ob,port):
    return {'log':{'level':'error'},'inbounds':[{'type':'mixed','tag':'local','listen':'127.0.0.1','listen_port':port}], 'outbounds':[ob], 'route':{'final':'candidate'}}

def request(port, address):
    start=time.monotonic()
    r=subprocess.run(['curl','--disable','--silent','--show-error','--fail','--noproxy','','--proxy',f'socks5h://127.0.0.1:{port}','--connect-timeout','5','--max-time','9','--max-filesize','16384',address],capture_output=True,timeout=11,check=True)
    return r.stdout.decode(),round((time.monotonic()-start)*1000)

def parse_trace(raw):
    d=dict(x.split('=',1) for x in raw.splitlines() if '=' in x)
    return str(ipaddress.ip_address(d['ip'])),d['loc'].upper()

def parse_country(raw):
    d=json.loads(raw)
    return str(ipaddress.ip_address(d['ip'])),d['country'].upper()

def recvn(sock,n):
    result=b''
    while len(result)<n:
        data=sock.recv(n-len(result))
        if not data: raise OSError('EOF')
        result+=data
    return result

def check_udp(port):
    # SOCKS5 UDP ASSOCIATE, send one DNS question via the proxy; not a WebRTC test.
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=3) as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1',0)); udp.settimeout(4)
            tcp.sendall(b'\x05\x01\x00')
            if recvn(tcp,2)!=b'\x05\x00': return False
            tcp.sendall(b'\x05\x03\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',udp.getsockname()[1]))
            head=recvn(tcp,4)
            if head[:3]!=b'\x05\x00\x00' or head[3]!=1: return False
            relay=socket.inet_ntoa(recvn(tcp,4)); relay_port=struct.unpack('!H',recvn(tcp,2))[0]
            if relay not in ('0.0.0.0','127.0.0.1'): return False
            tid=random.randrange(65536)
            dns=struct.pack('!HHHHHH',tid,0x0100,1,0,0,0)+b'\x07example\x03com\x00\x00\x01\x00\x01'
            packet=b'\x00\x00\x00\x01'+socket.inet_aton('1.1.1.1')+b'\x00\x35'+dns
            udp.sendto(packet,('127.0.0.1',relay_port))
            reply,src=udp.recvfrom(4096)
            return src[1]==relay_port and len(reply)>=22 and reply[:4]==b'\x00\x00\x00\x01' and reply[4:8]==socket.inet_aton('1.1.1.1') and reply[8:10]==b'\x00\x35' and reply[10:12]==struct.pack('!H',tid) and bool(reply[12]&0x80)
    except (OSError,ValueError,struct.error): return False

def request_failure(error):
    """Report observable failure categories, not a guessed root cause.

    curl traverses the local SOCKS listener, so its connection and DNS errors
    can refer to the listener, proxy, or target. Keep the labels conservative.
    Never persist stderr: it can include sensitive endpoint information.
    """
    if isinstance(error, subprocess.TimeoutExpired):
        return 'https_timeout'
    if isinstance(error, subprocess.CalledProcessError):
        return {5:'https_proxy_dns', 6:'https_target_dns',
                7:'https_connect_failed', 22:'https_http_error',
                28:'https_timeout', 35:'https_tls_error',
                60:'https_certificate_error', 97:'https_proxy_handshake'}.get(
                    error.returncode, 'https_request_failed')
    if isinstance(error, (ValueError, KeyError, TypeError, UnicodeError)):
        return 'https_response_invalid'
    return 'https_request_failed'

def service_check(port, address):
    """One public, unauthenticated HEAD, via the candidate only.

    Do not follow redirects, send credentials, store HTML or infer account
    availability from the response. A 403 or 429 still proves an HTTP reply.
    """
    start=time.monotonic()
    try:
        response=subprocess.run(
            ['curl','--disable','--silent','--show-error','--head',
             '--noproxy','','--proxy',f'socks5h://127.0.0.1:{port}',
             '--connect-timeout','4','--max-time','6',
             '--output',os.devnull,'--write-out','%{http_code}',address],
            capture_output=True,timeout=8,check=True)
        raw=response.stdout.decode('ascii').strip()
        if len(raw)!=3 or not raw.isdigit() or not 100<=int(raw)<=599:
            raise ValueError('no HTTP status')
        code=int(raw)
        return {'status':f'http_{code//100}xx','http_code':code,
                'ms':round((time.monotonic()-start)*1000)}
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError) as error:
        return {'status':request_failure(error),'http_code':None,
                'ms':round((time.monotonic()-start)*1000)}

def check_services(port):
    return {name:service_check(port,SERVICE_URLS[name]) for name in SERVICE_NAMES}


def probe(node,binary,regions,*,pinned_ipv6=None):
    proc=None
    try:
        try:
            ob=outbound(node['uri'])
        except (ValueError, KeyError, TypeError, UnicodeError, AttributeError):
            return None,'invalid_or_unsupported_config'
        try:
            if pinned_ipv6 is None:
                ob['server']=safe_resolve(ob['server'],ob['server_port'])
            else:
                address=ipaddress.IPv6Address(pinned_ipv6)
                if not address.is_global or address.ipv4_mapped or address.scope_id:
                    raise ValueError('non-public IPv6 endpoint')
                ob['server']=str(address)
        except IPv6RouteUnavailable:
            return None,'endpoint_ipv6_route_unavailable'
        except OSError:
            return None,'endpoint_dns_failed'
        except ValueError:
            return None,'endpoint_not_public'
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1',0)); port=reserve.getsockname()[1]
        with tempfile.TemporaryDirectory(prefix='node-pocket-') as folder:
            path=pathlib.Path(folder)/'config.json'
            path.write_text(json.dumps(config_for(ob,port)),encoding='utf-8')
            try:
                proc=subprocess.Popen([binary,'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            except OSError:
                return None,'core_start'
            try:
                for _ in range(20):
                    if proc.poll() is not None: return None,'core_start'
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.1): break
                    except OSError: time.sleep(.1)
                else: return None,'core_start'
                records=[]; errors=[]
                for index in range(3):
                    if index==1 and not records: break
                    endpoint,parser=('https://api.country.is/'+records[0][0],parse_country) if index==1 else ('https://www.cloudflare.com/cdn-cgi/trace',parse_trace)
                    try:
                        raw,ms=request(port,endpoint); ip,region=parser(raw)
                        if not ipaddress.ip_address(ip).is_global: raise ValueError('nonpublic exit')
                        records.append((ip,region,ms))
                    except (OSError,ValueError,KeyError,TypeError,UnicodeError,subprocess.SubprocessError) as error:
                        errors.append(request_failure(error))
                if len(records)!=3:
                    return None,errors[0] if errors else 'https_unstable'
                if len({(ip,region) for ip,region,_ in records})!=1: return None,'exit_disagreement'
                ip,region,_=records[0]
                if region not in regions: return None,'region_excluded'
                ms=[r[2] for r in records]
                return {**node,'region':region,'exit_ip':ip,
                        'endpoint_family':ipaddress.ip_address(ob['server']).version,
                        'exit_family':ipaddress.ip_address(ip).version,
                        'protocol':ob['type'],
                        'reality':bool(ob.get('tls',{}).get('reality',{}).get('enabled')),
                        'https_median_ms':round(statistics.median(ms)),'https_spread_ms':max(ms)-min(ms),
                        'https_samples':3,'udp_dns_ok':check_udp(port),
                        'services':check_services(port)},None
            finally:
                if proc.poll() is None: proc.terminate()
                try: proc.wait(timeout=2)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    except (OSError,ValueError,KeyError,TypeError,UnicodeError,subprocess.SubprocessError): return None,'local_setup_or_probe_failed'

def ipv6_candidate(node, prior=None):
    """Prefer observed IPv6 or a literal IPv6 endpoint, never the display name."""
    if prior and 6 in (prior.get('endpoint_family'), prior.get('exit_family')): return True
    try: return ipaddress.ip_address(node['host']).version==6
    except (ValueError,TypeError,KeyError): return False

def reality_candidate(node):
    try:
        p=urlsplit(node['uri'])
        return p.scheme.lower()=='vless' and dict(parse_qsl(p.query)).get('security','').lower()=='reality'
    except (ValueError,TypeError,KeyError): return False

def verified_candidates(results,regions,previous,binary,per_region=24,workers=10):
    import collections
    per_region=max(1,min(24,per_region))
    workers=max(1,min(10,workers))
    pools={r:{} for r in regions}
    prev={n['id']:n for v in previous.get('regions',{}).values() for n in v.get('nodes',[]) if n.get('exit_ip')}
    for source,rows,error in results:
        for rank,n in enumerate(rows):
            p=pools[n['region']]
            item=p.setdefault(n['id'],{**n,'sources':[],'rank':rank})
            item['sources'].append(source); item['rank']=min(item['rank'],rank)
    candidates=[]
    for pool in pools.values():
        # Retest previous verified nodes first; rotate fresh candidates hourly.
        hour=int(time.time()//3600)
        ordered=sorted(pool.values(),key=lambda n:(n['id'] not in prev,
            not ipv6_candidate(n,prev.get(n['id'])),not reality_candidate(n),
            -len(n['sources']),n['rank'],n['id']))
        known=[n for n in ordered if n['id'] in prev]
        fresh=[n for n in ordered if n['id'] not in prev]
        # Rotate within priority tiers, so rotation cannot erase the IPv6
        # preference. Reserve some discovery capacity for other candidates.
        tiers=[[],[],[]]
        for n in fresh:
            tiers[0 if ipv6_candidate(n) else 1 if reality_candidate(n) else 2].append(n)
        for i,tier in enumerate(tiers):
            if tier:
                offset=(hour*max(1,per_region-len(known)))%len(tier)
                tiers[i]=tier[offset:]+tier[:offset]
        # Keep 4:2:1 priority weighting while exploring all tiers.
        rotating=[]
        from collections import deque
        queues=[deque(tier) for tier in tiers]
        while any(queues):
            for i in (0,0,1,0,1,0,2):
                if queues[i]: rotating.append(queues[i].popleft())
        # Keep an exploration budget even if many old configurations were
        # supplied under the same advertised country.
        reserve=min(len(rotating),max(1,per_region//4)) if rotating else 0
        keep=max(0,per_region-reserve)
        ordered=known[:keep]+rotating+known[keep:]
        counts=collections.Counter()
        for n in ordered:
            if counts[n['host']]>=2: continue
            counts[n['host']]+=1
            candidates.append(n)
            if sum(counts.values())>=per_region: break
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        checked=list(executor.map(lambda n:probe(n,binary,regions),candidates))
    failures=collections.Counter(error for n,error in checked if error)
    observations = []
    for candidate,(result,error) in zip(candidates,checked):
        row={'id':candidate['id'],'result':'passed' if result is not None else (error or 'unknown'),
             'udp_dns_ok':result['udp_dns_ok'] if result is not None else None}
        if result is not None:
            row.update({k:result[k] for k in ('endpoint_family','exit_family','services') if k in result})
        observations.append(row)
    return [n for n,error in checked if n],{'attempted':len(candidates),
            'passed':sum(n is not None for n,e in checked),'failures':dict(failures),
            'environment_skipped':sum(failures.get(e,0) for e in ENVIRONMENT_SKIPS)},observations

def rank_verified(nodes,regions,limit,now):
    def rank(n):
        stats=n.get('stability',{})
        rate=stats.get('observed_success_rate') or 0
        passes=stats.get('recent_success_samples',0)
        # Avoid assigning a perfect reliability score to a one-off success.
        stable=2 if passes>=3 and rate>=.8 else 1 if passes>=2 and rate>=.6 else 0
        ipv6=6 in (n.get('endpoint_family'),n.get('exit_family'))
        services=n.get('services',{})
        good=sum(s.get('status')=='http_2xx' for s in services.values())
        # No HTTP result is treated as authenticated service availability.
        # A 403/429 is not grounds for discarding a transport-verified node.
        return (-stable,not ipv6,-good,not n.get('reality',False),not n['udp_dns_ok'],
                -min(stats.get('recent_success_span_hours',0),168),
                n['https_median_ms']+n['https_spread_ms']//2,n['id'])
    ordered=sorted(nodes,key=rank); seen=set(); result={r:[] for r in regions}
    for n in ordered:
        if n['exit_ip'] in seen or len(result[n['region']])>=limit: continue
        seen.add(n['exit_ip']); result[n['region']].append(n)
    return {'regions':{r:{'nodes':result[r],'last_good':now if result[r] else None} for r in regions}}

def relabel(node):
    from urllib.parse import quote
    name=f"{node['region']} | {node['https_median_ms']}ms CI | {'UDP DNS OK' if node['udp_dns_ok'] else 'UDP unverified'}"
    if node.get('endpoint_family')==6: name+=' | IPv6 endpoint'
    if node.get('exit_family')==6: name+=' | IPv6 exit'
    uri=node['uri']
    if uri.startswith('vmess://'):
        obj=json.loads(b64(uri.split('://',1)[1])); obj['ps']=name
        return 'vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()
    return uri.split('#',1)[0]+'#'+quote(name)
