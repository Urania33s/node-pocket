import unittest, base64, json, urllib.error, socket
from unittest.mock import patch, MagicMock
from update import parse, decode_feed, select, configuration_fingerprint, deduplicate_publication, fetch, observation_scope, summarize_quality

def make(i=1, host='example.org', name='🇺🇸 US'):
    from urllib.parse import quote
    return f'vless://00000000-0000-4000-8000-{i:012d}@{host}:443?security=tls#{quote(name)}'

class Tests(unittest.TestCase):
    def test_decode(self):
        s=make(); self.assertEqual(decode_feed(base64.b64encode(s.encode()).decode()),[s]); self.assertEqual(decode_feed(s),[s])
    def test_dedupe(self):
        self.assertEqual(parse(make(name='美国'))['id'],parse(make(name='US'))['id'])
    def test_region(self):
        self.assertEqual(parse(make(name='日本'))['region'],'JP'); self.assertIsNone(parse(make(name='unknown')))
    def test_security(self):
        self.assertIsNone(parse(make(host='127.0.0.1'))); self.assertIsNone(parse(make().replace('security=tls','security=tls&allowInsecure=1')))
    def test_vmess(self):
        cfg={'add':'example.org','port':'443','id':'sample','ps':'🇨🇦 CA'}
        a='vmess://'+base64.b64encode(json.dumps(cfg).encode()).decode(); self.assertEqual(parse(a)['region'],'CA')
    def test_outage(self):
        rows=[parse(make(i,host=f'n{i}.example.org')) for i in range(5)]; old,_=select([('a',rows,None)],{},'first'); new,report=select([('a',[],'Timeout')],old,'second'); self.assertEqual(old,new); self.assertTrue(report['regions']['US']['retained'])
    def test_cap(self):
        rows=[parse(make(i,host=f'n{i}.example.org')) for i in range(25)]; state,_=select([('a',rows,None)],{},'now'); self.assertEqual(len(state['regions']['US']['nodes']),10)
    def test_host_cap(self):
        rows=[parse(make(i)) for i in range(10)]; state,_=select([('a',rows,None)],{},'now'); self.assertEqual(len(state['regions']['US']['nodes']),3)

    def test_publication_dedup_across_groups_and_refresh(self):
        a=make(name='first')
        b=make(name='renamed')
        different=make(name='first').replace('security=tls','security=tls&type=ws')
        self.assertEqual(configuration_fingerprint(a),configuration_fingerprint(b))
        self.assertNotEqual(configuration_fingerprint(a),configuration_fingerprint(different))
        state={'regions':{'US':{'nodes':[{'uri':a}],'last_good':'now'},'CA':{'nodes':[{'uri':b},{'uri':different}],'last_good':'now'}}}
        clean,audit=deduplicate_publication(state)
        self.assertEqual(audit,{'version':1,'input_count':3,'retained_count':2,'duplicates_removed':1})
        self.assertEqual([n['uri'] for n in clean['regions']['CA']['nodes']],[different])
        self.assertEqual(len(clean['deduplication']['fingerprints']),2)
        # No saved local state is needed to make the same decision next time.
        self.assertEqual(deduplicate_publication(state),(clean,audit))
        lone={'regions':{'CA':{'nodes':[{'uri':b}],'last_good':'later'}}}
        self.assertEqual(deduplicate_publication(lone)[1]['retained_count'],1)
        self.assertEqual(deduplicate_publication(clean)[1]['duplicates_removed'],0)
    def test_publication_vmess_labels_only(self):
        config={'add':'example.org','port':'443','id':'sample','ps':'first','path':'/one'}
        encode=lambda cfg:'vmess://'+base64.b64encode(json.dumps(cfg).encode()).decode()
        a=encode(config); b=encode({**config,'ps':'renamed'})
        c=encode({**config,'path':'/two'})
        self.assertEqual(configuration_fingerprint(a),configuration_fingerprint(b))
        self.assertNotEqual(configuration_fingerprint(a),configuration_fingerprint(c))
    def test_publication_preserves_repeated_query_order(self):
        a=make().replace('security=tls','x=1&x=2')
        b=make().replace('security=tls','x=2&x=1')
        self.assertNotEqual(configuration_fingerprint(a),configuration_fingerprint(b))

    def test_feed_failures(self):
        with patch('urllib.request.urlopen',side_effect=urllib.error.URLError(socket.gaierror('lookup'))):
            self.assertEqual(fetch('sample',('US','https://example.org'))[2],'feed_dns_failed')
        with patch('urllib.request.urlopen',side_effect=urllib.error.HTTPError('https://example.org',404,'missing',{},None)):
            self.assertEqual(fetch('sample',('US','https://example.org'))[2],'feed_http_404')
        response=MagicMock()
        response.__enter__.return_value=response
        response.geturl.return_value='https://example.org'
        response.read.return_value=b''
        with patch('urllib.request.urlopen',return_value=response):
            self.assertEqual(fetch('sample',('US','https://example.org'))[2],'feed_no_eligible_entries')
        response.read.return_value=b'!!!'
        with patch('urllib.request.urlopen',return_value=response):
            self.assertEqual(fetch('sample',('US','https://example.org'))[2],'feed_invalid_payload')

    def test_observation_scope(self):
        import os
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'true','NODE_POCKET_LOCAL_NETWORK':'direct'},clear=True):
            self.assertEqual(observation_scope(),'github_actions')
        with patch.dict(os.environ,{'NODE_POCKET_LOCAL_NETWORK':'direct'},clear=True):
            self.assertEqual(observation_scope(),'local_declared_direct')
        with patch.dict(os.environ,{'NODE_POCKET_LOCAL_NETWORK':'upstream_vpn'},clear=True):
            self.assertEqual(observation_scope(),'local_declared_upstream_vpn')
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(observation_scope(),'local')

    def test_quality_does_not_expose_configuration(self):
        n={'id':'a'*24,'region':'US','uri':'do-not-print','host':'do-not-print','exit_ip':'8.8.8.8',
           'endpoint_family':4,'exit_family':6,'protocol':'vless','reality':True,
           'https_median_ms':180,'udp_dns_ok':True,
           'services':{'google':{'http_code':204,'status':'http_2xx','ms':110},
                       'gemini':{'http_code':403,'status':'http_4xx','ms':200}}}
        data=summarize_quality([n],[n])
        self.assertEqual(data['selected']['exit_ipv6'],1)
        self.assertEqual(data['selected']['services']['gemini'],{'http_4xx':1})
        self.assertEqual(data['selected']['services']['chatgpt'],{'not_tested':1})
        self.assertNotIn('do-not-print',json.dumps(data))
        self.assertNotIn('8.8.8.8',json.dumps(data))

    def test_main_success_keeps_service_errors_as_diagnostics(self):
        import os, pathlib, tempfile
        from update import main
        profile=parse(make())
        n={**profile,'exit_ip':'8.8.8.8','endpoint_family':4,'exit_family':4,
           'protocol':'vless','reality':False,'https_median_ms':180,'https_spread_ms':10,'udp_dns_ok':True,
           'services':{'gemini':{'status':'http_4xx','http_code':403,'ms':120}}}
        observations=[{'id':n['id'],'result':'passed','udp_dns_ok':True,
                       'endpoint_family':4,'exit_family':4,'services':n['services']}]
        before=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as d:
                os.chdir(d)
                with (
                    patch('update.fetch',return_value=('fixture',[profile],None)),
                    patch('probe.verified_candidates',return_value=([n],{'attempted':1,'passed':1,'failures':{}},observations)),
                    patch.dict(os.environ,{'SING_BOX':'fixture','GITHUB_ACTIONS':'true'}),
                    patch('builtins.print')
                ):
                    self.assertEqual(main(),0)
                public=pathlib.Path('public')
                report=json.loads((public/'status.json').read_text())
                self.assertEqual(report['regions']['US']['count'],1)
                self.assertEqual(report['quality_v3']['selected']['services']['gemini'],{'http_4xx':1})
                self.assertEqual(report['quality_v3']['selected_nodes'][0]['stability']['observed_passes'],1)
                payload=base64.b64decode((public/'subscription.txt').read_text()).decode()
                self.assertEqual(configuration_fingerprint(payload.strip()),configuration_fingerprint(profile['uri']))
        finally: os.chdir(before)

if __name__=='__main__': unittest.main()
