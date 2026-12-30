import unittest, subprocess
from unittest.mock import patch
from probe import outbound,parse_trace,parse_country,rank_verified,relabel,config_for,request_failure,probe,service_check,safe_resolve,IPv6RouteUnavailable,ipv6_candidate,verified_candidates
from update import parse
class ProbeTests(unittest.TestCase):
    def test_vless(self):
        x=outbound('vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=ws&host=example.org&path=%2Fws')
        self.assertEqual(x['transport']['path'],'/ws')
        self.assertFalse(x['tls']['insecure'])
        self.assertEqual(config_for(x,12345)['route']['final'],'candidate')
    def test_geo(self):
        self.assertEqual(parse_trace('ip=8.8.8.8\nloc=US'),parse_country('{"ip":"8.8.8.8","country":"US"}'))
        self.assertEqual(parse('vless://id@example.org:443#TW')['region'],'TW')
        self.assertEqual(parse('vless://id@example.org:443#KR')['region'],'KR')
    def test_rank(self):
        n={'id':'a','uri':'vless://id@example.org:443#old','region':'JP','exit_ip':'8.8.8.8','https_median_ms':100,'https_spread_ms':10,'udp_dns_ok':False}
        m={**n,'id':'b','region':'US','udp_dns_ok':True,'https_median_ms':120}
        state=rank_verified([n,m],('US','JP'),10,'now')
        self.assertEqual(len(state['regions']['JP']['nodes']),0)
        self.assertEqual(state['regions']['US']['nodes'][0]['id'],'b')
        self.assertIn('US%20',relabel(m))
    def test_unsupported(self):
        with self.assertRaises(ValueError): outbound('vless://id@example.org:443?type=xhttp')
    def test_diagnostic_categories(self):
        for code, expected in [(6,'https_target_dns'),(7,'https_connect_failed'),(28,'https_timeout'),(60,'https_certificate_error'),(97,'https_proxy_handshake')]:
            self.assertEqual(request_failure(subprocess.CalledProcessError(code,[' curl'])),expected)
        self.assertEqual(request_failure(subprocess.TimeoutExpired('curl',1)),'https_timeout')
        self.assertEqual(request_failure(ValueError('bad reply')),'https_response_invalid')
    def test_early_failure_classification(self):
        self.assertEqual(probe({'uri':'vless://id@example.org:443?type=xhttp'},'unused',('US',))[1],'invalid_or_unsupported_config')
        node={'uri':'vless://id@example.org:443'}
        with patch('probe.safe_resolve',side_effect=OSError('dns')):
            self.assertEqual(probe(node,'unused',('US',))[1],'endpoint_dns_failed')
        with patch('probe.safe_resolve',side_effect=ValueError('nonpublic')):
            self.assertEqual(probe(node,'unused',('US',))[1],'endpoint_not_public')
        with patch('probe.safe_resolve',side_effect=IPv6RouteUnavailable()):
            self.assertEqual(probe(node,'unused',('US',))[1],'endpoint_ipv6_route_unavailable')

    def test_ipv6_resolution_and_dual_stack_fallback(self):
        import socket
        v4=(socket.AF_INET,socket.SOCK_STREAM,6,'',('8.8.8.8',443))
        v6=(socket.AF_INET6,socket.SOCK_STREAM,6,'',('2001:4860:4860::8888',443,0,0))
        with patch('probe.socket.getaddrinfo',return_value=[v4,v6]):
            with patch('probe.ipv6_route_available',return_value=True):
                self.assertEqual(safe_resolve('example.org',443),v6[4][0])
            with patch('probe.ipv6_route_available',return_value=False):
                self.assertEqual(safe_resolve('example.org',443),v4[4][0])
        with patch('probe.socket.getaddrinfo',return_value=[v6]),patch('probe.ipv6_route_available',return_value=False):
            with self.assertRaises(IPv6RouteUnavailable): safe_resolve('example.org',443)
        private=(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))
        with patch('probe.socket.getaddrinfo',return_value=[v6,private]):
            with self.assertRaises(ValueError): safe_resolve('example.org',443)

    def test_service_http_status_without_login_or_redirect(self):
        for status in (204,302,403,429,503):
            with patch('probe.subprocess.run',return_value=subprocess.CompletedProcess([],0,stdout=str(status).encode())) as run:
                result=service_check(12345,'https://gemini.google.com/')
                self.assertEqual(result['http_code'],status)
                self.assertEqual(result['status'],f'http_{status//100}xx')
                args=run.call_args.args[0]
                self.assertIn('socks5h://127.0.0.1:12345',args)
                self.assertIn('--head',args)
                self.assertNotIn('--location',args)
                self.assertNotIn('--insecure',args)
                self.assertNotIn('--fail',args)
        with patch('probe.subprocess.run',side_effect=subprocess.CalledProcessError(28,'curl')):
            self.assertEqual(service_check(1,'https://gemini.google.com/')['status'],'https_timeout')
        with patch('probe.subprocess.run',return_value=subprocess.CompletedProcess([],0,stdout=b'000')):
            self.assertEqual(service_check(1,'https://gemini.google.com/')['status'],'https_response_invalid')

    def test_stability_beats_low_latency_and_ipv6_priority(self):
        n={'id':'a','uri':'vless://id@example.org:443#old','region':'JP','exit_ip':'8.8.8.8',
           'https_median_ms':300,'https_spread_ms':10,'udp_dns_ok':True,'endpoint_family':4,'exit_family':4,
           'stability':{'recent_success_samples':4,'observed_success_rate':1.0,'recent_success_span_hours':20}}
        fresh={**n,'id':'b','exit_ip':'8.8.4.4','https_median_ms':80,'endpoint_family':6,
               'stability':{'recent_success_samples':1,'observed_success_rate':1.0}}
        self.assertEqual(rank_verified([fresh,n],('JP',),1,'now')['regions']['JP']['nodes'][0]['id'],'a')
        ipv6={**fresh,'stability':n['stability'],'exit_family':6}
        self.assertEqual(rank_verified([n,ipv6],('JP',),1,'now')['regions']['JP']['nodes'][0]['id'],'b')
        self.assertIn('IPv6%20exit',relabel(ipv6))
        self.assertTrue(ipv6_candidate({'host':'2001:4860:4860::8888'}))
        self.assertFalse(ipv6_candidate({'host':'example.org','uri':'#IPv6'}))

    def test_ipv6_candidates_and_other_tiers_are_sampled(self):
        rows=[]
        for i in range(10):
            rows.append(parse(f'vless://id{i}@[2001:4860:4860::{i+10}]:443#US'))
            rows.append(parse(f'vless://id{i}@n{i}.example.org:443?security=reality#US'))
            rows.append(parse(f'vless://id{i}@m{i}.example.org:443#US'))
        seen=[]
        def fake_probe(node,binary,regions):
            seen.append(node)
            return None,'https_timeout'
        with patch('probe.probe',side_effect=fake_probe):
            _,checks,_=verified_candidates([('fixture',rows,None)],('US',),{},'unused',per_region=7,workers=1)
        self.assertEqual(checks['attempted'],7)
        self.assertEqual(sum(ipv6_candidate(n) for n in seen),4)
        self.assertTrue(any('reality' in n['uri'] for n in seen))
        self.assertTrue(any('m' in n['host'][0] for n in seen))
if __name__=='__main__': unittest.main()
