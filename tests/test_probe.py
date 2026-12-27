import unittest, subprocess
from unittest.mock import patch
from probe import outbound,parse_trace,parse_country,rank_verified,relabel,config_for,request_failure,probe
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
if __name__=='__main__': unittest.main()
