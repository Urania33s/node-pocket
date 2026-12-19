import unittest
from probe import outbound,parse_trace,parse_country,rank_verified,relabel,config_for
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
if __name__=='__main__': unittest.main()
