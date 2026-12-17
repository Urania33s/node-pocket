import unittest, base64, json
from update import parse, decode_feed, select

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
        rows=[parse(make(i,host=f'n{i}.example.org')) for i in range(25)]; state,_=select([('a',rows,None)],{},'now'); self.assertEqual(len(state['regions']['US']['nodes']),15)
    def test_host_cap(self):
        rows=[parse(make(i)) for i in range(10)]; state,_=select([('a',rows,None)],{},'now'); self.assertEqual(len(state['regions']['US']['nodes']),3)
if __name__=='__main__': unittest.main()
