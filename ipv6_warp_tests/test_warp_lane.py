import os
import pathlib
import tempfile
import unittest
import json
import subprocess
import time
from unittest.mock import patch
from update import parse
import ipv6_warp_update as lane

class TestWarpLane(unittest.TestCase):
    def test_expanded_catalog_whitelist(self):
        self.assertEqual(len(lane.EXPANDED),10)
        self.assertTrue(all('raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/' in url for region,url in lane.EXPANDED.values()))
    def test_warp_trace(self):
        for warp,ip,expected in [('off','2606:4700:4700::1111',None),('on','8.8.8.8',None),
                                  ('on','2606:4700:4700::1111','2606:4700:4700::1111')]:
            with patch('ipv6_warp_update.subprocess.run',return_value=subprocess.CompletedProcess([],0,stdout=f'ip={ip}\nwarp={warp}\n'.encode())):
                self.assertEqual(lane.warp_trace(),expected)
    def test_no_candidates_or_no_route_preserves_outputs(self):
        old=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.chdir(tmp)
                pathlib.Path('public').mkdir()
                lane.SUBSCRIPTION.write_text('old')
                pathlib.Path('public/subscription.txt').write_text('main')
                p=pathlib.Path('prepared.json')
                data={'created_at':int(time.time()),'picked':[],'discovery':{},'sources':{}}
                p.write_text(json.dumps(data))
                with patch('ipv6_warp_update.warp_trace') as trace:
                    self.assertEqual(lane.verify(p),0);trace.assert_not_called()
                self.assertEqual(json.loads(lane.STATUS.read_text())['status'],'no_eligible_ipv6_candidates')
                data['picked']=[[parse('vless://id@example.org:443#JP'),'2606:4700:4700::1111']]
                p.write_text(json.dumps(data))
                with patch('ipv6_warp_update.warp_trace',return_value=None),patch('ipv6_warp_update.probe') as probe:
                    self.assertEqual(lane.verify(p),0);probe.assert_not_called()
                self.assertEqual(json.loads(lane.STATUS.read_text())['status'],'warp_ipv6_route_unavailable')
                self.assertEqual(lane.SUBSCRIPTION.read_text(),'old')
                self.assertEqual(pathlib.Path('public/subscription.txt').read_text(),'main')
        finally:os.chdir(old)
    def test_warp_route_lost_discard(self):
        old=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.chdir(tmp)
                p=pathlib.Path('prepared.json')
                p.write_text(json.dumps({'created_at':int(time.time()),'picked':[[parse('vless://id@example.org:443#JP'),'2606:4700:4700::1111']], 'discovery':{},'sources':{}}))
                with patch('ipv6_warp_update.warp_trace',side_effect=['2606:4700:4700::1111', None]),patch.dict(os.environ,{'SING_BOX':'fixture'}),patch('ipv6_warp_update.probe',return_value=(None,'https_timeout')):
                    self.assertEqual(lane.verify(p),0)
                self.assertEqual(json.loads(lane.STATUS.read_text())['status'],'warp_ipv6_route_lost')
                self.assertFalse(lane.SUBSCRIPTION.exists())
        finally:os.chdir(old)
    def test_only_real_pass_is_published(self):
        old=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.chdir(tmp)
                pathlib.Path('public').mkdir()
                pathlib.Path('public/subscription.txt').write_text('main')
                node=parse('vless://id@example.org:443#JP')
                p=pathlib.Path('prepared.json')
                p.write_text(json.dumps({'created_at':int(time.time()),'picked':[[node,'2606:4700:4700::1111']], 'discovery':{},'sources':{}}))
                verified={**node,'region':'JP','exit_ip':'8.8.8.8','endpoint_family':6,'exit_family':4,
                          'protocol':'vless','reality':False,'https_median_ms':123,'https_spread_ms':5,
                          'udp_dns_ok':False,'services':{}}
                with patch('ipv6_warp_update.warp_trace',return_value='2606:4700:4700::2222'),patch.dict(os.environ,{'SING_BOX':'fixture'}),patch('ipv6_warp_update.probe',return_value=(verified,None)) as probe:
                    self.assertEqual(lane.verify(p),0)
                    self.assertEqual(probe.call_args.kwargs['pinned_ipv6'],'2606:4700:4700::1111')
                import base64
                self.assertIn('example.org',base64.b64decode(lane.SUBSCRIPTION.read_text()).decode())
                self.assertEqual(json.loads(lane.STATUS.read_text())['status'],'published')
                self.assertEqual(pathlib.Path('public/subscription.txt').read_text(),'main')
        finally:os.chdir(old)
if __name__=='__main__':unittest.main()
