import os
import pathlib
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import ipv6_update as lane
from probe import probe
from update import parse

class IPv6LaneTests(unittest.TestCase):
    def test_address_rules(self):
        for addr in ('::1','fe80::1','fd00::1','::ffff:8.8.8.8','8.8.8.8'):
            self.assertFalse(lane.valid_ipv6(addr))
        self.assertTrue(lane.valid_ipv6('2606:4700:4700::1111'))

    def test_route_requires_real_ipv6_https(self):
        for ip,expected in [('2606:4700:4700::1111',True),('8.8.8.8',False)]:
            with patch('ipv6_update.subprocess.run',return_value=subprocess.CompletedProcess([],0,stdout=f'ip={ip}\n'.encode())) as run:
                self.assertEqual(lane.direct_ipv6_https(),expected)
                args=run.call_args.args[0]
                self.assertIn('--ipv6',args)
                self.assertIn('--noproxy',args)
                self.assertIn('*',args)
                self.assertNotIn('--insecure',args)
        with patch('ipv6_update.subprocess.run',side_effect=subprocess.CalledProcessError(7,'curl')):
            self.assertFalse(lane.direct_ipv6_https())

    def test_aaaa_only(self):
        row=(socket.AF_INET6,socket.SOCK_STREAM,6,'',('2606:4700:4700::1111',0,0,0))
        with patch('ipv6_update.socket.getaddrinfo',return_value=[row]) as resolve:
            self.assertEqual(lane.resolve_host('example.org'),(['2606:4700:4700::1111'],'aaaa'))
            self.assertEqual(resolve.call_args.args[2],socket.AF_INET6)
        with patch('ipv6_update.socket.getaddrinfo',side_effect=socket.gaierror(socket.EAI_NONAME,'none')):
            self.assertEqual(lane.resolve_host('example.org'),([],'no_aaaa'))
        with patch('ipv6_update.socket.getaddrinfo') as resolve:
            self.assertEqual(lane.resolve_host('8.8.8.8'),([],'literal_not_ipv6'))
            resolve.assert_not_called()

    def test_candidates_keep_domain_and_distinct_prefixes(self):
        nodes=[parse('vless://id@a.example.org:443#JP'),
               parse('vless://id2@a.example.org:443#JP'),
               parse('vless://id@b.example.org:443#JP'),
               parse('vless://id@c.example.org:443#JP'),
               parse('vless://id@8.8.8.8:443#JP')]
        def resolved(host):
            a={'a.example.org':'2606:4700:4700::1','b.example.org':'2606:4700:4700::2','c.example.org':'2001:4860:4860::1'}[host]
            return [a],'aaaa'
        with patch('ipv6_update.resolve_host',side_effect=resolved):
            picked,discovery=lane.candidates([('authorized-fixture',nodes,None)],{},0)
        self.assertEqual(len(picked),2)
        self.assertEqual(discovery['eligible_hosts'],3)
        self.assertTrue(all(node['host'] in node['uri'] for node,ip in picked))

    def test_pinned_probe_does_not_fallback_to_ipv4(self):
        node={'uri':'vless://id@example.org:443'}
        with patch('probe.safe_resolve') as resolver:
            self.assertEqual(probe(node,'unused',('US',),pinned_ipv6='8.8.8.8')[1],'endpoint_not_public')
            self.assertEqual(probe(node,'unused',('US',),pinned_ipv6='::1')[1],'endpoint_not_public')
            resolver.assert_not_called()

    def test_no_route_does_not_touch_either_subscription(self):
        old=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.chdir(tmp); pathlib.Path('public').mkdir()
                pathlib.Path('public/subscription.txt').write_text('main')
                pathlib.Path('public/ipv6-subscription.txt').write_text('old-v6')
                pathlib.Path('ipv6-state.json').write_text('{"last_successful_publication":"previous"}')
                with patch('ipv6_update.direct_ipv6_https',return_value=False),patch('ipv6_update.fetch') as fetch:
                    self.assertEqual(lane.main(),0)
                    fetch.assert_not_called()
                self.assertEqual(pathlib.Path('public/subscription.txt').read_text(),'main')
                self.assertEqual(pathlib.Path('public/ipv6-subscription.txt').read_text(),'old-v6')
                import json
                report=json.loads(pathlib.Path('public/ipv6-status.json').read_text())
                self.assertEqual(report['status'],'environment_ipv6_unavailable')
                self.assertEqual(report['last_successful_publication'],'previous')
                self.assertEqual(report['attempted'],0)
                self.assertTrue(report['retained_previous_subscription'])
        finally:
            os.chdir(old)

if __name__=='__main__':unittest.main()
