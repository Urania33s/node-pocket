import datetime as dt
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from history import record, summarize, stability, MAX_SAMPLES, MAX_RECORDS
from update import main

T='2026-12-27T06:00:00+00:00'
A='a'*24
B='b'*24
def item(ident=A, result='passed', udp=True):
    return {'id':ident,'result':result,'udp_dns_ok':udp,'uri':'do-not-store'}

class HistoryTests(unittest.TestCase):
    def test_scopes_and_unobserved(self):
        h=record({},[item()], 'github_actions', T)
        h=record(h,[item(A,'https_timeout')], 'local', T)
        h=record(h,[], 'github_actions','2026-12-27T07:00:00+00:00')
        self.assertEqual(h['scopes']['github_actions']['observations'][A][-1]['result'],'passed')
        self.assertEqual(h['scopes']['local']['observations'][A][-1]['result'],'https_timeout')
        self.assertEqual(summarize(h,'github_actions')['recent_runs'][-1]['attempted'],0)
        self.assertNotIn('do-not-store',json.dumps(h))
    def test_retry_and_duplicates(self):
        h=record({},[item(A,'https_timeout'),item(A)],'github_actions',T)
        h=record(h,[item(A)],'github_actions',T)
        self.assertEqual(len(h['scopes']['github_actions']['runs']),1)
        self.assertEqual(len(h['scopes']['github_actions']['observations'][A]),1)
        self.assertEqual(h['scopes']['github_actions']['runs'][0]['passed'],1)
    def test_retention_and_cap(self):
        old=record({},[item()],'local','2026-12-01T10:00:00+00:00')
        h=record(old,[item(f'{i:024x}') for i in range(MAX_RECORDS+3)],'local',T)
        self.assertEqual(len(h['scopes']['local']['observations']),MAX_RECORDS)
        self.assertNotIn(A,h['scopes']['local']['observations'])
        self.assertEqual(len(h['scopes']['local']['runs']),1)
    def test_samples_and_unknown_ignored(self):
        h={}
        base=dt.datetime.fromisoformat(T)
        for i in range(MAX_SAMPLES+3):
            h=record(h,[item(),item(B,'made_up'),item('private-data')],'github_actions',(base+dt.timedelta(minutes=i)).isoformat())
        self.assertEqual(len(h['scopes']['github_actions']['observations'][A]),MAX_SAMPLES)
        self.assertNotIn(B,h['scopes']['github_actions']['observations'])
        self.assertNotIn('private-data',json.dumps(h))
    def test_all_failed_preserves_subscription(self):
        before=os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as d:
                os.chdir(d)
                pathlib.Path('public').mkdir()
                pathlib.Path('public/subscription.txt').write_text('previous subscription')
                prior={'regions':{'US':{'nodes':[{'id':A,'uri':'previous config'}],'last_good':T}}}
                pathlib.Path('state.json').write_text(json.dumps(prior))
                with patch('update.fetch',return_value=('source',[], 'feed_no_eligible_entries')), patch('probe.verified_candidates',return_value=([],{'attempted':1,'passed':0,'failures':{'https_timeout':1}},[item(A,'https_timeout')])), patch.dict(os.environ,{'SING_BOX':'fixture','GITHUB_ACTIONS':'true'}), patch('builtins.print'):
                    self.assertEqual(main(),0)
                state=json.loads(pathlib.Path('state.json').read_text())
                self.assertEqual(state['regions'],prior['regions'])
                self.assertEqual(pathlib.Path('public/subscription.txt').read_text(),'previous subscription')
                self.assertEqual(state['probe_history']['scopes']['github_actions']['observations'][A][-1]['result'],'https_timeout')
                self.assertTrue(json.loads(pathlib.Path('public/status.json').read_text())['retained_previous_subscription'])
        finally: os.chdir(before)

    def test_observed_span_not_continuous_uptime(self):
        h=record({},[item()], 'github_actions', T)
        h=record(h,[item(A,'https_timeout')], 'github_actions','2026-12-27T08:00:00+00:00')
        h=record(h,[item(A,'endpoint_ipv6_route_unavailable')], 'github_actions','2026-12-27T09:00:00+00:00')
        h=record(h,[item()], 'github_actions','2026-12-27T12:00:00+00:00')
        h=record(h,[item()], 'github_actions','2026-12-27T14:00:00+00:00')
        stats=stability(h,'github_actions',A)
        self.assertEqual(stats['observed_attempts'],4)
        self.assertEqual(stats['observed_passes'],3)
        self.assertEqual(stats['observed_success_rate'],.75)
        self.assertEqual(stats['observed_pass_span_hours'],8)
        self.assertEqual(stats['recent_success_span_hours'],2)
        self.assertEqual(stats['recent_success_samples'],2)
        self.assertEqual(stats['environment_skips'],1)
        self.assertIsNone(stability(h,'local',A)['observed_success_rate'])

    def test_services_and_ip_family_sanitized_and_preserved(self):
        values={**item(),'endpoint_family':6,'exit_family':4,
                'services':{'gemini':{'status':'fake','http_code':403,'ms':130,'raw':'sensitive'},
                            'google':{'status':'https_timeout','http_code':None,'ms':6000},
                            'chatgpt':{'status':'garbage','http_code':0},
                            'unrecognized':{'status':'http_2xx','http_code':200}}}
        h=record({},[values],'github_actions',T)
        h=record(h,[],'github_actions','2026-12-27T07:00:00+00:00')
        sample=h['scopes']['github_actions']['observations'][A][0]
        self.assertEqual((sample['endpoint_family'],sample['exit_family']),(6,4))
        self.assertEqual(sample['services']['gemini']['status'],'http_4xx')
        self.assertEqual(sample['services']['gemini']['http_code'],403)
        self.assertNotIn('chatgpt',sample['services'])
        self.assertNotIn('sensitive',json.dumps(h))
        self.assertNotIn('unrecognized',json.dumps(h))

    def test_old_history_and_declared_networks(self):
        h=record({},[item()], 'local', T)
        h['version']=1
        h=record(h,[item(A,'https_timeout')],'local_declared_upstream_vpn',T)
        h=record(h,[item()],'local_declared_direct',T)
        self.assertEqual(stability(h,'local',A)['observed_passes'],1)
        self.assertEqual(stability(h,'local_declared_upstream_vpn',A)['observed_passes'],0)
        self.assertEqual(stability(h,'local_declared_direct',A)['observed_passes'],1)

if __name__=='__main__': unittest.main()
