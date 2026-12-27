import datetime as dt
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from history import record, summarize, MAX_SAMPLES, MAX_RECORDS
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

if __name__=='__main__': unittest.main()
