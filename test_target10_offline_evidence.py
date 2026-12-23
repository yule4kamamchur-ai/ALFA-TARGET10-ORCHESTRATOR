import unittest,tempfile,json
from pathlib import Path
from unittest.mock import patch
import target10_offline_evidence as e
import target10_economic_orchestrator as o
import verify_public_receipt as v
import verify_next_public_receipts as n
from custody_protocol import Hold
class OfflineEvidence(unittest.TestCase):
    def test_actual_pinned_both_public_artifacts_and_exact_chain(self):
        with patch.object(v,'api') as api,patch.object(n,'api') as next_api:
            rows=e.read_pinned();api.assert_not_called();next_api.assert_not_called()
        self.assertEqual(len(rows),4)
        self.assertEqual(tuple(v.sha(v.canon(x[2])) for x in rows[:2]),e.BUNDLE_SHA)
        self.assertEqual(tuple(v.sha(v.canon(x[2])) for x in rows[2:]),e.NEXT_PACKAGE[5])
        self.assertEqual(tuple(x[1] for x in rows[:2]),v.APPROVED_PINS)
        self.assertEqual(tuple(x[1] for x in rows[2:]),n.APPROVED_PINS)
        q2,q3=e.exact_requests(2),e.exact_requests(3)
        self.assertEqual(q2[0].source_sha,v.APPROVED_PINS[1].receipt()['runtime_sha'])
        self.assertEqual(q2[1],q3[0]);self.assertEqual(q3[1].source_run,51324244659)
        for _,p,bundle,begin,end,run_raw in rows:
            self.assertLess(begin,end);self.assertEqual(json.loads(run_raw)['id'],p.source_run())
        for seq in (0,1,4,True,'2'):
            with self.assertRaises(Hold):e.exact_requests(seq)
    def test_changed_artifact_rejected_before_metadata_or_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            q=Path(tmp)/'proof.json';raw=e.EVIDENCE_PATH.read_bytes();q.write_bytes(raw[:-1]+b' ')
            with patch.object(e,'EVIDENCE_PATH',q),patch.object(v,'verify_origin') as origin:
                with self.assertRaisesRegex(Hold,'HOLD_EVIDENCE_HASH'):e.read_pinned()
                origin.assert_not_called()
        with self.assertRaisesRegex(Hold,'HOLD_EVIDENCE_CAPABILITY'):e.EvidenceLookup(object(),{}, {})
    def test_only_selected_two_signatures_then_native_callbacks_no_api(self):
        for seq in (2,3):
            reqs=o.source_requests(seq);runner=e.economic.runner
            def git(repo,args):
                if args[:3]==['show','-s','--format=%P']:return reqs[0].source_sha
                if args[0]=='rev-parse':
                    root=v.APPROVED_PINS[0].receipt()
                    return root['runtime_tree'] if args[1].endswith('^{tree}') else root['state_blob'] if args[1].endswith('multi_scanner_state.json') else root['memory_blob']
                return json.dumps({'last_run_ts':next(r.source_ts for r in reqs if args[1].startswith(r.source_sha))})
            with patch.object(v,'api') as api,patch.object(n,'api') as next_api,patch.object(v,'install_gh',return_value=Path('/fixture-gh')) as install,\
                 patch.object(v,'run_gh',return_value={}) as gh,patch.object(n,'run_gh',return_value={}) as nextgh,\
                 patch.object(v,'check_verified',return_value=True) as check,patch.object(n,'check_verified',return_value=True) as nextcheck,\
                 patch.object(runner,'_run_git',side_effect=git),patch.object(runner,'_is_ancestor',return_value=True),patch.object(runner,'_verified_native_terminal',return_value=True) as native:
                lookup=e.preflight('source',o.SourcePin(),reqs)
                api.assert_not_called();next_api.assert_not_called();install.assert_called_once()
                self.assertEqual(gh.call_count,1 if seq==2 else 0);self.assertEqual(nextgh.call_count,1 if seq==2 else 2)
                self.assertEqual(check.call_count+nextcheck.call_count,2);self.assertEqual(native.call_count,2)
                for req,call in zip(reqs,native.call_args_list):
                    self.assertEqual(call.kwargs['run_lookup'](str(req.source_run))['id'],req.source_run)
                    self.assertEqual(call.kwargs['receipt_lookup'](req.source_run,req.source_build)['runtime_sha'],req.source_sha)
                self.assertIsNone(lookup.run_lookup('51324335516'));self.assertIsNone(lookup(51324335516,o.SOURCE_BUILD))
                with self.assertRaises(TypeError):lookup._runs['1']=b'{}'
                e.require_verified_reader(lookup,o.SOURCE_BUILD)
            with patch.object(runner,'_is_ancestor',return_value=False),patch.object(v,'install_gh') as install:
                with self.assertRaisesRegex(Hold,'HOLD_ECONOMIC_GENESIS_GIT_ANCHOR'):
                    e.preflight('source',o.SourcePin(),reqs)
                install.assert_not_called()
            with patch.object(v,'install_gh',return_value=Path('/fixture-gh')),patch.object(v,'run_gh',return_value={}),\
                 patch.object(v,'check_verified',return_value=True),patch.object(n,'run_gh',side_effect=n.Hold('signature failure')),\
                 patch.object(runner,'_run_git',side_effect=git),patch.object(runner,'_is_ancestor',return_value=True),patch.object(runner,'_verified_native_terminal') as native:
                with self.assertRaises(n.Hold):e.preflight('source',o.SourcePin(),reqs)
                native.assert_not_called()
if __name__=='__main__':unittest.main()
