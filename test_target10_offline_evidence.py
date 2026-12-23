import unittest,tempfile,json
from pathlib import Path
from unittest.mock import patch
import target10_offline_evidence as e
import target10_economic_orchestrator as o
import verify_public_receipt as v
from custody_protocol import Hold
class OfflineEvidence(unittest.TestCase):
    def test_actual_pinned_public_artifact_and_metadata(self):
        with patch.object(v,'api') as api:
            rows=e.read_pinned();api.assert_not_called()
        self.assertEqual(len(rows),2)
        self.assertEqual(tuple(v.sha(v.canon(x[1])) for x in rows),e.BUNDLE_SHA)
        self.assertEqual(tuple(x[0] for x in rows),v.APPROVED_PINS)
        for p,bundle,begin,end,run_raw in rows:
            self.assertLess(begin,end);self.assertEqual(json.loads(run_raw)['id'],p.source_run())
            self.assertEqual(json.loads(run_raw)['head_sha'],p.source_build())
    def test_changed_artifact_rejected_before_metadata_or_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            q=Path(tmp)/'proof.json';raw=e.EVIDENCE_PATH.read_bytes();q.write_bytes(raw[:-1]+b' ')
            with patch.object(e,'EVIDENCE_PATH',q),patch.object(v,'verify_origin') as origin:
                with self.assertRaisesRegex(Hold,'HOLD_EVIDENCE_HASH'):e.read_pinned()
                origin.assert_not_called()
        with self.assertRaisesRegex(Hold,'HOLD_EVIDENCE_CAPABILITY'):e.EvidenceLookup(object(),{}, {})
    def test_two_signatures_then_native_exact_callbacks_no_api(self):
        requests=o.source_requests();runner=e.economic.runner
        def git(repo,args):
            if args[:3]==['show','-s','--format=%P']:return requests[0].source_sha
            return json.dumps({'last_run_ts':next(r.source_ts for r in requests if args[1].startswith(r.source_sha))})
        with patch.object(v,'api') as api,patch.object(v,'install_gh',return_value=Path('/fixture-gh')) as install,\
             patch.object(v,'run_gh',return_value={}) as gh,patch.object(v,'check_verified',return_value=True) as check,\
             patch.object(runner,'_run_git',side_effect=git),patch.object(runner,'_verified_native_terminal',return_value=True) as native:
            lookup=e.preflight('source',o.SourcePin(),requests)
            api.assert_not_called();install.assert_called_once();self.assertEqual(gh.call_count,2);self.assertEqual(check.call_count,2)
            self.assertEqual(native.call_count,2)
            for req,call in zip(requests,native.call_args_list):
                self.assertEqual(call.kwargs['run_lookup'](str(req.source_run))['id'],req.source_run)
                self.assertEqual(call.kwargs['receipt_lookup'](req.source_run,req.source_build)['runtime_sha'],req.source_sha)
            self.assertIsNone(lookup.run_lookup('51324335516'))
            self.assertIsNone(lookup(51324335516,o.SOURCE_BUILD))
            with self.assertRaises(TypeError):lookup._runs['1']=b'{}'
            changed=lookup.run_lookup(str(requests[0].source_run));changed['id']=1
            self.assertEqual(lookup.run_lookup(str(requests[0].source_run))['id'],requests[0].source_run)
            e.require_verified_reader(lookup,o.SOURCE_BUILD)
        with patch.object(v,'install_gh',return_value=Path('/fixture-gh')),patch.object(v,'run_gh',side_effect=[{},v.Hold('second failed')]),\
             patch.object(v,'check_verified',return_value=True),patch.object(runner,'_run_git',side_effect=git),patch.object(runner,'_verified_native_terminal') as native:
            with self.assertRaises(v.Hold):e.preflight('source',o.SourcePin(),requests)
            native.assert_not_called()
if __name__=='__main__':unittest.main()
