import unittest
from pathlib import Path
from unittest.mock import patch
import target10_economic_orchestrator as o
import target10_economic_custody as c
from custody_protocol import genesis,Hold

class Orchestrator(unittest.TestCase):
    def setUp(self):
        self.requests=o.source_requests(2);scope=c.economic.runner.APPROVED_CONFIG_SHA256
        actor=29;head='a'*40;issue_id=21;issue_num=22
        orig=o.signed.chain_pins()[0][1].receipt();g=genesis(c.economic.REPO_ID,issue_id,scope,head,orig['runtime_sha'],orig['updated_ts'],c.BRANCH,actor)['digest']
        self.env={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':o.REPO,'GITHUB_REPOSITORY_ID':o.REPO_ID,
                  'GITHUB_REF':'refs/heads/main','GITHUB_REF_PROTECTED':'true','GITHUB_EVENT_NAME':'workflow_dispatch',
                  'GITHUB_RUN_ATTEMPT':'1','GITHUB_ACTOR_ID':o.OWNER_ID,'GITHUB_WORKFLOW_REF':o.REPO+'/'+o.WORKFLOW+'@refs/heads/main',
                  'TARGET10_ECONOMIC_PILOT':'true','TARGET10_SYNTHETIC_PILOT':'false','TARGET10_PILOT_BOOTSTRAP':'false',
                  'TARGET10_KEY_DIAGNOSTIC_ENABLED':'false','ALFA_APPROVED_SOURCE_BUILD':o.SOURCE_BUILD,
                  'TARGET10_APPROVED_ECONOMIC_MODEL_BUILD':o.MODEL_BUILD,'GITHUB_ACTOR':'owner','GITHUB_TRIGGERING_ACTOR':'owner',
                  'GITHUB_SHA':'f'*40,'GITHUB_WORKFLOW_SHA':'f'*40,'REVIEWED_BUILD':'f'*40,'TARGET10_APPROVED_ECONOMIC_BUILD':'f'*40,
                  'ECONOMIC_MODE':'one-economic-cycle','TARGET10_ECONOMIC_BOOTSTRAP':'false','GITHUB_RUN_ID':'42','TARGET10_ECONOMIC_NEXT_SEQUENCE':'2',
                  'TARGET10_ECONOMIC_ISSUE_ID':str(issue_id),'TARGET10_ECONOMIC_ISSUE_NUMBER':str(issue_num),
                  'TARGET10_PILOT_ISSUE_ID':'15','TARGET10_PILOT_ISSUE_NUMBER':'16','TARGET10_ECONOMIC_INITIAL_HEAD':head,
                  'TARGET10_ECONOMIC_GENESIS_DIGEST':g,'TARGET10_CUSTODY_APP_BOT_ID':str(actor),
                  'TARGET10_CUSTODY_INSTALLATION_ID':'40','TARGET10_CUSTODY_APP_SLUG':'fixture-app',
                  'ECONOMIC_INSTALLATION_ID':'40','ECONOMIC_APP_SLUG':'fixture-app','ECONOMIC_TOKEN':'fixture-token',
                  'TARGET10_EXTERNAL_CHECKPOINT_SEQ':'1','TARGET10_EXTERNAL_CHECKPOINT_HEAD':'b'*40,'TARGET10_EXTERNAL_CHECKPOINT_ACK':'f'*64}
    def test_default_off_wrong_lane_mode_and_old_synthetic(self):
        self.assertEqual(o.lane(self.env,'reserve'),42)
        with patch.object(o,'model_dirs') as dirs,patch.object(c,'private_wire') as wire:
            for key,value in [('TARGET10_ECONOMIC_PILOT','false'),('TARGET10_APPROVED_ECONOMIC_BUILD','a'*40),('TARGET10_SYNTHETIC_PILOT','true'),
                              ('TARGET10_KEY_DIAGNOSTIC_ENABLED','true'),('GITHUB_REF','refs/heads/test'),('GITHUB_RUN_ATTEMPT','2'),
                              ('GITHUB_ACTOR_ID','1'),('ECONOMIC_MODE','bootstrap-economic-witness'),('TARGET10_ECONOMIC_BOOTSTRAP','true')]:
                with self.assertRaises(Hold):o.run({**self.env,key:value},'reserve')
            dirs.assert_not_called();wire.assert_not_called()
    def test_distinct_witness_genesis_app_and_external_pin(self):
        pins,ckpt,ident=o.protected_pins(self.env,self.requests)
        self.assertEqual(ckpt.seq,1);self.assertEqual(pins.scope.branch,'refs/heads/t10-ledger-v1')
        for key,value in [('TARGET10_ECONOMIC_ISSUE_ID','15'),('TARGET10_ECONOMIC_ISSUE_NUMBER','16'),
                          ('TARGET10_ECONOMIC_GENESIS_DIGEST','b'*64),('ECONOMIC_INSTALLATION_ID','41'),
                          ('ECONOMIC_APP_SLUG','wrong'),('TARGET10_EXTERNAL_CHECKPOINT_SEQ','00')]:
            with self.assertRaises(Hold):o.protected_pins({**self.env,key:value},self.requests)
    def test_proof_failure_precedes_private_wire_and_exact_roles(self):
        with patch.object(o,'model_dirs',return_value=('model','source')),patch.object(o.signed,'preflight',side_effect=Hold('bad proof')),patch.object(c,'private_wire') as wire:
            with self.assertRaises(Hold):o.run(self.env,'reserve')
            wire.assert_not_called()
        with patch.object(o,'model_dirs',return_value=('model','source')),patch.object(o.signed,'preflight',return_value='verified') as proof,patch.object(c,'verify_model'),patch.object(c,'private_wire') as wire,patch.object(c,'Client'),patch.object(c,'execute',return_value='ECONOMIC_RESERVE_OK') as execute:
            self.assertEqual(o.run(self.env,'proof'),'ECONOMIC_SOURCE_PAIR_VERIFIED');wire.assert_not_called()
            self.assertEqual(o.run(self.env,'reserve'),'ECONOMIC_RESERVE_OK');wire.assert_called_once()
            self.assertEqual(execute.call_args.args[-2],self.requests[1].source_sha)
            self.assertEqual(execute.call_args.kwargs['checkpoint'].seq,1)
            env={**self.env,'ECONOMIC_MODE':'bootstrap-economic-witness','TARGET10_ECONOMIC_BOOTSTRAP':'true'}
            with self.assertRaises(Hold):o.run(env,'bootstrap')
            env={**self.env,'ECONOMIC_MODE':'inspect-economic-recovery'}
            with patch.object(c,'inspect_recovery',return_value='ECONOMIC_RECOVERY_READY') as inspect:
                self.assertEqual(o.run(env,'inspect'),'ECONOMIC_RECOVERY_READY');inspect.assert_called_once()
            self.assertEqual(execute.call_count,1)
            with self.assertRaisesRegex(Hold,'HOLD_ECONOMIC_NEXT_CHECKPOINT'):
                o.run({**self.env,'TARGET10_ECONOMIC_NEXT_SEQUENCE':'3'},'reserve')
            self.assertEqual(execute.call_count,1)
    def test_workflow_exact_proof_before_tokens_and_read_only_recovery(self):
        wf=(Path(__file__).parent/'.github/workflows/custody-economic.yml').read_text()
        self.assertNotIn('  bootstrap:\n',wf);self.assertNotIn('schedule:',wf);self.assertNotIn('id-token: write',wf);self.assertNotIn('attestations: write',wf)
        self.assertNotIn('alfa_runtime.py',wf);self.assertNotIn('upload-artifact',wf)
        ci=wf.split('  offline_ci:\n')[1].split('  verify_only:\n')[0]
        self.assertIn("github.event_name == 'push' || github.event_name == 'pull_request'",ci)
        self.assertIn('contents: read',ci)
        self.assertIn('persist-credentials: false',ci)
        self.assertIn('test_target10_economic_custody test_target10_economic_orchestrator',ci)
        for forbidden in ('secrets.','environment:','create-github-app-token','id-token: write','attestations: write','contents: write','alfa-runtime','target10_economic_orchestrator.py proof'):
            self.assertNotIn(forbidden,ci)
        proof=wf.split('  source_proof:\n')[1].split('  reserve:\n')[0]
        self.assertNotIn('secrets.',proof);self.assertNotIn('create-github-app-token',proof)
        roles=[('reserve','source_proof','read','write'),
               ('append','reserve','write','read'),('ack','append','read','write'),('inspect','source_proof','read','read')]
        for i,(role,need,contents,issues) in enumerate(roles):
            body=wf.split('  '+role+':\n')[1]
            if i+1<len(roles):body=body.split('  '+roles[i+1][0]+':\n')[0]
            self.assertIn('needs: '+need,body)
            self.assertLess(body.index('Require protected economic approval'),body.index('create-github-app-token'))
            self.assertIn('permission-contents: '+contents,body);self.assertIn('permission-issues: '+issues,body)
            self.assertIn('repositories: ALFA-TARGET10-CUSTODY',body)
            self.assertIn('TARGET10_EXTERNAL_CHECKPOINT_ACK',body)
if __name__=='__main__':unittest.main()
