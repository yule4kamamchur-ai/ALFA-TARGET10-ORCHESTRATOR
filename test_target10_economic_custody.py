import unittest,hashlib,json
from dataclasses import replace
from unittest.mock import patch
from types import SimpleNamespace
import target10_economic_custody as a
from custody_protocol import Scope,genesis,replay
from research import target10_economic_proposal as e

class Fake:
    def __init__(self):
        self.old='a'*40;self.current=self.old;self.source='b'*40;self.next='c'*40
        self.scope0=Scope(e.REPO_ID,17,'0'*64,e.runner.APPROVED_CONFIG_SHA256,e.BRANCH,23)
        g=genesis(e.REPO_ID,17,self.scope0.config_hash,self.old,self.source,1000,e.BRANCH,23)
        self.scope=replace(self.scope0,genesis_digest=g['digest'])
        self.pins=a.Pins(self.scope,19,self.old,'d'*40,'e'*40,77,'synthetic-test-bot')
        self.identity=a.AppIdentity(77,'synthetic-test-bot')
        self.rows=[g];self.payload={};self.writes=[];self.fault=None
        self.files={p:(json.dumps({'path':p})+'\n').encode() for p in e.PATHS}
        self.mh=e.sha(self.files[e.MANIFEST])
        self.prop=e.Proposal(self.next,2000,'f'*64,self.mh,self.files)
    def c(self,role):return a.Client(self.pins,role,self.send,self.identity)
    def send(self,method,path,body,permit=None):
        ok=lambda obj:(200,obj,'')
        issue=a.BASE+'/issues/19'
        if method=='GET':
            if path==self.pins.bot_path():return ok({'id':24 if self.fault=='wrong_bot' else 23,'login':self.pins.bot_login(),'type':'Bot'})
            if path=='/installation/repositories?per_page=100':return ok({'total_count':1,'repositories':[{'id':e.REPO_ID,'full_name':a.REPO,'private':True}]})
            if path==a.BASE:return ok({'id':e.REPO_ID,'full_name':a.REPO,'private':True})
            if path==issue:return ok({'id':17,'number':19,'state':'open','repository_url':'https://api.github.com'+a.BASE,'comments':len(self.rows)})
            if path.startswith(issue+'/comments?'):
                rows=[{'id':i+1,'user':{'id':23},'created_at':'t','updated_at':'t','body':a.canonical(x).decode()} for i,x in enumerate(self.rows)]
                if self.fault=='missing_witness':rows=rows[:-1]
                return ok(rows)
            if path==a.REF:return ok({'ref':e.BRANCH,'object':{'type':'commit','sha':self.current}})
            if path.startswith(a.BASE+'/git/commits/'):
                h=path.rsplit('/',1)[1];return ok({'sha':h,'tree':{'sha':('1' if h==self.old else '2')*40},'parents':[] if h==self.old else [{'sha':self.old}]})
            if path.startswith(a.BASE+'/git/trees/'):
                tree=path.split('/')[-1].split('?')[0];data=[{'path':'README.md','mode':'100644','type':'blob','sha':'3'*40}]
                if tree=='2'*40:
                    if self.fault=='outside':data[0]['sha']='4'*40
                    data += [{'path':p,'mode':'100644','type':'blob','sha':a.blob(b)} for p,b in self.payload.items()]
                return ok({'sha':tree,'truncated':False,'tree':data})
            if path.startswith(a.BASE+'/contents/'):
                p=path.split('/contents/',1)[1].split('?')[0];raw=self.payload[p]
                return ok({'path':p,'type':'file','encoding':'base64','size':len(raw),'sha':a.blob(raw),'content':a.base64.b64encode(raw).decode()})
        a._claim(permit,self.pins,permit.role,path,body,1)
        self.writes.append((method,path))
        if path==issue+'/comments':
            self.rows.append(json.loads(body['body']));return 201,{'id':len(self.rows),'body':body['body']},''
        if path=='/graphql':
            x=body['variables']['input']
            assert x['expectedHeadOid']==self.current and x['branch']['branchName']=='t10-ledger-v1'
            assert 'deletions' not in x['fileChanges']
            self.payload={z['path']:a.base64.b64decode(z['contents']) for z in x['fileChanges']['additions']}
            self.current='9'*40
            return ok({'data':{'createCommitOnBranch':{'clientMutationId':x['clientMutationId'],'commit':{'oid':self.current},'ref':{'name':'t10-ledger-v1','prefix':'refs/heads/','target':{'oid':self.current},'repository':{'databaseId':e.REPO_ID,'nameWithOwner':a.REPO,'isPrivate':True}}}}})
        raise AssertionError(path)

class FixtureReader:
    def __call__(self,*args):return None
    def run_lookup(self,*args):return None

class Custody(unittest.TestCase):
    def setUp(self):
        self.f=Fake()
        self.addCleanup(patch.stopall)
        patch.object(a,'verify_model').start()
        patch.object(a,'require_verified_reader').start() # mocked source proof boundary; no actual signature
        self.prove=patch.object(e,'propose',return_value=self.f.prop).start()
    def act(self,role,run=42,approved=True):
        return a.execute(self.f.c(role),'model','source',run,self.f.next,approved=approved,receipt_lookup=FixtureReader(),checkpoint=a.ExternalPin(0,self.f.old,self.f.scope.genesis_digest))
    def test_off_and_source_hold_no_write(self):
        with self.assertRaises(a.Hold):self.act('reserve',approved=False)
        self.prove.assert_not_called()
        self.prove.side_effect=e.Hold('missing attestation')
        with self.assertRaises(e.Hold):self.act('reserve')
        self.assertEqual(self.f.writes,[])
    def test_exact_three_roles_and_separate_paths(self):
        for role in ('reserve','append','ack'):self.assertEqual(self.act(role),'ECONOMIC_'+role.upper()+'_OK')
        self.assertEqual(len(self.f.writes),3)
        tip,pending=replay(self.f.scope,self.f.rows);self.assertEqual(tip['seq'],1);self.assertIsNone(pending)
        self.assertEqual(set(self.f.payload),e.PATHS)
        self.assertEqual(self.prove.call_count,3)
    def test_pending_duplicate_and_wrong_run_no_extra_write(self):
        self.act('reserve')
        for role,run in [('reserve',42),('append',99),('ack',42)]:
            with self.assertRaises(a.Hold):self.act(role,run)
        self.assertEqual(len(self.f.writes),1)
        self.act('append')
        with self.assertRaises(a.Hold):self.act('append')
        self.assertEqual(len(self.f.writes),2)
        self.act('ack')
    def test_outside_change_and_missing_witness_stop(self):
        self.f.fault='missing_witness'
        with self.assertRaises(a.Hold):self.act('reserve')
        self.f.fault=None;self.act('reserve');self.f.fault='outside'
        with self.assertRaises(a.Hold):self.act('append')
        self.assertEqual(len(self.f.writes),2)
        with self.assertRaises(a.Hold):self.act('ack')
        self.assertEqual(len(self.f.writes),2)
    def test_role_scope(self):
        with self.assertRaises(a.Hold):a.Client(replace(self.f.pins,scope=replace(self.f.scope,branch='refs/heads/t10-pilot-v1')),'reserve',self.f.send,self.f.identity)
        with self.assertRaises(a.Hold):self.f.c('reserve').append(self.f.old,'0'*64,self.f.files)
        with self.assertRaises(a.Hold):self.f.c('append').get(a.BASE+'/git/ref/heads/t10-pilot-v1')
        self.assertEqual(self.f.writes,[])
    def test_direct_primitives_and_raw_wire_no_permit(self):
        # Previously both public primitives could mutate before validated execute.
        with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):
            self.f.c('append').append(self.f.old,'0'*64,self.f.files)
        with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):
            self.f.c('bootstrap').post(self.f.rows[0])
        with patch.object(a,'build_opener') as opener:
            wire=a.private_wire(self.f.pins,'append','synthetic-test-token',self.f.identity)
            body=a._append_payload(self.f.old,'0'*64,self.f.files)
            with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):wire('POST','/graphql',body)
            opener.return_value.open.assert_not_called()
        self.assertEqual(self.f.writes,[])
    def test_wrong_app_installation_slug_or_actor_holds_before_write(self):
        for identity in (a.AppIdentity(78,'synthetic-test-bot'),a.AppIdentity(77,'wrong-bot')):
            with self.assertRaisesRegex(a.Hold,'HOLD_APP_IDENTITY'):
                a.Client(self.f.pins,'reserve',self.f.send,identity)
            with patch.object(a,'build_opener') as opener:
                with self.assertRaisesRegex(a.Hold,'HOLD_APP_IDENTITY'):
                    a.private_wire(self.f.pins,'reserve','synthetic-test-token',identity)
                opener.assert_not_called()
        self.f.fault='wrong_bot'
        with self.assertRaisesRegex(a.Hold,'HOLD_APP_BOT'):self.act('reserve')
        self.prove.assert_not_called()
        self.assertEqual(self.f.writes,[])
    def test_external_checkpoint_stops_rollback_and_recovery_is_read_only(self):
        f=self.f;pin=a.ExternalPin(0,f.old,f.scope.genesis_digest)
        def inspect():
            return a.inspect_recovery(f.c('inspect'),'model','source',f.next,checkpoint=pin,receipt_lookup=FixtureReader(),approved=True)
        self.assertEqual(inspect(),'ECONOMIC_RECOVERY_READY');self.assertEqual(f.writes,[])
        wrong=a.ExternalPin(0,'f'*40,f.scope.genesis_digest)
        with self.assertRaisesRegex(a.Hold,'HOLD_EXTERNAL_CHECKPOINT_DRIFT'):
            a.execute(f.c('reserve'),'model','source',42,f.next,approved=True,receipt_lookup=FixtureReader(),checkpoint=wrong)
        self.assertEqual(f.writes,[])
        self.act('reserve');self.assertEqual(inspect(),'ECONOMIC_RECOVERY_RESERVED_NO_APPEND');self.assertEqual(len(f.writes),1)
        self.act('append');self.assertEqual(inspect(),'ECONOMIC_RECOVERY_APPENDED_NEEDS_ACK');self.assertEqual(len(f.writes),2)
        self.act('ack');self.assertEqual(inspect(),'ECONOMIC_RECOVERY_ACKED_EXTERNAL_PIN_REQUIRED');self.assertEqual(len(f.writes),3)
        with self.assertRaisesRegex(a.Hold,'HOLD_EXTERNAL_CHECKPOINT_DRIFT'):self.act('reserve')
        self.assertEqual(len(f.writes),3)
        f.rows=f.rows[:1];f.current=f.old
        latest_pin=a.ExternalPin(1,'9'*40,'f'*64)
        with self.assertRaisesRegex(a.Hold,'HOLD_EXTERNAL_CHECKPOINT_DRIFT'):
            a.execute(f.c('reserve'),'model','source',42,f.next,approved=True,receipt_lookup=FixtureReader(),checkpoint=latest_pin)
        self.assertEqual(len(f.writes),3)
    def test_permit_bound_to_role_payload_and_single_use(self):
        record=self.f.rows[0];path=a.BASE+'/issues/19/comments'
        permit=a._MutationPermit(a._CAPABILITY_KEY,self.f.pins,'bootstrap',path,a._comment_payload(record))
        wrong=dict(record,digest='0'*64)
        with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):self.f.c('bootstrap').post(wrong,permit=permit)
        with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):self.f.c('reserve').post(record,permit=permit)
        # No actual mutation: test abstract stage transition and exact payload.
        a._claim(permit,self.f.pins,'bootstrap',path,a._comment_payload(record),0)
        a._claim(permit,self.f.pins,'bootstrap',path,a._comment_payload(record),1)
        with self.assertRaisesRegex(a.Hold,'HOLD_MUTATION_PERMIT'):self.f.c('bootstrap').post(record,permit=permit)
        self.assertEqual(self.f.writes,[])

if __name__=='__main__':unittest.main()
