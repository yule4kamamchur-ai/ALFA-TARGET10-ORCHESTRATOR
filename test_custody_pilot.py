import hashlib,json,unittest,base64
from custody_pilot import *
from custody_protocol import BOT_ACTOR_ID
class Fake:
    def __init__(self):self.head='1'*40;self.parent=None;self.data={};self.comments=[];self.calls=[]
    def send(self,method,path,token,body=None):
        self.calls.append((method,path,token,body));role=token
        if path=='/installation/repositories?per_page=100':return 200,{'total_count':1,'repositories':[{'id':REPO_ID,'full_name':REPO,'private':True}]},''
        if path==BASE:return 200,{'id':REPO_ID,'full_name':REPO,'private':True},''
        if path==BASE+'/issues/7':return 200,{'id':8,'number':7,'state':'open','repository_url':'https://api.github.com'+BASE},''
        if path==BASE+'/git/ref/heads/t10-pilot-v1':return 200,{'ref':PILOT_BRANCH,'object':{'type':'commit','sha':self.head}},''
        if path==BASE+'/issues/7/comments?per_page=100&page=1':return 200,list(self.comments),''
        if method=='POST' and path==BASE+'/issues/7/comments':
            assert role in ('bootstrap','reserve','ack');c={'id':len(self.comments)+1,'user':{'id':BOT_ACTOR_ID},'created_at':'x','updated_at':'x','body':body['body']};self.comments.append(c);return 201,c,''
        if method=='POST' and path=='/graphql':
            assert role=='append';i=body['variables']['input'];assert body['query']==Q and i['expectedHeadOid']==self.head
            self.parent=self.head;self.head=hashlib.sha1(canonical(i)).hexdigest()
            for f in i['fileChanges']['additions']:self.data[f['path']]=base64.b64decode(f['contents'])
            return 200,{'data':{'createCommitOnBranch':{'clientMutationId':i['clientMutationId'],'commit':{'oid':self.head},'ref':{'prefix':'refs/heads/','name':'t10-pilot-v1','target':{'oid':self.head},'repository':{'databaseId':REPO_ID,'nameWithOwner':REPO,'isPrivate':True}}}}},''
        if method=='GET' and path==BASE+'/git/commits/'+self.head:return 200,{'sha':self.head,'parents':[{'sha':self.parent}],'tree':{'sha':'a'*40}},''
        if method=='GET' and path.startswith(BASE+'/contents/'):
            name=path.removeprefix(BASE+'/contents/').split('?')[0];raw=self.data[name];oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest();return 200,{'path':name,'type':'file','encoding':'base64','size':len(raw),'content':base64.b64encode(raw).decode(),'sha':oid},''
        raise AssertionError(path)
class PilotTests(unittest.TestCase):
    def setUp(self):
        self.f=Fake();self.initial=self.f.head;g=genesis(REPO_ID,8,SYNTHETIC_CONFIG,self.initial,INITIAL_SOURCE,INITIAL_TS,PILOT_BRANCH)
        self.scope=Scope(REPO_ID,8,g['digest'],SYNTHETIC_CONFIG,PILOT_BRANCH)
    def run_role(self,role,run):return execute(Client(role,role,7,self.scope,self.f.send),run,self.initial)
    def boot(self):self.assertEqual(self.run_role('bootstrap',40),'SYNTHETIC_CUSTODY_BOOTSTRAP_OK')
    def one(self,run):
        for role in ('reserve','append','ack'):self.assertEqual(self.run_role(role,run),'SYNTHETIC_CUSTODY_'+role.upper()+'_OK')
    def test_manual_three_synthetic_cycles_and_hard_stop(self):
        self.boot()
        for run in (41,42,43):self.one(run)
        self.assertEqual(len(self.f.comments),7);self.assertEqual(sum(1 for m,p,*_ in self.f.calls if m=='POST' and p=='/graphql'),3)
        with self.assertRaises(Hold):self.run_role('reserve',44)
        self.assertEqual(set(self.f.data),{'pilot/v1/record-001.json','pilot/v1/record-002.json','pilot/v1/record-003.json','pilot/v1/manifest.json'})
    def test_no_automatic_genesis_and_no_second_bootstrap(self):
        with self.assertRaises(Hold):self.run_role('reserve',41)
        self.boot()
        with self.assertRaises(Hold):self.run_role('bootstrap',41)
    def test_pending_crash_and_no_double_commit(self):
        self.boot();self.run_role('reserve',41)
        with self.assertRaises(Hold):self.run_role('reserve',42)
        self.run_role('append',41)
        with self.assertRaises(Hold):self.run_role('append',41)
        self.run_role('ack',41)
        with self.assertRaises(Hold):self.run_role('reserve',41)
    def test_compare_rollback_and_bytes_tamper(self):
        self.boot();self.one(41);self.f.head=self.initial
        with self.assertRaises(Hold):self.run_role('reserve',42)
        with self.assertRaises(Hold):Client('ack','ack',7,self.scope,self.f.send).append(self.initial,'a'*64,{'pilot/v1/manifest.json':b'x'})
    def test_default_off_main(self):self.assertEqual(main(['reserve'],{}),3)

    def test_wrong_installation_repository_refused_before_mutation(self):
        def wire(method,path,token,body=None):
            if path=='/installation/repositories?per_page=100':return 200,{'total_count':2,'repositories':[{'id':REPO_ID},{'id':1}]},''
            self.fail('unexpected operation after overbroad token')
        with self.assertRaisesRegex(Hold,'HOLD_APP_INSTALLATION_SCOPE'):
            execute(Client('bootstrap','bootstrap',7,self.scope,wire),40,self.initial)
    def test_dedicated_bot_pin_refuses_wrong_comment_actor(self):
        g=genesis(REPO_ID,8,SYNTHETIC_CONFIG,self.initial,INITIAL_SOURCE,INITIAL_TS,PILOT_BRANCH,999)
        scoped=Scope(REPO_ID,8,g['digest'],SYNTHETIC_CONFIG,PILOT_BRANCH,999)
        c={'id':1,'user':{'id':BOT_ACTOR_ID},'created_at':'x','updated_at':'x','body':json.dumps(g)}
        with self.assertRaisesRegex(Hold,'HOLD_COMMENT_IDENTITY'):extract_verified_comments(scoped,[c],complete=True)
