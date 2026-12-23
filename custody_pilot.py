"""Manual synthetic custody pilot ONLY. No market, trading, legacy repo, or production ledger access.
Uses the same expectedHeadOid single-CAS/readback pattern as the audited ALFA private sink,
but fixed to distinct new private repository + pilot issue/branch + synthetic file paths.
A failed/ambiguous action is HOLD, never retried automatically.
"""
from __future__ import annotations
import base64,hashlib,json,os,re,sys
from urllib.request import Request,build_opener,HTTPRedirectHandler
from custody_protocol import (REPO_ID,PILOT_BRANCH,Scope,Hold,require,canonical,digest,genesis,replay,extract_verified_comments,
                              plan_reserve,permit_append,plan_ack,oid,positive,hash256)
REPO='yule4kamamchur-ai/ALFA-TARGET10-CUSTODY';BASE='/repos/'+REPO;ROLE=('bootstrap','reserve','append','ack');OWNER_ID='286479969';WORKFLOW='.github/workflows/custody-pilot.yml';ORCHESTRATOR='yule4kamamchur-ai/ALFA-TARGET10-ORCHESTRATOR';ORCHESTRATOR_ID=1508186718
SYNTHETIC_CONFIG=hashlib.sha256(b'T10_SYNTHETIC_CUSTODY_V1_NO_MARKET_DATA').hexdigest()
INITIAL_SOURCE=hashlib.sha1(b'T10_SYNTHETIC_CUSTODY_V1_GENESIS').hexdigest();INITIAL_TS=1000
Q='mutation Pilot($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){clientMutationId commit{oid} ref{name prefix target{oid} repository{databaseId nameWithOwner isPrivate}}}}'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):return None

def wire(method,path,token,body=None):
    data=canonical(body) if body is not None else None
    require(type(token) is str and 12<=len(token)<=4096 and (data is None or len(data)<=32768),'HOLD_HTTP_SCOPE')
    req=Request('https://api.github.com'+path,method=method,data=data,headers={'Accept':'application/vnd.github+json','Authorization':'Bearer '+token,
               'Content-Type':'application/json','User-Agent':'ALFA-target10-synthetic-custody','X-GitHub-Api-Version':'2022-11-28'})
    with build_opener(NoRedirect()).open(req,timeout=8) as r:
        raw=r.read(2_000_001);require(len(raw)<=2_000_000,'HOLD_HTTP_CAP');return r.status,json.loads(raw),r.headers.get('Link','')

def source(seq):return hashlib.sha1(('T10_SYNTHETIC_CUSTODY_V1:'+str(seq)).encode()).hexdigest(),INITIAL_TS+seq

def files(seq,run,head):
    require(type(seq) is int and 1<=seq<=3 and positive(run) and oid(head),'HOLD_SYNTHETIC_LIMIT')
    ss,ts=source(seq)
    record=canonical({'kind':'SYNTHETIC_ONLY','seq':seq,'run_id':run,'source_sha':ss,'source_ts':ts,'no_market_data':True})
    manifest=canonical({'kind':'SYNTHETIC_ONLY','seq':seq,'run_id':run,'parent':head,'source_sha':ss,'source_ts':ts,
                        'record_sha256':hashlib.sha256(record).hexdigest()})
    return {f'pilot/v1/record-{seq:03d}.json':record,'pilot/v1/manifest.json':manifest},hashlib.sha256(manifest).hexdigest()

class Client:
    def __init__(self,token,role,issue_num,scope,transport=wire):
        scope.valid();require(role in ROLE and positive(issue_num) and scope.branch==PILOT_BRANCH and scope.config_hash==SYNTHETIC_CONFIG,'HOLD_PILOT_SCOPE')
        self.token=token;self.role=role;self.issue=issue_num;self.scope=scope;self.send=transport;self.mutations=0
    def get(self,path):
        allowed=path in ('/installation/repositories?per_page=100',BASE,BASE+f'/issues/{self.issue}',BASE+f'/issues/{self.issue}/comments?per_page=100&page=1',BASE+'/git/ref/heads/t10-pilot-v1')
        allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r'/git/commits/[a-f0-9]{40}',path))
        allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r'/contents/pilot/v1/(?:manifest\.json|record-00[1-3]\.json)\?ref=[a-f0-9]{40}',path))
        require(allowed,'HOLD_GET_ROUTE');st,obj,link=self.send('GET',path,self.token);require(st==200 and not link,'HOLD_GET_OR_PAGINATION');return obj
    def verify_scope(self):
        install=self.get('/installation/repositories?per_page=100');repos=install.get('repositories',[])
        require(install.get('total_count')==1 and len(repos)==1 and repos[0].get('id')==REPO_ID and repos[0].get('full_name')==REPO and repos[0].get('private') is True,'HOLD_APP_INSTALLATION_SCOPE')
        d=self.get(BASE);require(d.get('id')==REPO_ID and d.get('full_name')==REPO and d.get('private') is True,'HOLD_REPO_VISIBILITY')
        i=self.get(BASE+f'/issues/{self.issue}');require(i.get('id')==self.scope.issue_id and i.get('number')==self.issue and i.get('state')=='open' and 'pull_request' not in i and i.get('repository_url')=='https://api.github.com'+BASE,'HOLD_WITNESS_ISSUE')
    def head(self):
        x=self.get(BASE+'/git/ref/heads/t10-pilot-v1');require(x.get('ref')==PILOT_BRANCH and x.get('object',{}).get('type')=='commit' and oid(x['object'].get('sha')),'HOLD_PILOT_REF');return x['object']['sha']
    def comments(self):return self.get(BASE+f'/issues/{self.issue}/comments?per_page=100&page=1')
    def records(self):return extract_verified_comments(self.scope,self.comments(),complete=True)
    def post_comment(self,record):
        require(self.role in ('bootstrap','reserve','ack') and self.mutations==0,'HOLD_COMMENT_ROLE_OR_LIMIT')
        self.mutations+=1;st,obj,link=self.send('POST',BASE+f'/issues/{self.issue}/comments',self.token,{'body':canonical(record).decode('ascii')})
        require(st==201 and not link and positive(obj.get('id')) and obj.get('body')==canonical(record).decode('ascii'),'HOLD_COMMENT_RESULT')
        # Query all pinned comments, confirm exact record and append position.
        actual=self.records();require(actual[-1]==record,'HOLD_COMMENT_READBACK');return actual
    def append(self,expected,reservation,changes):
        require(self.role=='append' and self.mutations==0 and oid(expected) and hash256(reservation),'HOLD_APPEND_ROLE')
        require(len(changes)==2 and 'pilot/v1/manifest.json' in changes and all(re.fullmatch(r'pilot/v1/(?:manifest\.json|record-00[1-3]\.json)',k) and type(v) is bytes and len(v)<4096 for k,v in changes.items()),'HOLD_FILE_SCOPE')
        body={'query':Q,'variables':{'input':{'branch':{'repositoryNameWithOwner':REPO,'branchName':'t10-pilot-v1'},'expectedHeadOid':expected,
                     'message':{'headline':'TARGET10 synthetic custody pilot only'},'clientMutationId':reservation,
                     'fileChanges':{'additions':[{'path':k,'contents':base64.b64encode(v).decode('ascii')} for k,v in sorted(changes.items())]}}}}
        self.mutations+=1;st,obj,link=self.send('POST','/graphql',self.token,body)
        require(st==200 and not link and not obj.get('errors'),'HOLD_CAS_RESULT');x=obj['data']['createCommitOnBranch'];rf=x['ref'];h=x['commit']['oid'];rp=rf['repository']
        require(x.get('clientMutationId')==reservation and oid(h) and rp.get('databaseId')==REPO_ID and rp.get('nameWithOwner')==REPO and rp.get('isPrivate') is True and rf.get('prefix','')+rf.get('name','')==PILOT_BRANCH and rf.get('target',{}).get('oid')==h,'HOLD_CAS_READBACK')
        return h
    def readback(self,head,parent,expected_files):
        require(self.head()==head and oid(head) and oid(parent),'HOLD_HEAD_READBACK')
        c=self.get(BASE+'/git/commits/'+head);require(c.get('sha')==head and [p.get('sha') for p in c.get('parents',[])]==[parent] and oid(c.get('tree',{}).get('sha')),'HOLD_PARENT_READBACK')
        for path,raw in expected_files.items():
            x=self.get(BASE+'/contents/'+path+'?ref='+head)
            require(x.get('path')==path and x.get('type')=='file' and x.get('encoding')=='base64' and x.get('size')==len(raw),'HOLD_FILE_READBACK')
            decoded=base64.b64decode(''.join(x['content'].splitlines()),validate=True)
            blob=hashlib.sha1(b'blob '+str(len(decoded)).encode()+b'\0'+decoded).hexdigest()
            require(decoded==raw and x.get('sha')==blob,'HOLD_BLOB_READBACK')

def execute(c,run,initial_head):
    c.verify_scope();head=c.head();comments=c.comments()
    if c.role=='bootstrap':
        require(not comments and head==initial_head and oid(initial_head),'HOLD_GENESIS_ALREADY_EXISTS_OR_HEAD_DRIFT')
        g=genesis(REPO_ID,c.scope.issue_id,SYNTHETIC_CONFIG,head,INITIAL_SOURCE,INITIAL_TS,PILOT_BRANCH,c.scope.actor_id)
        require(g['digest']==c.scope.genesis_digest,'HOLD_GENESIS_PIN')
        c.post_comment(g);return 'SYNTHETIC_CUSTODY_BOOTSTRAP_OK'
    require(bool(comments),'HOLD_MISSING_GENESIS')
    records=extract_verified_comments(c.scope,comments,complete=True)
    tip,pending=replay(c.scope,records)
    if c.role=='reserve':
        # Hard cap three synthetic records and no recovery/duplicate retry.
        require(pending is None and tip['seq']<3 and head==tip['head'],'HOLD_PILOT_LIMIT_OR_PENDING')
        seq=tip['seq']+1;ss,ts=source(seq);_,mh=files(seq,run,head)
        rec=plan_reserve(c.scope,records,head,ss,ts,hashlib.sha256(b'SYNTHETIC_ONLY').hexdigest(),mh,run);c.post_comment(rec)
    elif c.role=='append':
        require(pending is not None and pending['run_id']==run,'HOLD_NO_RESERVATION')
        payload,mh=files(pending['seq'],run,pending['expected_head'])
        expected=permit_append(c.scope,records,head,pending['digest'],mh,run)
        new=c.append(expected,pending['digest'],payload);c.readback(new,expected,payload)
    else:
        require(pending is not None and pending['run_id']==run,'HOLD_NO_RESERVATION')
        payload,mh=files(pending['seq'],run,pending['expected_head']);c.readback(head,pending['expected_head'],payload)
        rec=plan_ack(c.scope,records,reservation=pending['digest'],actual_head=head,actual_parent=pending['expected_head'],actual_manifest=mh,run_id=run,source_sha=pending['source_end'],source_ts=pending['source_end_ts'])
        c.post_comment(rec)
    return 'SYNTHETIC_CUSTODY_'+c.role.upper()+'_OK'

def main(argv=None,env=os.environ):
    try:
        argv=sys.argv[1:] if argv is None else argv
        require(len(argv)==1 and argv[0] in ROLE and env.get('TARGET10_SYNTHETIC_PILOT')=='true','HOLD_PILOT_OFF')
        require(env.get('GITHUB_ACTIONS')=='true' and env.get('GITHUB_REPOSITORY')==ORCHESTRATOR and env.get('GITHUB_REPOSITORY_ID')==str(ORCHESTRATOR_ID) and
                env.get('GITHUB_REF')=='refs/heads/main' and env.get('GITHUB_REF_PROTECTED')=='true' and env.get('GITHUB_EVENT_NAME')=='workflow_dispatch' and
                env.get('GITHUB_RUN_ATTEMPT')=='1' and env.get('GITHUB_ACTOR_ID')==OWNER_ID and env.get('GITHUB_ACTOR') and env.get('GITHUB_ACTOR')==env.get('GITHUB_TRIGGERING_ACTOR') and
                env.get('GITHUB_WORKFLOW_REF')==ORCHESTRATOR+'/'+WORKFLOW+'@refs/heads/main' and env.get('GITHUB_WORKFLOW_SHA')==env.get('GITHUB_SHA') and
                env.get('GITHUB_SHA')==env.get('TARGET10_APPROVED_CUSTODY_BUILD') and oid(env.get('GITHUB_SHA')),'HOLD_PILOT_WORKFLOW')
        require(env.get('TARGET10_PILOT_BOOTSTRAP')==('true' if argv[0]=='bootstrap' else 'false'),'HOLD_BOOTSTRAP_MODE')
        require(env.get('PILOT_INSTALLATION_ID')==env.get('TARGET10_CUSTODY_INSTALLATION_ID') and env.get('PILOT_INSTALLATION_ID','').isdigit() and env.get('PILOT_APP_SLUG')==env.get('TARGET10_CUSTODY_APP_SLUG') and env.get('PILOT_APP_SLUG'), 'HOLD_APP_PIN')
        scope=Scope(REPO_ID,int(env['TARGET10_PILOT_ISSUE_ID']),env['TARGET10_PILOT_GENESIS_DIGEST'],SYNTHETIC_CONFIG,PILOT_BRANCH,int(env['TARGET10_CUSTODY_APP_BOT_ID']))
        c=Client(env['PILOT_TOKEN'],argv[0],int(env['TARGET10_PILOT_ISSUE_NUMBER']),scope)
        print(execute(c,int(env['GITHUB_RUN_ID']),env['TARGET10_PILOT_INITIAL_HEAD']));return 0
    except Exception:
        print('HOLD_SYNTHETIC_CUSTODY');return 3
if __name__=='__main__':raise SystemExit(main())
