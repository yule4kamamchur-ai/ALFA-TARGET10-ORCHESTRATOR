"""OFF-only production custody adapter. No CLI, scheduler or implicit network.
A protected role-scoped caller must supply the reviewed transport and source
verification; this file cannot activate itself. Do not point at the pilot.
"""
from __future__ import annotations
import base64,hashlib,json,re
from dataclasses import dataclass,field
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler
from custody_protocol import (Scope,Hold,require,canonical,genesis,replay,extract_verified_comments,
                              plan_reserve,permit_append,plan_ack,oid,positive,hash256)
from research import target10_economic_proposal as economic
from target10_offline_evidence import require_verified_reader
REPO="yule4kamamchur-ai/ALFA-TARGET10-CUSTODY"
BASE="/repos/"+REPO
BRANCH=economic.BRANCH
REF=BASE+"/git/ref/heads/t10-ledger-v1"
Q="mutation Ledger($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){clientMutationId commit{oid} ref{name prefix target{oid} repository{databaseId nameWithOwner isPrivate}}}}"
ROLES=("bootstrap","reserve","append","ack","inspect")
MAX_PAGES=100 # 10,000 records; fail closed rather than truncate.
MAX_PROOF_CYCLES=3 # actual pilot of economic receipts requires separate release.

# Capability object never serialized or returned to caller. It only authorizes
# the single exact mutation after the validated role planner. This protects
# public primitive calls, not arbitrary code execution within the reviewed runner.
_CAPABILITY_KEY=object()
class _MutationPermit:
    __slots__=('_key','pins','role','path','body_hash','stage')
    def __init__(self,key,pins,role,path,body):
        require(key is _CAPABILITY_KEY,'HOLD_MUTATION_CAPABILITY')
        self._key=key;self.pins=pins;self.role=role;self.path=path
        self.body_hash=hashlib.sha256(canonical(body)).hexdigest();self.stage=0
    def claim(self,key,pins,role,path,body,*,stage):
        require(key is _CAPABILITY_KEY and self._key is key and self.stage==stage
                and self.pins==pins and self.role==role and self.path==path
                and self.body_hash==hashlib.sha256(canonical(body)).hexdigest(),'HOLD_MUTATION_PERMIT')
        self.stage+=1

def _claim(permit,pins,role,path,body,stage):
    require(type(permit) is _MutationPermit,'HOLD_MUTATION_PERMIT')
    permit.claim(_CAPABILITY_KEY,pins,role,path,body,stage=stage)

def _comment_payload(record):
    return {'body':canonical(record).decode('ascii')}

def _append_payload(expected,reservation,files):
    economic.check_files(files)
    return {"query":Q,"variables":{"input":{"branch":{"repositoryNameWithOwner":REPO,"branchName":"t10-ledger-v1"},
                  "expectedHeadOid":expected,"message":{"headline":"TARGET10 isolated economic receipt"},
                  "clientMutationId":reservation,"fileChanges":{"additions":[{"path":p,"contents":base64.b64encode(b).decode("ascii")} for p,b in sorted(files.items())]}}}}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def private_wire(pins,role,token,app_identity):
    """Explicit role token supplied by isolated protected caller; never log token/body."""
    pins.validate();pins.verify_identity(app_identity);require(role in ROLES and type(token) is str and 12<=len(token)<=4096,"HOLD_TOKEN")
    opener=build_opener(NoRedirect())
    def send(method,path,body,permit=None):
        require(type(path) is str,"HOLD_WIRE_ROUTE")
        issue=BASE+f"/issues/{pins.issue_num}"
        if method=="GET":
            allowed=path in ("/installation/repositories?per_page=100",BASE,issue,REF,pins.bot_path())
            allowed=allowed or bool(re.fullmatch(re.escape(issue)+r"/comments\?per_page=100&page=[1-9][0-9]{0,2}",path))
            allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r"/git/commits/[a-f0-9]{40}",path))
            allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r"/git/trees/[a-f0-9]{40}\?recursive=1",path))
            allowed=allowed or any(re.fullmatch(re.escape(BASE+"/contents/"+p)+r"\?ref=[a-f0-9]{40}",path) for p in economic.PATHS)
        elif method=="POST" and role in ("bootstrap","reserve","ack"):
            allowed=path==issue+"/comments" and type(body) is dict and set(body)=={"body"} and type(body["body"]) is str and len(body["body"])<=4096
        elif method=="POST" and role=="append":
            allowed=path=="/graphql" and type(body) is dict and body.get("query")==Q and set(body)=={"query","variables"}
            if allowed:
                x=body["variables"]["input"];f=x["fileChanges"];adds=f["additions"]
                allowed=(x["branch"]=={"repositoryNameWithOwner":REPO,"branchName":"t10-ledger-v1"} and oid(x["expectedHeadOid"])
                         and hash256(x["clientMutationId"]) and set(f)=={"additions"} and len(adds)==len(economic.PATHS)
                         and {z["path"] for z in adds}==economic.PATHS and all(set(z)=={"path","contents"} for z in adds))
        else:allowed=False
        require(allowed,"HOLD_WIRE_ROUTE")
        data=canonical(body) if body is not None else None
        require((method=="GET" and data is None) or
                (method=="POST" and data is not None and len(data)<=3*1024*1024),"HOLD_WIRE_BODY")
        if method=="POST":
            _claim(permit,pins,role,path,body,1)
        else:require(permit is None,"HOLD_GET_PERMIT")
        req=Request("https://api.github.com"+path,method=method,data=data,headers={
            "Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
            "Content-Type":"application/json","User-Agent":"ALFA-economic-custody",
            "X-GitHub-Api-Version":"2022-11-28"})
        try:
            with opener.open(req,timeout=12) as r:
                raw=r.read(4*1024*1024+1);require(len(raw)<=4*1024*1024,"HOLD_WIRE_CAP")
                return r.status,json.loads(raw),r.headers.get("Link","")
        except Exception:
            # Never propagate provider errors containing URLs, headers or payload.
            raise Hold("HOLD_PRIVATE_TRANSPORT") from None
    return send

def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

@dataclass(frozen=True)
class AppIdentity:
    # Caller must read the installation ID and slug from the same pinned
    # create-github-app-token action output that provided this role's token.
    installation_id:int; app_slug:str=field(repr=False)

@dataclass(frozen=True)
class Pins:
    scope:Scope; issue_num:int; initial_head:str; model_build:str; source_build:str
    installation_id:int; app_slug:str=field(repr=False)
    def bot_login(self):return self.app_slug+'[bot]'
    def bot_path(self):return '/users/'+self.app_slug+'%5Bbot%5D'
    def verify_identity(self,app_identity):
        self.validate()
        require(type(app_identity) is AppIdentity and app_identity.installation_id==self.installation_id
                and app_identity.app_slug==self.app_slug,'HOLD_APP_IDENTITY')
    def validate(self):
        self.scope.valid()
        require(self.scope.branch==BRANCH and self.scope.config_hash==economic.runner.APPROVED_CONFIG_SHA256
                and positive(self.issue_num) and oid(self.initial_head) and oid(self.model_build)
                and oid(self.source_build) and positive(self.installation_id) and type(self.app_slug) is str
                and bool(re.fullmatch(r'[a-z0-9-]{1,100}',self.app_slug)),"HOLD_ECONOMIC_PINS")

@dataclass(frozen=True)
class ExternalPin:
    # Protected ORCHESTRATOR environment, outside mutable private branch/witness.
    seq:int;head:str=field(repr=False);ack:str=field(repr=False)
    def validate(self):
        require(type(self.seq) is int and 0<=self.seq<=MAX_PROOF_CYCLES and
                oid(self.head) and hash256(self.ack),'HOLD_EXTERNAL_CHECKPOINT_PIN')
    def match(self,tip):
        self.validate()
        require((tip['seq'],tip['head'],tip['digest'])==(self.seq,self.head,self.ack),
                'HOLD_EXTERNAL_CHECKPOINT_DRIFT')
    def virgin(self,pins):
        self.validate()
        require((self.seq,self.head,self.ack)==(0,pins.initial_head,pins.scope.genesis_digest),
                'HOLD_EXTERNAL_GENESIS_PIN')

class Client:
    def __init__(self,pins,role,send,app_identity):
        pins.validate();pins.verify_identity(app_identity);require(role in ROLES and callable(send),"HOLD_ROLE")
        self.pins=pins;self.scope=pins.scope;self.role=role;self.send=send;self.app_identity=app_identity;self.mutations=0
    def get(self,path):
        issue=BASE+f"/issues/{self.pins.issue_num}"
        allowed=path in ("/installation/repositories?per_page=100",BASE,issue,REF,self.pins.bot_path())
        allowed=allowed or bool(re.fullmatch(re.escape(issue)+r"/comments\?per_page=100&page=[1-9][0-9]{0,2}",path))
        allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r"/git/commits/[a-f0-9]{40}",path))
        allowed=allowed or bool(re.fullmatch(re.escape(BASE)+r"/git/trees/[a-f0-9]{40}\?recursive=1",path))
        allowed=allowed or any(re.fullmatch(re.escape(BASE+"/contents/"+p)+r"\?ref=[a-f0-9]{40}",path) for p in economic.PATHS)
        require(allowed,"HOLD_READ_ROUTE")
        st,obj,link=self.send("GET",path,None);require(st==200,"HOLD_READ")
        return obj,link
    def one(self,path):
        obj,link=self.get(path);require(not link,"HOLD_UNEXPECTED_PAGINATION");return obj
    def verify_scope(self):
        p=self.pins;p.verify_identity(self.app_identity)
        bot=self.one(p.bot_path());require(bot.get('id')==self.scope.actor_id and bot.get('login')==p.bot_login()
                                          and bot.get('type')=='Bot','HOLD_APP_BOT')
        install=self.one("/installation/repositories?per_page=100");repos=install.get("repositories",[])
        require(install.get("total_count")==1 and len(repos)==1 and repos[0].get("id")==economic.REPO_ID
                and repos[0].get("full_name")==REPO and repos[0].get("private") is True,"HOLD_INSTALLATION")
        d=self.one(BASE);require(d.get("id")==economic.REPO_ID and d.get("full_name")==REPO
                                 and d.get("private") is True,"HOLD_PRIVATE_REPO")
        i=self.one(BASE+f"/issues/{p.issue_num}")
        require(i.get("id")==self.scope.issue_id and i.get("number")==p.issue_num and i.get("state")=="open"
                and "pull_request" not in i and i.get("repository_url")=="https://api.github.com"+BASE,"HOLD_WITNESS_ISSUE")
    def head(self):
        x=self.one(REF);require(x.get("ref")==BRANCH and x.get("object",{}).get("type")=="commit"
                                and oid(x["object"].get("sha")),"HOLD_PRODUCTION_REF")
        return x["object"]["sha"]
    def comments(self):
        prefix=BASE+f"/issues/{self.pins.issue_num}/comments?per_page=100&page="
        before=self.one(BASE+f"/issues/{self.pins.issue_num}").get("comments")
        require(type(before) is int and 0<=before<=MAX_PAGES*100,"HOLD_COMMENT_COUNT")
        result=[]
        def finish():
            after=self.one(BASE+f"/issues/{self.pins.issue_num}").get("comments")
            require(after==before==len(result),"HOLD_INCOMPLETE_COMMENT_CHAIN")
            for c in result:
                require(c.get("body")==canonical(json.loads(c["body"])).decode("ascii"),"HOLD_NONCANONICAL_WITNESS")
            return result
        for page in range(1,MAX_PAGES+1):
            rows,link=self.get(prefix+str(page));require(type(rows) is list and len(rows)<=100,"HOLD_COMMENT_PAGE")
            result.extend(rows)
            if not link: return finish()
            # No supplied URL followed. Require only exact next path on official API.
            nexts=re.findall(r'<([^>]+)>; rel="next"',link)
            if not nexts:return finish()
            require(len(nexts)==1 and nexts[0] in ("https://api.github.com"+prefix+str(page+1),),"HOLD_COMMENT_LINK")
        raise Hold("HOLD_COMMENT_CAP")
    def records(self):
        return extract_verified_comments(self.scope,self.comments(),complete=True)
    def commit_tree(self,head,parent=None):
        require(oid(head),"HOLD_HEAD")
        c=self.one(BASE+"/git/commits/"+head)
        require(c.get("sha")==head and oid(c.get("tree",{}).get("sha")) and
                (parent is None or [x.get("sha") for x in c.get("parents",[])]==[parent]),"HOLD_COMMIT_READBACK")
        tree=c["tree"]["sha"];t=self.one(BASE+"/git/trees/"+tree+"?recursive=1")
        require(t.get("sha")==tree and t.get("truncated") is False and type(t.get("tree")) is list,"HOLD_TREE_READBACK")
        rows={}
        for x in t["tree"]:
            path=x.get("path");require(type(path) is str and path not in rows and oid(x.get("sha")),"HOLD_TREE_ENTRY")
            if x.get("type")!="tree":rows[path]=(x.get("mode"),x.get("type"),x["sha"])
        return rows
    def files(self,head,*,virgin=False):
        t=self.commit_tree(head);paths={p for p in t if p.startswith(economic.NS+"/") or p==economic.NS}
        if virgin:
            require(head==self.pins.initial_head and not paths,"HOLD_NONVIRGIN_GENESIS");return {}
        require(paths==economic.PATHS,"HOLD_PRODUCTION_TREE_PATHS")
        result={}
        for p in sorted(paths):
            x=self.one(BASE+"/contents/"+p+"?ref="+head)
            require(x.get("path")==p and x.get("type")=="file" and x.get("encoding")=="base64"
                    and positive(x.get("size")) and x["size"]<=economic.MAX_FILE,"HOLD_FILE_META")
            raw=base64.b64decode("".join(x["content"].splitlines()),validate=True)
            require(len(raw)==x["size"] and x.get("sha")==blob(raw) and t[p]==("100644","blob",blob(raw)),"HOLD_FILE_BLOB")
            result[p]=raw
        economic.check_files(result);return result
    def readback(self,head,parent,files):
        require(self.head()==head,"HOLD_HEAD_DRIFT")
        before=self.commit_tree(parent);after=self.commit_tree(head,parent)
        require({p:v for p,v in before.items() if p not in economic.PATHS}==
                {p:v for p,v in after.items() if p not in economic.PATHS},"HOLD_OUTSIDE_SCOPE_CHANGED")
        require(self.files(head)==dict(files),"HOLD_BYTES_READBACK")
    def post(self,record,*,permit=None):
        require(self.role in ("bootstrap","reserve","ack") and self.mutations==0,"HOLD_WITNESS_ROLE")
        payload=_comment_payload(record);body=payload["body"];require(len(body)<=4096,"HOLD_COMMENT_SIZE")
        path=BASE+f"/issues/{self.pins.issue_num}/comments"
        _claim(permit,self.pins,self.role,path,payload,0)
        self.mutations+=1;st,obj,link=self.send("POST",path,payload,permit)
        require(st==201 and not link and positive(obj.get("id")) and obj.get("body")==body,"HOLD_COMMENT_RESULT")
        rows=self.records();require(rows[-1]==record,"HOLD_COMMENT_READBACK");return rows
    def append(self,expected,reservation,files,*,permit=None):
        require(self.role=="append" and self.mutations==0 and oid(expected) and hash256(reservation),"HOLD_APPEND_ROLE")
        payload=_append_payload(expected,reservation,files)
        _claim(permit,self.pins,self.role,"/graphql",payload,0)
        self.mutations+=1;st,obj,link=self.send("POST","/graphql",payload,permit)
        require(st==200 and not link and not obj.get("errors"),"HOLD_CAS_RESULT")
        x=obj["data"]["createCommitOnBranch"];rf=x["ref"];h=x["commit"]["oid"];repo=rf["repository"]
        require(x.get("clientMutationId")==reservation and oid(h) and rf.get("prefix","")+rf.get("name","")==BRANCH
                and rf.get("target",{}).get("oid")==h and repo.get("databaseId")==economic.REPO_ID
                and repo.get("nameWithOwner")==REPO and repo.get("isPrivate") is True,"HOLD_CAS_IDENTITY")
        return h

def verify_model(model_repo,pins):
    runner=economic.runner;root=Path(model_repo).resolve()
    require(Path(economic.__file__).resolve().is_relative_to(root)
            and runner._run_git(str(root),["rev-parse","HEAD"])==pins.model_build
            and runner._run_git(str(root),["status","--porcelain","--untracked-files=all"])=="",
            "HOLD_MODEL_BUILD")
    require(runner._source_build_pin()==pins.source_build,"HOLD_SOURCE_BUILD")

def _proposal(c,tip,source_repo,source_sha,receipt_lookup):
    scope=c.scope
    prior=c.files(tip["head"],virgin=tip["seq"]==0)
    ctx=economic.Context(economic.REPO_ID,BRANCH,scope.issue_id,scope.genesis_digest,c.pins.model_build,c.pins.source_build,
                         scope.config_hash,tip["head"],tip["digest"],tip["seq"],tip["source_sha"],tip["source_ts"],
                         None if tip["seq"]==0 else tip["manifest_sha256"])
    return economic.propose(source_repo,ctx,prior,source_sha,approved=True,receipt_lookup=receipt_lookup,run_lookup=receipt_lookup.run_lookup)

def execute(c,model_repo,source_repo,run_id,source_sha,source_ts=None,*,approved=False,receipt_lookup=None,checkpoint=None):
    """Reserve/CAS/ACK one cycle. No side effects before explicit protected caller admission.
    Source provenance must be verified by the existing native verifier on every role.
    When no authenticated receipt reader is configured, proposal HOLDs before any write.
    """
    require(approved is True and c.role in ROLES[:-1] and positive(run_id) and oid(source_sha),"HOLD_ECONOMIC_OFF")
    require_verified_reader(receipt_lookup,c.pins.source_build)
    require(type(checkpoint) is ExternalPin,"HOLD_EXTERNAL_CHECKPOINT_PIN");checkpoint.validate()
    verify_model(model_repo,c.pins);c.verify_scope();head=c.head();scope=c.scope
    if c.role=="bootstrap":
        checkpoint.virgin(c.pins)
        require(positive(source_ts) and not c.comments() and head==c.pins.initial_head,"HOLD_BOOTSTRAP")
        c.files(head,virgin=True)
        mem=json.loads(economic.runner._run_git(source_repo,["show",f"{source_sha}:{economic.runner.DEFAULT_MEMORY_PATH}"]))
        require(mem.get("last_run_ts")==source_ts and economic.runner._verified_native_terminal(source_repo,economic.runner.DEFAULT_REF,source_sha,mem,receipt_lookup=receipt_lookup,run_lookup=receipt_lookup.run_lookup),
                "HOLD_GENESIS_SOURCE_RECEIPT")
        g=genesis(economic.REPO_ID,scope.issue_id,scope.config_hash,head,source_sha,source_ts,BRANCH,scope.actor_id)
        require(g["digest"]==scope.genesis_digest,"HOLD_GENESIS_PIN")
        permit=_MutationPermit(_CAPABILITY_KEY,c.pins,c.role,BASE+f"/issues/{c.pins.issue_num}/comments",_comment_payload(g))
        c.post(g,permit=permit);return "ECONOMIC_BOOTSTRAP_OK"
    records=c.records();tip,pending=replay(scope,records)
    checkpoint.match(tip)
    require(tip["seq"]<MAX_PROOF_CYCLES,"HOLD_ECONOMIC_PROOF_CAP")
    if c.role=="reserve":
        require(pending is None and head==tip["head"],"HOLD_RESERVE_HEAD")
    else:
        require(pending is not None and pending["run_id"]==run_id and pending["source_end"]==source_sha,"HOLD_EXACT_RESERVATION")
        require(head==tip["head"] if c.role=="append" else head!=tip["head"],"HOLD_ROLE_HEAD")
    proposal=_proposal(c,tip,source_repo,source_sha,receipt_lookup)
    if c.role=="reserve":
        record=plan_reserve(scope,records,head,proposal.source_sha,proposal.source_ts,
                            proposal.source_receipt_sha256,proposal.manifest_sha256,run_id)
        permit=_MutationPermit(_CAPABILITY_KEY,c.pins,c.role,BASE+f"/issues/{c.pins.issue_num}/comments",_comment_payload(record))
        c.post(record,permit=permit)
    else:
        require(proposal.source_receipt_sha256==pending["source_receipts_sha256"] and proposal.source_ts==pending["source_end_ts"],
                "HOLD_RECEIPT_MISMATCH")
        expected=permit_append(scope,records,tip["head"],pending["digest"],proposal.manifest_sha256,run_id)
        if c.role=="append":
            payload=_append_payload(expected,pending["digest"],proposal.files)
            permit=_MutationPermit(_CAPABILITY_KEY,c.pins,c.role,"/graphql",payload)
            h=c.append(expected,pending["digest"],proposal.files,permit=permit);c.readback(h,expected,proposal.files)
        else:
            c.readback(head,expected,proposal.files)
            record=plan_ack(scope,records,reservation=pending["digest"],actual_head=head,actual_parent=expected,
                            actual_manifest=proposal.manifest_sha256,run_id=run_id,source_sha=proposal.source_sha,
                            source_ts=proposal.source_ts)
            permit=_MutationPermit(_CAPABILITY_KEY,c.pins,c.role,BASE+f"/issues/{c.pins.issue_num}/comments",_comment_payload(record))
            c.post(record,permit=permit)
    return "ECONOMIC_"+c.role.upper()+"_OK"

def inspect_recovery(c,model_repo,source_repo,source_sha,*,checkpoint,receipt_lookup,approved=False):
    """Read-only exact interrupted-transaction classification, never issues permits."""
    require(approved is True and c.role=="inspect" and type(checkpoint) is ExternalPin and oid(source_sha),"HOLD_RECOVERY_OFF")
    checkpoint.validate();require_verified_reader(receipt_lookup,c.pins.source_build)
    verify_model(model_repo,c.pins);c.verify_scope();head=c.head();scope=c.scope
    records=c.records();tip,pending=replay(scope,records)
    if pending is None:
        if (tip["seq"],tip["head"],tip["digest"])==(checkpoint.seq,checkpoint.head,checkpoint.ack):
            require(head==tip["head"],"HOLD_RECOVERY_HEAD")
            return "ECONOMIC_RECOVERY_READY"
        require(tip["seq"]==checkpoint.seq+1 and tip["prev_ack"]==checkpoint.ack and
                tip["parent"]==checkpoint.head and tip["source_sha"]==source_sha and head==tip["head"] and len(records)>=3,
                "HOLD_EXTERNAL_CHECKPOINT_DRIFT")
        previous,res=replay(scope,records[:-1]);checkpoint.match(previous)
        require(res is not None and res["source_end"]==source_sha,"HOLD_RECOVERY_RESERVATION")
        prop=_proposal(c,previous,source_repo,source_sha,receipt_lookup)
        require(prop.source_receipt_sha256==res["source_receipts_sha256"] and prop.source_ts==res["source_end_ts"]
                and prop.manifest_sha256==res["manifest_sha256"]==tip["manifest_sha256"],"HOLD_RECOVERY_PROPOSAL")
        c.readback(head,previous["head"],prop.files)
        return "ECONOMIC_RECOVERY_ACKED_EXTERNAL_PIN_REQUIRED"
    checkpoint.match(tip)
    require(pending["source_end"]==source_sha,"HOLD_RECOVERY_RESERVATION")
    prop=_proposal(c,tip,source_repo,source_sha,receipt_lookup)
    require(prop.source_receipt_sha256==pending["source_receipts_sha256"] and prop.source_ts==pending["source_end_ts"]
            and prop.manifest_sha256==pending["manifest_sha256"],"HOLD_RECOVERY_PROPOSAL")
    if head==tip["head"]:return "ECONOMIC_RECOVERY_RESERVED_NO_APPEND"
    c.readback(head,tip["head"],prop.files)
    return "ECONOMIC_RECOVERY_APPENDED_NEEDS_ACK"
