"""Exact reviewed public proof package, not live API or a boolean assertion.
Each receipt's signature, canonical bytes, provider snapshot and native raw Git
objects are reverified. Public evidence only; no App, private token or ledger I/O.
"""
from __future__ import annotations
import base64,json,tempfile
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from custody_protocol import require,Hold
from research import target10_economic_proposal as economic
import verify_public_receipt as v
from target10_signed_source import SourceRequest

EVIDENCE_PATH=Path(__file__).resolve().parent/'public_signed_pair_evidence.json'
EVIDENCE_SHA='b37ca01260a2ac0d748e1bb201209b5b4e4a82dba497c34c3573bfa3e0f2af22'
EVIDENCE_SIZE=34756
# Independently reviewed export run and exact immutable artifact ZIP provenance.
PROOF_RUN=51335777911
PROOF_BUILD='e89754b816922eac24f85d90930be4ccd34c48d7'
ARTIFACT_ID=17664845312
ARTIFACT_ZIP_SHA='99e4f94ab319471255976259f4f4b8d6b72c90b55b9554a08138063458bb4655'
BUNDLE_SHA=('9f84154c7c8af93ad41545413ee336ce426d7e89ac875f0f73a05e156abe646f',
            'c16433b331bd3a7413cfe35ebadecdda0ef1d46af2f3c6ed9dd30a7f580e88ed')
_PROOF_KEY=object()

@dataclass(frozen=True,init=False)
class EvidenceLookup:
    _key:object
    _receipts:MappingProxyType
    _runs:MappingProxyType
    def __init__(self,key,receipts,runs):
        require(key is _PROOF_KEY,'HOLD_EVIDENCE_CAPABILITY')
        object.__setattr__(self,'_key',key)
        object.__setattr__(self,'_receipts',MappingProxyType(dict(receipts)))
        object.__setattr__(self,'_runs',MappingProxyType(dict(runs)))
    def __call__(self,run,build):
        raw=self._receipts.get((run,build));return json.loads(raw) if raw else None
    def run_lookup(self,run):
        # Existing native verifier asks by exact decimal run string.
        raw=self._runs.get(str(run));return json.loads(raw) if raw else None

def require_verified_reader(reader,source_build):
    require(type(reader) is EvidenceLookup and reader._key is _PROOF_KEY and len(reader._receipts)==len(reader._runs)==2
            and all(p.source_build()==source_build and reader._receipts.get((p.source_run(),p.source_build()))==p.raw_receipt
                    and str(p.source_run()) in reader._runs for p in v.APPROVED_PINS),'HOLD_ECONOMIC_RECEIPT_READER_REQUIRED')
    obj=json.loads(_read_exact(EVIDENCE_PATH))
    for p,record in zip(v.APPROVED_PINS,obj['records']):
        require(reader._runs[str(p.source_run())]==v.canon(record['metadata'][f'/actions/runs/{p.source_run()}']),
                'HOLD_ECONOMIC_RUN_EVIDENCE_PIN')

def _read_exact(path):
    # No path input from jobs, no redirect, no secret or network artifact loader.
    require(path.resolve()==path and path.is_file() and path.stat().st_size==EVIDENCE_SIZE,'HOLD_EVIDENCE_FILE')
    raw=path.read_bytes()
    require(len(raw)==EVIDENCE_SIZE and v.sha(raw)==EVIDENCE_SHA,'HOLD_EVIDENCE_HASH')
    return raw

def read_pinned():
    raw=_read_exact(EVIDENCE_PATH);obj=json.loads(raw)
    require(v.canon(obj)==raw and set(obj)=={'version','repository_id','proof_run','proof_build','records'}
            and obj['version']=='ALFA_SIGNED_PUBLIC_PAIR_EVIDENCE_V1' and obj['repository_id']==v.REPO_ID
            and obj['proof_run']==PROOF_RUN and obj['proof_build']==PROOF_BUILD and type(obj['records']) is list
            and len(obj['records'])==2,'HOLD_EVIDENCE_SCHEMA')
    v.require_pair(v.APPROVED_PINS)
    out=[]
    for i,(p,record) in enumerate(zip(v.APPROVED_PINS,obj['records'])):
        require(set(record)=={'receipt_b64','receipt_sha256','signer_run','signer_build','metadata','bundle_b64','bundle_sha256'}
                and record['receipt_sha256']==p.receipt_digest and record['signer_run']==p.signer_run
                and record['signer_build']==p.signer_build and record['bundle_sha256']==BUNDLE_SHA[i],
                'HOLD_EVIDENCE_RECORD_PIN')
        rb=base64.b64decode(record['receipt_b64'],validate=True);bb=base64.b64decode(record['bundle_b64'],validate=True)
        require(rb==p.raw_receipt and v.sha(rb)==p.receipt_digest and 0<len(bb)<=2*1024*1024 and v.sha(bb)==BUNDLE_SHA[i],
                'HOLD_EVIDENCE_BUNDLE_PIN')
        bundle=json.loads(bb);require(type(bundle) is dict and v.canon(bundle)==bb,'HOLD_EVIDENCE_BUNDLE_SCHEMA')
        r=p.receipt();meta=record['metadata']
        paths={'',f'/actions/runs/{p.source_run()}',f'/actions/runs/{p.signer_run}',
               '/git/commits/'+r['runtime_sha'],'/git/trees/'+r['runtime_tree']+'?recursive=1'}
        require(type(meta) is dict and set(meta)==paths,'HOLD_EVIDENCE_METADATA_PIN')
        # Exact approved historical provider snapshot. This is not a live run-status query.
        begin,end=v.verify_origin(p,lambda path:meta[path])
        out.append((p,bundle,begin,end,v.canon(meta[f'/actions/runs/{p.source_run()}'])))
    return tuple(out)

def preflight(source_repo,pins,requests):
    """Reverify both exact signatures before any native Git proof or custody access."""
    pins.validate()
    expected=tuple(SourceRequest(r['runtime_sha'],r['build_sha'],r['run_id'],r['updated_ts'])
                   for r in (p.receipt() for p in v.APPROVED_PINS))
    require(type(requests) is tuple and requests==expected and all(r.source_build==pins.source_build for r in requests),
            'HOLD_EVIDENCE_EXACT_PAIR')
    runner=economic.runner
    old,new=requests
    require(old.source_ts<new.source_ts and runner._run_git(source_repo,['show','-s','--format=%P',new.source_sha]).split()==[old.source_sha],
            'HOLD_SOURCE_GAP_OR_REPLAY')
    items=read_pinned()
    receipts={};runs={}
    with tempfile.TemporaryDirectory(prefix='alfa-public-proof-pair-') as tmp:
        root=Path(tmp);binary=v.stage('GH_ARCHIVE_EXTRACT',v.install_gh,root)
        for i,(p,bundle,begin,end,run_raw) in enumerate(items):
            # One hash-verified binary, separate fresh CLI config/cache per proof.
            work=root/f'proof-{i}';work.mkdir(mode=0o700)
            result=v.stage('GH_VERIFY',v.run_gh,work,binary,p.raw_receipt,bundle,p)
            v.stage('RESULT',v.check_verified,result,begin,end,p)
            receipts[(p.source_run(),p.source_build())]=p.raw_receipt;runs[str(p.source_run())]=run_raw
    lookup=EvidenceLookup(_PROOF_KEY,receipts,runs)
    require_verified_reader(lookup,pins.source_build)
    for r in requests:
        mem=json.loads(runner._run_git(source_repo,['show',f'{r.source_sha}:{runner.DEFAULT_MEMORY_PATH}']))
        require(mem['last_run_ts']==r.source_ts and runner._verified_native_terminal(source_repo,runner.DEFAULT_REF,r.source_sha,mem,
                receipt_lookup=lookup,run_lookup=lookup.run_lookup),'HOLD_NATIVE_RECEIPT')
    return lookup
