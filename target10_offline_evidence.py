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
import verify_next_public_receipts as next_verifier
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
# Exact second independently checked public artifact and its immutable exporter.
NEXT_ARTIFACT_ID=17667007651
NEXT_ARTIFACT_ZIP_SHA='b208cedd231f399195e1be93140ef8a7744be3119944dd1b8376251b5ef54f66'
# (path,size,json_sha,proof_run,proof_build,bundle_hashes,verifier)
NEXT_PACKAGE=(Path(__file__).resolve().parent/'public_signed_next_pair_evidence.json',35068,
              '49feca0ac5ed9ad653e7fed3cfdbc25efc165b8908edaf4fbf49659c7bcbbd72',51345237303,
              '74c047d5b26395b90ef20d4510be03bcf84fec57',
              ('b395f6fee8816d111c838439f01affed998b188bed2e62bd2790d13af3d69bec',
               '16aae83929b59b5748d60c06fc243a22ec1cbc744762de6121751a39a93873fe'),next_verifier)
_PROOF_KEY=object()
def chain_pins():
    v.require_pair(v.APPROVED_PINS)
    next_verifier.require_pair(next_verifier.APPROVED_PINS)
    rows=tuple((v,p) for p in v.APPROVED_PINS)+tuple((next_verifier,p) for p in next_verifier.APPROVED_PINS)
    receipts=[p.receipt() for _,p in rows]
    require(len(rows)==4 and len({r['build_sha'] for r in receipts})==1 and len({r['run_id'] for r in receipts})==4
            and all(b['runtime_parent']==a['runtime_sha'] and b['updated_ts']>a['updated_ts']
                    for a,b in zip(receipts,receipts[1:])),'HOLD_ECONOMIC_SOURCE_CHAIN')
    return rows

def exact_requests(sequence):
    require(type(sequence) is int and sequence in (2,3),'HOLD_ECONOMIC_NEXT_SEQUENCE')
    selected=chain_pins()[sequence-1:sequence+1]
    return tuple(SourceRequest(r['runtime_sha'],r['build_sha'],r['run_id'],r['updated_ts'])
                 for r in (p.receipt() for _,p in selected))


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
    require(type(reader) is EvidenceLookup and reader._key is _PROOF_KEY and len(reader._receipts)==len(reader._runs)==2,
            'HOLD_ECONOMIC_RECEIPT_READER_REQUIRED')
    selected=[seq for seq in (2,3) if set(reader._receipts)=={q.key() for q in exact_requests(seq)}]
    require(len(selected)==1,'HOLD_ECONOMIC_RECEIPT_READER_REQUIRED')
    items=read_pinned()
    for _,p,_,_,_,run_raw in items[selected[0]-1:selected[0]+1]:
        require(p.source_build()==source_build and reader._receipts.get((p.source_run(),p.source_build()))==p.raw_receipt
                and reader._runs.get(str(p.source_run()))==run_raw,'HOLD_ECONOMIC_RUN_EVIDENCE_PIN')

def _read_exact(path,size,digest):
    require(path.resolve()==path and path.is_file() and path.stat().st_size==size,'HOLD_EVIDENCE_FILE')
    raw=path.read_bytes()
    require(len(raw)==size and v.sha(raw)==digest,'HOLD_EVIDENCE_HASH')
    return raw

def _read_package(spec):
    path,size,digest,proof_run,proof_build,bundles,verifier=spec
    raw=_read_exact(path,size,digest);obj=json.loads(raw)
    require(v.canon(obj)==raw and set(obj)=={'version','repository_id','proof_run','proof_build','records'}
            and obj['version']=='ALFA_SIGNED_PUBLIC_PAIR_EVIDENCE_V1' and obj['repository_id']==v.REPO_ID
            and obj['proof_run']==proof_run and obj['proof_build']==proof_build and type(obj['records']) is list
            and len(obj['records'])==2,'HOLD_EVIDENCE_SCHEMA')
    verifier.require_pair(verifier.APPROVED_PINS)
    out=[]
    for i,(p,record) in enumerate(zip(verifier.APPROVED_PINS,obj['records'])):
        require(set(record)=={'receipt_b64','receipt_sha256','signer_run','signer_build','metadata','bundle_b64','bundle_sha256'}
                and record['receipt_sha256']==p.receipt_digest and record['signer_run']==p.signer_run
                and record['signer_build']==p.signer_build and record['bundle_sha256']==bundles[i],'HOLD_EVIDENCE_RECORD_PIN')
        rb=base64.b64decode(record['receipt_b64'],validate=True);bb=base64.b64decode(record['bundle_b64'],validate=True)
        require(rb==p.raw_receipt and v.sha(rb)==p.receipt_digest and 0<len(bb)<=2*1024*1024 and v.sha(bb)==bundles[i],
                'HOLD_EVIDENCE_BUNDLE_PIN')
        bundle=json.loads(bb);require(type(bundle) is dict and v.canon(bundle)==bb,'HOLD_EVIDENCE_BUNDLE_SCHEMA')
        r=p.receipt();meta=record['metadata']
        paths={'',f'/actions/runs/{p.source_run()}',f'/actions/runs/{p.signer_run}',
               '/git/commits/'+r['runtime_sha'],'/git/trees/'+r['runtime_tree']+'?recursive=1'}
        require(type(meta) is dict and set(meta)==paths,'HOLD_EVIDENCE_METADATA_PIN')
        begin,end=verifier.verify_origin(p,lambda path:meta[path])
        out.append((verifier,p,bundle,begin,end,v.canon(meta[f'/actions/runs/{p.source_run()}'])))
    return tuple(out)

def read_pinned():
    require(NEXT_PACKAGE is not None,'HOLD_NEXT_EVIDENCE_UNRELEASED')
    chain_pins()
    old=(EVIDENCE_PATH,EVIDENCE_SIZE,EVIDENCE_SHA,PROOF_RUN,PROOF_BUILD,BUNDLE_SHA,v)
    return _read_package(old)+_read_package(NEXT_PACKAGE)

def preflight(source_repo,pins,requests):
    """Reverify both exact signatures before any native Git proof or custody access."""
    pins.validate()
    selected=[seq for seq in (2,3) if requests==exact_requests(seq)]
    require(type(requests) is tuple and len(selected)==1 and all(r.source_build==pins.source_build for r in requests),
            'HOLD_EVIDENCE_EXACT_PAIR')
    runner=economic.runner
    # Original genesis remains the actual first independently verified anchor.
    # Recheck its immutable Git IDs and ancestry after cloning; only the selected
    # adjacent pair gets a receipt lookup capability and fresh signature checks.
    genesis_receipt=chain_pins()[0][1].receipt()
    root=genesis_receipt['runtime_sha']
    old,new=requests
    require(runner._is_ancestor(source_repo,root,old.source_sha) and
            runner._run_git(source_repo,['rev-parse',root+'^{tree}'])==genesis_receipt['runtime_tree'] and
            runner._run_git(source_repo,['rev-parse',root+':state/multi_scanner_state.json'])==genesis_receipt['state_blob'] and
            runner._run_git(source_repo,['rev-parse',root+':'+runner.DEFAULT_MEMORY_PATH])==genesis_receipt['memory_blob'],
            'HOLD_ECONOMIC_GENESIS_GIT_ANCHOR')
    require(old.source_ts<new.source_ts and runner._run_git(source_repo,['show','-s','--format=%P',new.source_sha]).split()==[old.source_sha],
            'HOLD_SOURCE_GAP_OR_REPLAY')
    items=read_pinned()[selected[0]-1:selected[0]+1]
    receipts={};runs={}
    with tempfile.TemporaryDirectory(prefix='alfa-public-proof-pair-') as tmp:
        root=Path(tmp);binary=v.stage('GH_ARCHIVE_EXTRACT',v.install_gh,root)
        for i,(verifier,p,bundle,begin,end,run_raw) in enumerate(items):
            # One hash-verified binary, separate fresh CLI config/cache per proof.
            work=root/f'proof-{i}';work.mkdir(mode=0o700)
            result=verifier.stage('GH_VERIFY',verifier.run_gh,work,binary,p.raw_receipt,bundle,p)
            verifier.stage('RESULT',verifier.check_verified,result,begin,end,p)
            receipts[(p.source_run(),p.source_build())]=p.raw_receipt;runs[str(p.source_run())]=run_raw
    lookup=EvidenceLookup(_PROOF_KEY,receipts,runs)
    require_verified_reader(lookup,pins.source_build)
    for r in requests:
        mem=json.loads(runner._run_git(source_repo,['show',f'{r.source_sha}:{runner.DEFAULT_MEMORY_PATH}']))
        require(mem['last_run_ts']==r.source_ts and runner._verified_native_terminal(source_repo,runner.DEFAULT_REF,r.source_sha,mem,
                receipt_lookup=lookup,run_lookup=lookup.run_lookup),'HOLD_NATIVE_RECEIPT')
    return lookup
