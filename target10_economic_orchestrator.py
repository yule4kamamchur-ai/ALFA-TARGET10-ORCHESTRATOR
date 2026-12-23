"""Protected manual first economic record caller; no private values in output.
No scheduler, scanner, synthetic reuse or automatic checkpoint advancement.
Reviewed public model and exact signed pair are fetched by the protected job.
"""
from __future__ import annotations
import os,sys
from pathlib import Path
from dataclasses import dataclass
from custody_protocol import Scope,genesis,require,oid,hash256,positive,Hold
import target10_economic_custody as custody
import target10_offline_evidence as signed
import verify_public_receipt as public

REPO='yule4kamamchur-ai/ALFA-TARGET10-ORCHESTRATOR'
REPO_ID='1508186718';OWNER_ID='286479969';WORKFLOW='.github/workflows/custody-economic.yml'
MODEL_BUILD='1d7e447d01bfcc91da925c59c735fb654671e138'
SOURCE_BUILD='142d4b137c0a9dc8e9b486f9f6be730ee88f5ef9'
ROLE_MODE={'reserve':'one-economic-cycle',
           'append':'one-economic-cycle','ack':'one-economic-cycle','inspect':'inspect-economic-recovery'}
@dataclass(frozen=True)
class SourcePin:
    source_build:str=SOURCE_BUILD
    def validate(self):require(self.source_build==SOURCE_BUILD,'HOLD_ORCHESTRATOR_SOURCE_BUILD')
def lane(env,role):
    expected={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':REPO,'GITHUB_REPOSITORY_ID':REPO_ID,'GITHUB_REF':'refs/heads/main',
              'GITHUB_REF_PROTECTED':'true','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_ACTOR_ID':OWNER_ID,
              'GITHUB_WORKFLOW_REF':REPO+'/'+WORKFLOW+'@refs/heads/main','TARGET10_ECONOMIC_PILOT':'true',
              'TARGET10_SYNTHETIC_PILOT':'false','TARGET10_PILOT_BOOTSTRAP':'false','TARGET10_KEY_DIAGNOSTIC_ENABLED':'false',
              'ALFA_APPROVED_SOURCE_BUILD':SOURCE_BUILD,'TARGET10_APPROVED_ECONOMIC_MODEL_BUILD':MODEL_BUILD}
    require(all(env.get(k)==v for k,v in expected.items()) and env.get('GITHUB_ACTOR') and env.get('GITHUB_ACTOR')==env.get('GITHUB_TRIGGERING_ACTOR')
            and oid(env.get('GITHUB_SHA')) and env['GITHUB_SHA']==env.get('GITHUB_WORKFLOW_SHA')==env.get('REVIEWED_BUILD')
            ==env.get('TARGET10_APPROVED_ECONOMIC_BUILD'),'HOLD_ECONOMIC_ORCHESTRATOR_LANE')
    mode=env.get('ECONOMIC_MODE')
    require(mode in set(ROLE_MODE.values()) and (role=='proof' or (role in ROLE_MODE and ROLE_MODE[role]==mode)),'HOLD_ECONOMIC_ORCHESTRATOR_MODE')
    require(env.get('TARGET10_ECONOMIC_BOOTSTRAP')==('true' if mode=='bootstrap-economic-witness' else 'false'),
            'HOLD_ECONOMIC_ORCHESTRATOR_BOOTSTRAP')
    require(mode!='bootstrap-economic-witness' and env.get('TARGET10_ECONOMIC_NEXT_SEQUENCE') in ('2','3'),
            'HOLD_ECONOMIC_NEXT_SEQUENCE')
    return number(env,'GITHUB_RUN_ID')
def number(env,key,*,zero=False):
    raw=env.get(key,'');require(type(raw) is str and raw.isascii() and raw.isdecimal() and len(raw)<=16 and
        (raw=='0' if zero and raw=='0' else raw[0]!='0'),'HOLD_ECONOMIC_PIN_NUMBER')
    n=int(raw);require(n>=0 if zero else n>0,'HOLD_ECONOMIC_PIN_NUMBER');return n

def model_dirs(env):
    temp=Path(env['RUNNER_TEMP']);model=temp/'target10-reviewed-model';source=temp/'target10-public-source'
    require(temp.is_absolute() and model.resolve()==model and source.resolve()==source and model.is_dir() and source.is_dir(),
            'HOLD_ECONOMIC_MODEL_PATH')
    r=custody.economic.runner
    require(r._run_git(str(model),['rev-parse','HEAD'])==MODEL_BUILD and
            r._run_git(str(model),['status','--porcelain','--untracked-files=all'])=='' and
            all(Path(m.__file__).resolve().is_relative_to(model) for m in (custody.economic,public)),
            'HOLD_ECONOMIC_MODEL_BUILD')
    return str(model),str(source)
def source_requests(sequence):
    return signed.exact_requests(sequence)
def protected_pins(env,requests):
    issue_id=number(env,'TARGET10_ECONOMIC_ISSUE_ID');issue_num=number(env,'TARGET10_ECONOMIC_ISSUE_NUMBER')
    require(issue_id!=number(env,'TARGET10_PILOT_ISSUE_ID') and issue_num!=number(env,'TARGET10_PILOT_ISSUE_NUMBER'),
            'HOLD_PRODUCTION_WITNESS_SEPARATION')
    initial=env.get('TARGET10_ECONOMIC_INITIAL_HEAD');g=env.get('TARGET10_ECONOMIC_GENESIS_DIGEST')
    actor=number(env,'TARGET10_CUSTODY_APP_BOT_ID')
    scope=Scope(custody.economic.REPO_ID,issue_id,g,custody.economic.runner.APPROVED_CONFIG_SHA256,custody.BRANCH,actor)
    pins=custody.Pins(scope,issue_num,initial,MODEL_BUILD,SOURCE_BUILD,number(env,'TARGET10_CUSTODY_INSTALLATION_ID'),
                      env.get('TARGET10_CUSTODY_APP_SLUG',''))
    pins.validate()
    origin=signed.chain_pins()[0][1].receipt()
    require(genesis(scope.repository_id,issue_id,scope.config_hash,initial,origin['runtime_sha'],origin['updated_ts'],scope.branch,actor)['digest']==g,
            'HOLD_ECONOMIC_GENESIS_EXACT_SOURCE')
    checkpoint=custody.ExternalPin(number(env,'TARGET10_EXTERNAL_CHECKPOINT_SEQ',zero=True),
                                  env.get('TARGET10_EXTERNAL_CHECKPOINT_HEAD'),env.get('TARGET10_EXTERNAL_CHECKPOINT_ACK'))
    checkpoint.validate()
    identity=custody.AppIdentity(number(env,'ECONOMIC_INSTALLATION_ID'),env.get('ECONOMIC_APP_SLUG',''))
    pins.verify_identity(identity)
    return pins,checkpoint,identity

def run(env,role):
    run_id=lane(env,role);model,source=model_dirs(env);sequence=number(env,'TARGET10_ECONOMIC_NEXT_SEQUENCE');requests=source_requests(sequence)
    # Every role reauthenticates exact immutable source proof before private API.
    # Shared proof job is also required before any role App token is minted.
    lookup=signed.preflight(source,SourcePin(),requests)
    if role=='proof':return 'ECONOMIC_SOURCE_PAIR_VERIFIED'
    pins,checkpoint,identity=protected_pins(env,requests)
    require(checkpoint.seq==sequence-1 or (role=='inspect' and checkpoint.seq==sequence),
            'HOLD_ECONOMIC_NEXT_CHECKPOINT')
    custody.verify_model(model,pins)
    wire=custody.private_wire(pins,role,env.get('ECONOMIC_TOKEN',''),identity)
    client=custody.Client(pins,role,wire,identity)
    if role=='inspect':
        return custody.inspect_recovery(client,model,source,requests[-1].source_sha,checkpoint=checkpoint,receipt_lookup=lookup,approved=True)
    latest=requests[-1]
    return custody.execute(client,model,source,run_id,latest.source_sha,latest.source_ts,
                           approved=True,receipt_lookup=lookup,checkpoint=checkpoint)

SAFE_HOLDS=frozenset((
    'HOLD_ACK_CHAIN',
    'HOLD_APPEND_ROLE',
    'HOLD_APP_BOT',
    'HOLD_APP_IDENTITY',
    'HOLD_BOOTSTRAP',
    'HOLD_BYTES_READBACK',
    'HOLD_CAS_IDENTITY',
    'HOLD_CAS_OR_PROPOSAL_MISMATCH',
    'HOLD_CAS_RESULT',
    'HOLD_COMMENT_CAP',
    'HOLD_COMMENT_COUNT',
    'HOLD_COMMENT_IDENTITY',
    'HOLD_COMMENT_LINK',
    'HOLD_COMMENT_PAGE',
    'HOLD_COMMENT_PAGINATION',
    'HOLD_COMMENT_READBACK',
    'HOLD_COMMENT_RESULT',
    'HOLD_COMMENT_SCHEMA',
    'HOLD_COMMENT_SIZE',
    'HOLD_COMMIT_READBACK',
    'HOLD_DUPLICATE_SOURCE_RECEIPT',
    'HOLD_ECONOMIC_COMMAND',
    'HOLD_ECONOMIC_GENESIS_EXACT_SOURCE',
    'HOLD_ECONOMIC_MODEL_BUILD',
    'HOLD_ECONOMIC_MODEL_PATH',
    'HOLD_ECONOMIC_OFF',
    'HOLD_ECONOMIC_ORCHESTRATOR',
    'HOLD_ECONOMIC_NEXT_SEQUENCE',
    'HOLD_ECONOMIC_NEXT_CHECKPOINT',
    'HOLD_ECONOMIC_GENESIS_GIT_ANCHOR',
    'HOLD_ECONOMIC_ORCHESTRATOR_BOOTSTRAP',
    'HOLD_ECONOMIC_ORCHESTRATOR_LANE',
    'HOLD_ECONOMIC_ORCHESTRATOR_MODE',
    'HOLD_ECONOMIC_PINS',
    'HOLD_ECONOMIC_PIN_NUMBER',
    'HOLD_ECONOMIC_PROOF_CAP',
    'HOLD_ECONOMIC_RECEIPT_READER_REQUIRED',
    'HOLD_ECONOMIC_RESULT',
    'HOLD_EXACT_RESERVATION',
    'HOLD_EXTERNAL_CHECKPOINT_DRIFT',
    'HOLD_EXTERNAL_CHECKPOINT_PIN',
    'HOLD_EXTERNAL_GENESIS_PIN',
    'HOLD_FILE_BLOB',
    'HOLD_FILE_CAP',
    'HOLD_FILE_META',
    'HOLD_FILE_SCHEMA',
    'HOLD_GENESIS_PIN',
    'HOLD_GENESIS_SCHEMA',
    'HOLD_GENESIS_SOURCE',
    'HOLD_GENESIS_SOURCE_RECEIPT',
    'HOLD_GET_PERMIT',
    'HOLD_HEAD',
    'HOLD_HEAD_DRIFT',
    'HOLD_INCOMPLETE_COMMENT_CHAIN',
    'HOLD_INSTALLATION',
    'HOLD_LEDGER_WITNESS_DIVERGENCE',
    'HOLD_MODEL_BUILD',
    'HOLD_MUTATION_CAPABILITY',
    'HOLD_MUTATION_PERMIT',
    'HOLD_NATIVE_BLOB',
    'HOLD_NATIVE_RECEIPT',
    'HOLD_NATIVE_RUN',
    'HOLD_NONCANONICAL',
    'HOLD_NONCANONICAL_WITNESS',
    'HOLD_NONVIRGIN_GENESIS',
    'HOLD_NO_ACK_RESERVATION',
    'HOLD_NO_EXACT_RESERVATION',
    'HOLD_ORCHESTRATOR_SOURCE_BUILD',
    'HOLD_OUTSIDE_SCOPE_CHANGED',
    'HOLD_PENDING_RESERVATION',
    'HOLD_PRIOR_BOOKS',
    'HOLD_PRIOR_MANIFEST_HASH',
    'HOLD_PRIVATE_REPO',
    'HOLD_PRIVATE_TRANSPORT',
    'HOLD_PRODUCTION_FILE_SCOPE',
    'HOLD_PRODUCTION_REF',
    'HOLD_PRODUCTION_SCOPE',
    'HOLD_PRODUCTION_TREE_PATHS',
    'HOLD_PRODUCTION_WITNESS_SEPARATION',
    'HOLD_PROPOSAL_OFF',
    'HOLD_READ',
    'HOLD_READ_ROUTE',
    'HOLD_RECEIPT_CAPABILITY',
    'HOLD_RECEIPT_MISMATCH',
    'HOLD_RECOVERY_HEAD',
    'HOLD_RECOVERY_OFF',
    'HOLD_RECOVERY_PROPOSAL',
    'HOLD_RECOVERY_RESERVATION',
    'HOLD_RESERVATION_CHAIN',
    'HOLD_RESERVE_HEAD',
    'HOLD_ROLE',
    'HOLD_ROLE_HEAD',
    'HOLD_SCOPE_PIN',
    'HOLD_SIGNED_RECEIPT_BYTES',
    'HOLD_SOURCE_BUILD',
    'HOLD_SOURCE_BUILD_PIN',
    'HOLD_SOURCE_CLOCK',
    'HOLD_SOURCE_GAP_OR_REPLAY',
    'HOLD_SOURCE_READ',
    'HOLD_SOURCE_REQUEST',
    'HOLD_SOURCE_REQUEST_COUNT',
    'HOLD_STATE_SCOPE',
    'HOLD_TOKEN',
    'HOLD_TREE_ENTRY',
    'HOLD_TREE_READBACK',
    'HOLD_UNEXPECTED_PAGINATION',
    'HOLD_UNSIGNED_SOURCE_PIN',
    'HOLD_VERIFIER_BUILD',
    'HOLD_WIRE_BODY',
    'HOLD_WIRE_CAP',
    'HOLD_WIRE_ROUTE',
    'HOLD_WITNESS_HASH',
    'HOLD_WITNESS_ISSUE',
    'HOLD_WITNESS_MISSING',
    'HOLD_WITNESS_ROLE',
    'HOLD_WITNESS_SCHEMA',
    'HOLD_WITNESS_SCOPE',
))
RESULTS=frozenset(('ECONOMIC_SOURCE_PAIR_VERIFIED','ECONOMIC_BOOTSTRAP_OK','ECONOMIC_RESERVE_OK','ECONOMIC_APPEND_OK','ECONOMIC_ACK_OK',
                   'ECONOMIC_RECOVERY_READY','ECONOMIC_RECOVERY_RESERVED_NO_APPEND','ECONOMIC_RECOVERY_APPENDED_NEEDS_ACK',
                   'ECONOMIC_RECOVERY_ACKED_EXTERNAL_PIN_REQUIRED'))
def main():
    try:
        require(len(sys.argv)==2,'HOLD_ECONOMIC_COMMAND')
        result=run(os.environ,sys.argv[1]);require(result in RESULTS,'HOLD_ECONOMIC_RESULT')
        print(result);return 0
    except (public.DiagnosticHold,signed.next_verifier.DiagnosticHold) as exc:
        # Produced only by exact immutable V5 verifier's bounded stage classifier.
        print(str(exc));return 3
    except (Hold,custody.economic.Hold) as exc:
        reason=str(exc)
        print(reason if reason in SAFE_HOLDS else 'HOLD_ECONOMIC_ORCHESTRATOR');return 3
    except Exception:
        print('HOLD_ECONOMIC_ORCHESTRATOR');return 3
if __name__=='__main__':raise SystemExit(main())
