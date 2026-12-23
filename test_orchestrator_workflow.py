"""Static exact public code-only workflow boundaries; no secrets or network."""
from pathlib import Path
import os,re,subprocess,unittest
WORKFLOW=Path(__file__).with_name('custody-pilot.yml')
if not WORKFLOW.exists():WORKFLOW=Path(__file__).parent/'.github/workflows/custody-pilot.yml'
PINS=('TARGET10_CUSTODY_APP_ID','TARGET10_CUSTODY_INSTALLATION_ID','TARGET10_CUSTODY_APP_SLUG','TARGET10_CUSTODY_APP_BOT_ID','TARGET10_PILOT_ISSUE_ID','TARGET10_PILOT_ISSUE_NUMBER','TARGET10_PILOT_GENESIS_DIGEST','TARGET10_PILOT_INITIAL_HEAD')
def verify(s):
    assert 'schedule:' not in s and 'pull_request' not in s and 'upload-artifact' not in s and 'actions/cache' not in s
    assert s.count('permissions: {}')==1 and 'contents: write\n    steps:' not in s and 'issues: write\n    steps:' not in s
    assert s.count('uses: actions/create-github-app-token@29824e69f54612133e76f7eaac726eef6c875baf')==4
    assert s.count('repositories: ALFA-TARGET10-CUSTODY')==4
    assert s.count('permission-contents: write')==1 and s.count('permission-issues: write')==3
    assert s.count("github.ref_protected")==6 and s.count("github.repository_id == '1508186718'")==6
    assert s.count('environment: target10-orchestrator-main')==6
    for n in PINS:assert 'vars.'+n not in s and s.count('secrets.'+n)==4
    assert s.count('secrets.TARGET10_CUSTODY_APP_PRIVATE_KEY')==5
    assert 'default: verify-only' in s and 'cancel-in-progress: false' in s
    diagnostic=s.split('  key_diagnostic:\n',1)[1].split('  bootstrap:\n',1)[0]
    assert "inputs.mode == 'key-diagnostic'" in diagnostic and 'github.ref_protected' in diagnostic
    assert 'permissions:\n      contents: read' in diagnostic and diagnostic.count('secrets.')==1
    assert 'actions/create-github-app-token' not in diagnostic and 'PILOT_TOKEN' not in diagnostic
    assert 'GITHUB_OUTPUT' not in diagnostic and 'upload-artifact' not in diagnostic
    assert diagnostic.index('HOLD_KEY_DIAGNOSTIC_APPROVAL')<diagnostic.index('secrets.TARGET10_CUSTODY_APP_PRIVATE_KEY')
    assert 'continue-on-error' not in diagnostic and 'always()' not in diagnostic
    assert 'run: node key_diagnostic.mjs' in diagnostic

    for job in ('bootstrap','reserve','append','ack'):
        block=re.split(r'\n  [a-z_]+:\n',s.split('  '+job+':\n',1)[1],maxsplit=1)[0]
        condition,steps=block.split('    steps:\n',1)
        assert 'vars.' not in condition and 'github.ref_protected' in condition and 'github.sha == inputs.reviewed_build' in condition
        assert 'inputs.mode == ' + ("'bootstrap-synthetic-witness'" if job=='bootstrap' else "'one-synthetic-cycle'") in condition
        first=guard_step(steps)
        assert first is not None and 'HOLD_PROTECTED_ENVIRONMENT_APPROVAL' in first and 'exit 3' in first
        assert ('!= \'true\'' if job=='bootstrap' else '!= \'false\'') in first
        assert steps.startswith('      - name: Check protected environment approval before any App access\n')
        assert 'continue-on-error' not in steps and 'always()' not in steps
        assert steps.index('HOLD_PROTECTED_ENVIRONMENT_APPROVAL')<steps.index('uses: actions/create-github-app-token')
def guard_step(block):
    m=re.search(r'        run: \|\n((?:          [^\n]+\n)+)',block)
    return ''.join(line[10:]+'\n' for line in m.group(1).splitlines()) if m else None
class WorkflowTests(unittest.TestCase):
    def test_public_no_secrets_as_vars_or_writes(self):verify(WORKFLOW.read_text())
    def test_negative_public_scope_or_log_risk(self):
        s=WORKFLOW.read_text()
        for a,b in [('secrets.TARGET10_PILOT_ISSUE_ID','vars.TARGET10_PILOT_ISSUE_ID'),('secrets.TARGET10_CUSTODY_APP_ID','vars.TARGET10_CUSTODY_APP_ID'),('repositories: ALFA-TARGET10-CUSTODY','repositories: ALFA-SHADOW-LOG'),('permission-contents: read','permission-contents: write'),('github.ref_protected','true'),('uses: actions/create-github-app-token@29824e69f54612133e76f7eaac726eef6c875baf','uses: actions/create-github-app-token@main')]:
            with self.subTest(mut=a),self.assertRaises(AssertionError):verify(s.replace(a,b,1))

    def test_live_environment_guard_all_roles(self):
        s=WORKFLOW.read_text()
        for role in ('bootstrap','reserve','append','ack'):
            block=re.split(r'\n  [a-z_]+:\n',s.split('  '+role+':\n',1)[1],maxsplit=1)[0]
            script=guard_step(block)
            base={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'GITHUB_SHA':'a'*40,'TARGET10_SYNTHETIC_PILOT':'true','TARGET10_PILOT_BOOTSTRAP':'true' if role=='bootstrap' else 'false','TARGET10_APPROVED_CUSTODY_BUILD':'a'*40}
            for key,value in [(None,None),('TARGET10_SYNTHETIC_PILOT',None),('TARGET10_SYNTHETIC_PILOT','false'),('TARGET10_PILOT_BOOTSTRAP',None),('TARGET10_PILOT_BOOTSTRAP','invalid'),('TARGET10_PILOT_BOOTSTRAP','false' if role=='bootstrap' else 'true'),('TARGET10_APPROVED_CUSTODY_BUILD',None),('TARGET10_APPROVED_CUSTODY_BUILD','b'*40),('GITHUB_SHA','')]:
                env=base.copy()
                if key:
                    if value is None:env.pop(key)
                    else:env[key]=value
                with self.subTest(role=role,key=key,value=value):
                    p=subprocess.run(['bash','-c',script],env=env,capture_output=True,text=True)
                    self.assertEqual(p.returncode,3 if key else 0)
                    self.assertEqual(p.stdout.strip(),'HOLD_PROTECTED_ENVIRONMENT_APPROVAL' if key else '')

    def test_diagnostic_gate_exact_off_and_no_pilot(self):
        s=WORKFLOW.read_text()
        d=s.split('  key_diagnostic:\n',1)[1].split('  bootstrap:\n',1)[0]
        script=guard_step(d)
        base={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'GITHUB_SHA':'a'*40,
              'TARGET10_KEY_DIAGNOSTIC_ENABLED':'true','TARGET10_APPROVED_DIAGNOSTIC_BUILD':'a'*40,
              'TARGET10_SYNTHETIC_PILOT':'false','TARGET10_PILOT_BOOTSTRAP':'false'}
        for key,value in [(None,None),('TARGET10_KEY_DIAGNOSTIC_ENABLED',None),('TARGET10_KEY_DIAGNOSTIC_ENABLED','false'),
                          ('TARGET10_APPROVED_DIAGNOSTIC_BUILD','b'*40),('TARGET10_SYNTHETIC_PILOT','true'),('TARGET10_PILOT_BOOTSTRAP','true')]:
            env=base.copy()
            if key:
                if value is None:env.pop(key)
                else:env[key]=value
            self.assertEqual(subprocess.run(['bash','-c',script],env=env,capture_output=True).returncode,3 if key else 0)
