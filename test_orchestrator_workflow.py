"""Static exact public code-only workflow boundaries; no secrets or network."""
from pathlib import Path
import re,unittest
WORKFLOW=Path(__file__).with_name('custody-pilot.yml')
if not WORKFLOW.exists():WORKFLOW=Path(__file__).parent/'.github/workflows/custody-pilot.yml'
PINS=('TARGET10_CUSTODY_APP_ID','TARGET10_CUSTODY_INSTALLATION_ID','TARGET10_CUSTODY_APP_SLUG','TARGET10_CUSTODY_APP_BOT_ID','TARGET10_PILOT_ISSUE_ID','TARGET10_PILOT_ISSUE_NUMBER','TARGET10_PILOT_GENESIS_DIGEST','TARGET10_PILOT_INITIAL_HEAD')
def verify(s):
    assert 'schedule:' not in s and 'pull_request' not in s and 'upload-artifact' not in s and 'actions/cache' not in s
    assert s.count('permissions: {}')==1 and 'contents: write\n    steps:' not in s and 'issues: write\n    steps:' not in s
    assert s.count('uses: actions/create-github-app-token@29824e69f54612133e76f7eaac726eef6c875baf')==4
    assert s.count('repositories: ALFA-TARGET10-CUSTODY')==4
    assert s.count('permission-contents: write')==1 and s.count('permission-issues: write')==3
    assert s.count("github.ref_protected")>=5 and s.count("github.repository_id == '1508186718'")==5
    assert s.count('environment: target10-orchestrator-main')==5
    for n in PINS:assert 'vars.'+n not in s and s.count('secrets.'+n)==4
    assert s.count('secrets.TARGET10_CUSTODY_APP_PRIVATE_KEY')==4
    assert 'default: verify-only' in s and 'cancel-in-progress: false' in s
class WorkflowTests(unittest.TestCase):
    def test_public_no_secrets_as_vars_or_writes(self):verify(WORKFLOW.read_text())
    def test_negative_public_scope_or_log_risk(self):
        s=WORKFLOW.read_text()
        for a,b in [('secrets.TARGET10_PILOT_ISSUE_ID','vars.TARGET10_PILOT_ISSUE_ID'),('secrets.TARGET10_CUSTODY_APP_ID','vars.TARGET10_CUSTODY_APP_ID'),('repositories: ALFA-TARGET10-CUSTODY','repositories: ALFA-SHADOW-LOG'),('permission-contents: read','permission-contents: write'),('github.ref_protected','true'),('uses: actions/create-github-app-token@29824e69f54612133e76f7eaac726eef6c875baf','uses: actions/create-github-app-token@main')]:
            with self.subTest(mut=a),self.assertRaises(AssertionError):verify(s.replace(a,b,1))
