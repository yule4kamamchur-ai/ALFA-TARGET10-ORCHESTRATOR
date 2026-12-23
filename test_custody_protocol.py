import unittest
from custody_protocol import *
class Proof(unittest.TestCase):
    def setUp(self):
        self.g=genesis(REPO_ID,8,'a'*64,'1'*40,'2'*40,100);self.s=Scope(REPO_ID,8,self.g['digest'],'a'*64);self.r=[self.g]
    def reserve(self):return plan_reserve(self.s,self.r,'1'*40,'3'*40,200,'b'*64,'c'*64,42)
    def ack(self,p,**over):
        d=dict(reservation=p['digest'],actual_head='4'*40,actual_parent='1'*40,actual_manifest='c'*64,run_id=42,source_sha='3'*40,source_ts=200);d.update(over)
        return plan_ack(self.s,self.r+[p],**d)
    def test_atomic_three_stage(self):
        p=self.reserve();self.assertEqual(permit_append(self.s,self.r+[p],'1'*40,p['digest'],'c'*64,42),'1'*40)
        a=self.ack(p);tip,pending=replay(self.s,self.r+[p,a]);self.assertIsNone(pending);self.assertEqual(tip['head'],'4'*40)
        next_p=plan_reserve(self.s,self.r+[p,a],'4'*40,'5'*40,300,'b'*64,'c'*64,43);self.assertEqual(next_p['seq'],2)
    def test_missing_pin_mutation_wrong_repo(self):
        for records in [[],[{**self.g,'head':'8'*40}]]:
            with self.assertRaises(Hold):replay(self.s,records)
        with self.assertRaises(Hold):replay(Scope(8,8,self.g['digest'],'a'*64),self.r)
    def test_rollback_after_ack(self):
        p=self.reserve();a=self.ack(p)
        with self.assertRaisesRegex(Hold,'DIVERGENCE'):plan_reserve(self.s,self.r+[p,a],'1'*40,'5'*40,300,'b'*64,'c'*64,43)
    def test_crash_before_or_after_write_no_automatic_retry(self):
        p=self.reserve()
        for head in ('1'*40,'4'*40):
            with self.assertRaisesRegex(Hold,'PENDING'):plan_reserve(self.s,self.r+[p],head,'5'*40,300,'b'*64,'c'*64,43)
    def test_duplicate_reservation_ack_or_deleted_middle(self):
        p=self.reserve();a=self.ack(p)
        for records in [self.r+[p,p],self.r+[p,a,a],self.r+[a]]:
            with self.assertRaises(Hold):replay(self.s,records)
    def test_conflicting_parent_hash_source_or_run_rejected(self):
        p=self.reserve()
        for k,v in dict(actual_parent='9'*40,actual_manifest='9'*64,run_id=43,source_sha='9'*40,source_ts=201).items():
            with self.assertRaises(Hold):self.ack(p,**{k:v})
    def test_wrong_cas_or_mutated_manifest_rejected(self):
        p=self.reserve()
        for head,m in [('4'*40,'c'*64),('1'*40,'d'*64)]:
            with self.assertRaises(Hold):permit_append(self.s,self.r+[p],head,p['digest'],m,42)
    def test_nonmonotonic_source_not_reserved(self):
        for end,ts in [('2'*40,200),('3'*40,99)]:
            with self.assertRaises(Hold):plan_reserve(self.s,self.r,'1'*40,end,ts,'b'*64,'c'*64,42)

    def test_comment_verification_requires_complete_unedited_bot_chain(self):
        c={'id':1,'user':{'id':BOT_ACTOR_ID},'created_at':'2026-12-23T00:00:01Z','updated_at':'2026-12-23T00:00:01Z','body':json.dumps(self.g)}
        self.assertEqual(extract_verified_comments(self.s,[c],complete=True),self.r)
        for bad in [{**c,'user':{'id':1}},{**c,'updated_at':'2026-12-23T00:00:02Z'}]:
            with self.assertRaises(Hold):extract_verified_comments(self.s,[bad],complete=True)
        with self.assertRaises(Hold):extract_verified_comments(self.s,[c],complete=False)
        with self.assertRaises(Hold):extract_verified_comments(self.s,[c,c],complete=True)
