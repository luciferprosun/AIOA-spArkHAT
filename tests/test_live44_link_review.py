"""Only offline owner projections of two fixed synthetic read scopes."""
from dataclasses import replace
from time import monotonic
import unittest

import test_live44_correspondence as pair
from providers.exact import ExactCallError
from runtime.mission import spark_journey as path

class OwnerPreviewTests(unittest.TestCase):
    def setUp(self):
        observed,_,_=pair.unit()
        self.frame=observed.frame
        self.session=pair.sample.data.OWNER
        self.first=pair.sample.FIRST.url
        self.target=pair.sample.SECOND.url
        self.reads=observed.reads[:1]
        self.row=observed.page.responses[0]
        self.page=replace(observed.page,responses=(self.row,),spark_references=self.row[2],dom_sha256=self.row[2].dom_sha256)

    def preview(self, **kw):
        base=dict(frame=self.frame,session=self.session,ordinal=2,target=self.target,page=self.page,
                  reads=self.reads,protected=pair.sample.preview.protect)
        return path._owner_preview(**{**base,**kw})

    def test_owner_previews_exact_source_target_and_action(self):
        one=self.preview(ordinal=1,page=None,reads=(),target=self.first)
        self.assertIsNone(one['link'])
        shown=self.preview()
        self.assertEqual((one['operation'],shown['operation']),('spark_browser.read','spark_browser.click'))
        self.assertEqual(one['task_anchor'],shown['task_anchor'])
        self.assertEqual((shown['method'],shown['target'],shown['automatic_retry']),('GET',self.target,False))
        self.assertEqual(shown['link'],dict(source=self.first,label='Visible',reference=self.row[2].links[0][0],
            snapshot=self.row[2].snapshot_sha256,receipt=self.reads[0][0]['receipt_sha256']))
        self.assertNotIn('text',shown['link'])

    def test_unsettled_replaced_or_protected_link_never_proposed(self):
        attempt,data=self.reads[0]
        cases=[dict(page=None),dict(reads=()),dict(reads=self.reads*2),
               dict(ordinal=1,target=self.first,reads=()),dict(session='3'*64),
               dict(target=self.first),dict(target=self.first+'hidden'),dict(page=replace(self.page,expires=monotonic()-1)),
               dict(page=replace(self.page,responses=self.page.responses*2)),
               dict(page=replace(self.page,egress_sha256='1'*64)),dict(page=replace(self.page,origin='https://example.org')),
               dict(reads=((dict(attempt,receipt_sha256='0'*64),data),)),
               dict(reads=((attempt,dict(data,status='ADVISORY_ONLY')),)),
               dict(reads=((attempt,dict(data,elements=[dict(data['elements'][0],label='Other')])),)),
               dict(page=replace(self.page,responses=((*self.row[:3],self.row[3]+b' '),)))]
        for field in (self.first,self.target,'Visible'):
            cases.append(dict(protected=lambda text,field=field:text==field))
        for kw in cases:
            with self.subTest(change=list(kw)),self.assertRaises(ExactCallError):
                self.preview(**kw)

    def test_reference_substitution_and_duplicate_fail(self):
        req,rb,refs,body=self.row
        for changes in (dict(links=()),dict(links=refs.links*2),dict(links=(('1'*32,self.target),)),
                        dict(mission='1'*32),dict(generation=2),dict(snapshot_sha256='1'*64)):
            new=replace(refs,**changes)
            p=replace(self.page,responses=((req,rb,new,body),),spark_references=new)
            with self.subTest(change=list(changes)),self.assertRaises(ExactCallError):
                self.preview(page=p)
