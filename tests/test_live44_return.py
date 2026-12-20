"""C5 contract fixtures only. No live state or trusted observer is created here."""
from copy import deepcopy
from dataclasses import replace
import unittest

from providers.tool_calling import ExecutionReceipt
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.modular_hsce import TaskFrame, Relation, Outcome
from runtime.mission.spark_tool_contract import READ
from runtime.browser_agent.sparkhat_browser import c5_e2e as e2e, c5_review, c5_tabs


def observation(i, frame, egress):
    url = "https://www.iana.org/" + ("", "domains")[i]
    data = dict(schema="aioa.spark.document-snapshot.v1", status="PAGE_READ_VERIFIED",
                authority="ADVISORY_ONLY", content_is_untrusted=True, document_sha256=digest(["doc",i]),
                dom_sha256=digest(["dom",i]), egress_sha256=egress,
                scope_sha256=digest(["scope",i]), tab="%032x"%(i+1), generation=1, url=url)
    data["snapshot_sha256"] = canonical_sha256(data, exclude_fields={"snapshot_sha256","status"})
    pin = c5_tabs.PagePin(digest("ctx"), digest(["target",i]), digest(["loader",i]),
                          digest(url), data["snapshot_sha256"])
    source = dict(source_turn_id=frame.turn_id, source_session_sha256=frame.session_id,
                  source_goal_sha256=canonical_sha256(frame.goal), source_url=url)
    attempt = dict(fixture_only=True, state="OBSERVED", dispatch_state="OBSERVED", session_id=frame.session_id,
                   task_id=frame.task_id, evidence_scope_id=frame.evidence_scope_id, outcome=1+i,
                   tool=READ, readback_status="PAGE_READ_VERIFIED", automatic_retry=False, source_binding=source,
                   effect_sha256=canonical_sha256([READ,url]), result_sha256=canonical_sha256(data),
                   readback_sha256=digest(["readback",i]), warrant_sha256="sha256:"+digest(["w",i]),
                   operation_sha256="sha256:"+digest(["o",i]))
    attempt["receipt_sha256"] = ExecutionReceipt.seal(attempt)
    return pin, (attempt, data)


def chain(rows):
    prev = "0"*64
    for row in rows:
        row["previous"] = prev
        prev = digest(row)
    return prev


def sample(v2=True):
    frame=TaskFrame("lab-task", digest("session"), "turn1", "lab-scope", "offline fixture",
                    frozenset({"no IO"}), relation=Relation.NEW_TASK, status="BOUND",
                    authority="PUBLIC_READ", outcomes=tuple(Outcome("doc "+i,READ,"READ") for i in "12"))
    next_frame=replace(frame, relation=Relation.CONTINUE_TASK, turn_id="turn2")
    if v2:
        from runtime.mission.modular_hsce import TaskProposal
        request = TaskFrame.start(frame.session_id, 'turn2', 'Wróć do pierwszej karty',frame.authorization_constraints)
        proposal = TaskProposal(Relation.CONTINUE_TASK, 'NONE', '', frame.task_id, '', (), 'auto', {}, 1)
        next_frame = request.bind(proposal, [replace(frame, status='COMPLETED')], allowed=False,
                                  default_language=None)
    binding={k:digest("fixture "+k) for k in c5_tabs.BIND}
    binding["task"]=e2e.task_anchor(frame)
    pins, reads=zip(*(observation(i,frame,binding["core"]) for i in range(2)),strict=True)
    ref=digest("followup")
    ids=[t[0]["receipt_sha256"] for t in reads]
    args=dict(binding=binding,frame=frame,followup=next_frame,reads=reads,pins=pins,followup_digest=ref)
    if v2:
        intent=e2e.return_subject(**args)
        args.update(subject_sha256=digest(intent),decision_sha256=digest("explicit-decision"))
    rows=[]
    for i,tag in enumerate(c5_review.STEPS):
        count=min(i,2)
        targets=[p.target for p in pins[:count]] if tag!="empty" else []
        active=targets[-1] if targets else None
        if v2 and tag in ("followup","stop"):
            active=targets[0]
        if tag in ("first","second"):
            proof=dict(reference=ids[i-1])
        elif tag.startswith("deny"):
            proof=dict(decision=digest(tag),precreation=True,wire_requests=0,target_mutations=0)
        elif tag=="empty":
            proof=dict(processes=0,listeners=0,profile_gone=True,stop_readback=digest("cleanup"))
        elif tag=="followup" and v2:
            proof=dict(schema="aioa.live44.c5.focus-result.v2",reference=ref,
                       subject_sha256=args["subject_sha256"],decision_sha256=args["decision_sha256"],
                       from_target=targets[1],to_target=targets[0],switches=1,network_requests=0,
                       renders=0,new_targets=0,retries=0)
        elif tag=="followup":
            proof=dict(reference=canonical_sha256([digest(binding),frame.turn_id,next_frame.turn_id,ids,ref]))
        else:
            proof=dict(reference=digest(tag))
        rows.append(dict(context=digest(binding),sequence=i,time_ns=i+100,event=tag,
                         targets=targets,active=active,created_total=count,peak=count,lost=0,
                         changes_after_stop=0,proof=proof))
    tip=chain(rows)
    args["rows"]=rows
    if v2:
        args["witness_tip"]=tip
    return args


class ReturnTests(unittest.TestCase):
    def test_continuation_can_never_request_more_read_authority(self):
        args=sample()
        self.assertEqual(args['followup'].authority,'NONE')
        for change in (dict(authority='PUBLIC_READ'),dict(selected_outcome=2),dict(selected_outcome=True),
                       dict(original_input=''),dict(parent_task_id='another'),dict(goal='changed')):
            item=replace(args['followup'], **change)
            with self.subTest(field=tuple(change)),self.assertRaises(PlatformHeld):
                e2e.reconcile_return(**dict(args,followup=item))

    def test_return_is_new_version_and_never_grants_live(self):
        v1=sample(False)
        v2=sample()
        self.assertEqual(e2e.reconcile(**v1)["state"],"HELD")
        checked=e2e.reconcile_return(**v2)
        self.assertEqual(checked["active_at_stop"],v2["pins"][0].target)
        self.assertFalse(checked["live_verified"])
        self.assertEqual(checked["authority"],"NONE")
        with self.assertRaises(PlatformHeld):
            c5_review.inspect(v2["rows"],v2["binding"])
        with self.assertRaises(PlatformHeld):
            e2e.reconcile_return(**dict(v2,rows=v1["rows"],witness_tip=chain(v1["rows"])))

    def test_rechained_forgery_is_rejected(self):
        for i,k,v in [(3,"lost",1),(4,"peak",3),(5,"changes_after_stop",1),(7,"active",digest("target"))]:
            with self.subTest(field=k):
                args=sample()
                args["rows"][i][k]=v
                args["witness_tip"]=chain(args["rows"])
                with self.assertRaises(PlatformHeld):
                    e2e.reconcile_return(**args)
        for k in ("reference","from_target","to_target","schema","subject_sha256","decision_sha256",
                  "switches","network_requests","renders","new_targets","retries"):
            with self.subTest(field=k):
                args=sample()
                args["rows"][5]["proof"][k]=True if k=="switches" else 2 if k in (
                        "network_requests","renders","new_targets","retries") else digest("other")
                args["witness_tip"]=chain(args["rows"])
                with self.assertRaises(PlatformHeld):
                    e2e.reconcile_return(**args)

    def test_swap_before_or_after_followup(self):
        for i in range(2,7):
            for change in ("active","reorder"):
                with self.subTest(row=i,change=change):
                    args=sample()
                    row=args["rows"][i]
                    if change=="active":
                        row["active"]=row["targets"][int(i>=5)]
                    else:
                        row["targets"].reverse()
                    args["witness_tip"]=chain(args["rows"])
                    with self.assertRaises(PlatformHeld):
                        e2e.reconcile_return(**args)

    def test_must_match_external_pins_and_same_task(self):
        args=sample()
        for k in ("decision_sha256","subject_sha256","witness_tip","followup_digest"):
            with self.subTest(key=k),self.assertRaises(PlatformHeld):
                e2e.reconcile_return(**dict(args,**{k:digest("other")}))
        for change in (dict(turn_id="turn1"),dict(relation=Relation.NEW_TASK),
                       dict(evidence_scope_id="other"),dict(task_id="other"),
                       dict(authorization_constraints=frozenset())):
            with self.subTest(change=change),self.assertRaises(PlatformHeld):
                e2e.reconcile_return(**dict(args,followup=replace(args["followup"],**change)))
        for k in ("warrant_sha256","readback_sha256","operation_sha256"):
            mutated=deepcopy(args)
            first,second=mutated["reads"]
            second[0][k]=first[0][k]
            second[0]["receipt_sha256"]=ExecutionReceipt.seal(second[0])
            with self.assertRaises(PlatformHeld):
                e2e.reconcile_return(**mutated)
