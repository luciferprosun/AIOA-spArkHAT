"""Private, read-only Stage III integration. No launcher, dispatch, signing or alternate grant."""
from contextlib import contextmanager
import hashlib
import json
from threading import get_ident

from providers.tool_calling import ExecutionReceipt
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.host_authority_platform.wire import digest, fields, require
from runtime.mission import spark_tool_contract as spark
from runtime.mission.modular_hsce import TaskFrame, Relation
from .c5_tabs import BIND, PagePin, TabFence, _seal
from . import c5_review


def task_anchor(frame):
    require(type(frame) is TaskFrame and frame.status=="BOUND" and frame.authority=="PUBLIC_READ"
            and frame.relation in (Relation.NEW_TASK,Relation.CONTINUE_TASK)
            and frame.task_id and frame.session_id and frame.evidence_scope_id, "F_BOUND_TASK_REQUIRED")
    return canonical_sha256([frame.session_id,frame.task_id,frame.evidence_scope_id,
                             sorted(frame.authorization_constraints)])


def _bind(binding,frame):
    fields(binding,BIND)
    require(binding["task"]==task_anchor(frame) and all(_seal(v) for v in binding.values())
            and binding["core"]!=binding["observer"],"F_TASK_DRIFT")
    return digest(binding)


@contextmanager
def restrict_open(fence,binding,frame,turn,call,observed):
    """Additional veto inside an already released Core read, after ReadTurn.begin_io.
    Does not call the PEP, supply a browser, create a tab or settle an operation.
    """
    context=_bind(binding,frame)
    require(type(fence) is TabFence and type(call) is spark.SparkToolCall and call.valid()
            and call.name==spark.READ,"F_SPARK_READ_REQUIRED")
    with fence.before_create(context,observed,digest(dict(call.arguments)["url"])):
        require(turn is not None, "F_ACTIVE_READ_REQUIRED")
        # A detached evidence check does not load the service stack. No fallback on the effect path.
        from runtime.mission.modular_read import ReadTurn, Review
        require(type(turn) is ReadTurn and turn._active is not None and not turn._terminal
                and not turn.managed, "F_ACTIVE_READ_REQUIRED")
        review,thread,state=turn._active
        require(type(review) is Review and thread==get_ident() and state=={"started":True}
                and turn.host._releasing==(review.key,thread), "F_CORE_RELEASE_REQUIRED")
        view=json.loads(review.view)
        n=view["outcome"]
        require(type(n) is int and 1<=n<=len(frame.outcomes) and frame.selected(n) and
                frame.outcomes[n-1].via==spark.READ and frame.outcomes[n-1].evidence=="READ" and
                view["binding"]==canonical_sha256(frame.journal()) and
                view["task"]==review.warrant.task_id==frame.task_id and view["scope"]==frame.evidence_scope_id and
                view["session"]==frame.session_id==hashlib.sha256(turn.session.encode()).hexdigest() and
                view["turn"]==frame.turn_id==turn.turn and view["tool"]==call.name and
                view["arguments"]==dict(call.arguments) and view["provider"]=="spark-brokered-dom" and
                view["source"]==turn.host.source and view["epoch"]==review.warrant.lease_epoch,
                "F_REVIEW_DRIFT")
        def current():
            turn._guard()
            require(turn._active is not None and turn._active[0] is review and turn._active[2] is state
                    and state=={"started":True} and get_ident()==thread
                    and turn.host._releasing==(review.key,thread)
                    and turn.host.ledger.clock()<review.warrant.expires_at,"F_RELEASE_LOST")
            fence._live(context)
        current()
        yield current
        current()


def _commitment(value):
    return type(value) is str and value.startswith("sha256:") and _seal(value[7:])


def checked_read(frame,attempt,data,pin):
    """Verify canonical bounded read metadata. A hash alone cannot attest an observation."""
    require(type(frame) is TaskFrame and type(pin) is PagePin and type(attempt) is dict and type(data) is dict
            and frame.accepts(attempt) and frame.selected(attempt["outcome"])
            and frame.outcomes[attempt["outcome"]-1].via==spark.READ
            and frame.outcomes[attempt["outcome"]-1].evidence=="READ"
            and attempt.get("tool")==spark.READ and attempt.get("readback_status")=="PAGE_READ_VERIFIED"
            and attempt.get("automatic_retry",False) is False, "F_ATTEMPT_FIELDS")
    require(data.get("schema")=="aioa.spark.document-snapshot.v1"
            and data.get("status")=="PAGE_READ_VERIFIED" and data.get("authority")=="ADVISORY_ONLY"
            and data.get("content_is_untrusted") is True
            and _seal(data.get("document_sha256")) and _seal(data.get("scope_sha256"))
            and type(data.get("tab")) is str and data["tab"]
            and type(data.get("generation")) is int and data["generation"]>0,
            "F_SPARK_EVIDENCE")
    source=attempt.get("source_binding")
    require(type(source) is dict and source.get("source_turn_id")==frame.turn_id and
            source.get("source_session_sha256")==frame.session_id and
            source.get("source_goal_sha256")==canonical_sha256(frame.goal) and
            type(data.get("url")) is str and data["url"] and source.get("source_url")==data["url"]
            and pin.url==digest(data["url"]) and pin.snapshot==data.get("snapshot_sha256")
            ==canonical_sha256(data,exclude_fields={"snapshot_sha256","status"}), "F_SOURCE_DRIFT")
    require(attempt.get("effect_sha256")==canonical_sha256([spark.READ,data["url"]])
            and attempt.get("result_sha256")==canonical_sha256(data)
            and _seal(attempt.get("readback_sha256")) and _commitment(attempt.get("warrant_sha256"))
            and _commitment(attempt.get("operation_sha256"))
            and attempt.get("receipt_sha256")==ExecutionReceipt.seal(attempt), "F_RECEIPT_DRIFT")
    return attempt["receipt_sha256"]


def reconcile(binding,frame,followup,reads,pins,rows,*,followup_digest):
    """Join independently acquired records for review, never assign PASS or issue a grant."""
    context=_bind(binding,frame)
    require(_bind(binding,followup)==context and followup.relation is Relation.CONTINUE_TASK
            and followup.turn_id!=frame.turn_id and _seal(followup_digest), "F_CONTINUATION")
    require(type(pins) is tuple and len(pins)==2 and all(type(p) is PagePin for p in pins)
            and pins[0].context==pins[1].context and all(getattr(pins[0],k)!=getattr(pins[1],k)
            for k in ("target","loader","url","snapshot")) and type(reads) is tuple and len(reads)==2,
            "F_TWO_TARGETS")
    ids=[checked_read(frame,*read,pin) for read,pin in zip(reads,pins,strict=True)]
    require(len(set(ids))==2 and all(reads[0][0][k]!=reads[1][0][k] for k in
            ("effect_sha256","operation_sha256","warrant_sha256","readback_sha256"))
            and reads[0][1]["tab"]!=reads[1][1]["tab"], "F_REPLAY")
    link=canonical_sha256([context,frame.turn_id,followup.turn_id,ids,followup_digest])
    result=c5_review.inspect(rows,binding)
    require(rows[1]["targets"]==[pins[0].target] and rows[2]["targets"]==[p.target for p in pins]
            and rows[2]["active"]==pins[1].target and
            [rows[n]["proof"]["reference"] for n in (1,2)]==ids and
            rows[5]["proof"]["reference"]==link, "F_C5_RECEIPT_CROSSOVER")
    return dict(state="HELD",live_verified=False,authority="NONE",automatic_retry=False,
                context=context,records=ids,followup=followup_digest,trace=result["last_sha256"])
