"""Consistency check for a proposed private C5 observation export. Never issues a receipt.
An independent, lossless target observer, pre-creation enforcement and the UI are prerequisites.
No treatment here of a local file or a syntactically valid trace as authentic LIVE evidence.
"""
from runtime.host_authority_platform.wire import digest,fields,require,uint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero

# One specific plan: fill both slots, challenge the command route *and* popup route,
# then collect the same-task follow-up, STOP and teardown. No extra target may exist.
STEPS=("observing","first","second","deny-third","deny-popup","followup","stop","empty")
BIND=("release","plan","process","task","profile","core","observer","lease")


def inspect(rows,binding):
    return _inspect(rows, binding, None)


def inspect_return(rows, binding, *, subject_sha256, decision_sha256):
    """The v1 entry point cannot accept the v2 proof or a change of active target."""
    require(_nonzero(subject_sha256, decision_sha256) and subject_sha256 != decision_sha256,
            "C5_RETURN_DECISION")
    return _inspect(rows, binding, (subject_sha256, decision_sha256))


def _inspect(rows, binding, focus):
    fields(binding,BIND)
    require(all(_nonzero(v) for v in binding.values()) and binding["observer"]!=binding["core"]
            and type(rows) is list and len(rows)==len(STEPS),"C5_OBSERVATION_REQUIRED")
    context=digest(binding)
    previous="0"*64
    last=0
    pair=active=None
    ordered=None
    seen=set()
    for i,(tag,row) in enumerate(zip(STEPS,rows,strict=True)):
        fields(row,("context","previous","sequence","time_ns","event","targets","active",
                    "created_total","peak","lost","changes_after_stop","proof"))
        # Peak and creation counters must cover every target event, including transient popups.
        count=min(i,2)
        require(row["context"]==context and row["previous"]==previous and row["event"]==tag
                and uint(row["sequence"],i,i) and uint(row["time_ns"],last+1)
                and uint(row["created_total"],count,count) and uint(row["peak"],count,count)
                and uint(row["lost"],0,0) and uint(row["changes_after_stop"],0,0),
                "C5_GAP_OR_TRANSIENT_TAB")
        ids=row["targets"]
        require(type(ids) is list and len(ids)==len(set(ids))==(0 if tag=="empty" else count)
                and all(_nonzero(v) for v in ids)
                and (row["active"] in ids if ids else row["active"] is None),"C5_UNBOUND_TARGET")
        if tag=="first":
            first=ids[0]
        if tag=="second":
            require(first in ids,"C5_FIRST_REPLACED")
            pair,active=frozenset(ids),row["active"]
            if focus is not None:
                require(ids[0]==first and active==ids[1], "C5_INITIAL_FOCUS")
                ordered=tuple(ids)
        if tag in ("deny-third","deny-popup","followup","stop"):
            if focus is not None:
                require(tuple(ids)==ordered, "C5_RETURN_REORDERED")
                if tag=="followup":
                    active=first
            require(frozenset(ids)==pair and row["active"]==active,"C5_TARGET_SWAP")
        proof=row["proof"]
        if focus is not None and tag=="followup":
            fields(proof,("schema","reference","subject_sha256","decision_sha256","from_target",
                          "to_target","switches","network_requests","renders","new_targets","retries"))
            require(proof["schema"]=="aioa.live44.c5.focus-result.v2"
                    and _nonzero(proof["reference"]) and proof["subject_sha256"]==focus[0]
                    and proof["decision_sha256"]==focus[1] and proof["from_target"]==ordered[1]
                    and proof["to_target"]==first and uint(proof["switches"],1,1)
                    and all(uint(proof[k],0,0) for k in ("network_requests","renders","new_targets","retries")),
                    "C5_RETURN_CHANGED")
        elif tag.startswith("deny-"):
            fields(proof,("precreation","wire_requests","target_mutations","decision"))
            require(proof["precreation"] is True and uint(proof["wire_requests"],0,0)
                    and uint(proof["target_mutations"],0,0) and _nonzero(proof["decision"]),
                    "C5_DENIAL_UNPROVED")
            if tag=="deny-third":
                third=proof["decision"]
            else:
                require(proof["decision"]!=third,"C5_DENIAL_REPLAY")
        elif tag=="empty":
            fields(proof,("processes","listeners","profile_gone","stop_readback"))
            require(uint(proof["processes"],0,0) and uint(proof["listeners"],0,0)
                    and proof["profile_gone"] is True and _nonzero(proof["stop_readback"]),
                    "C5_CLEANUP_UNVERIFIED")
        else:
            fields(proof,("reference",))
            require(_nonzero(proof["reference"]),"C5_PROOF_REFERENCE_MISSING")
        if focus is not None:
            ref=proof.get("reference",proof.get("decision",proof.get("stop_readback")))
            require(ref not in seen and ref not in focus,"C5_PROOF_REPLAY")
            seen.add(ref)
        previous,last=digest(row),row["time_ns"]
    return dict(last_sha256=previous,coverage="ORDER_AND_COUNTERS_ONLY",status="HELD",live_verified=False)
