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
    fields(binding,BIND)
    require(all(_nonzero(v) for v in binding.values()) and binding["observer"]!=binding["core"]
            and type(rows) is list and len(rows)==len(STEPS),"C5_OBSERVATION_REQUIRED")
    context=digest(binding)
    previous="0"*64
    last=0
    pair=active=None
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
        if tag in ("deny-third","deny-popup","followup","stop"):
            require(frozenset(ids)==pair and row["active"]==active,"C5_TARGET_SWAP")
        proof=row["proof"]
        if tag.startswith("deny-"):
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
        previous,last=digest(row),row["time_ns"]
    return dict(last_sha256=previous,coverage="ORDER_AND_COUNTERS_ONLY",status="HELD",live_verified=False)
