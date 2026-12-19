"""C4 projection within the C5 lifecycle. This module cannot navigate or grant a click."""
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import unquote

from runtime.browser_agent.public_navigation import ChromiumReadback, DocumentObservation, NavigationRequest
from runtime.browser_agent.sparkhat_browser.session_urls import _parse_url
from runtime.host_authority_platform.wire import digest, require, hex_id
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import spark_tool_contract as spark
from runtime.tools.public_web import DocumentLinkStep, origin_page_url, _public_ips
from .c5_e2e import _bind, checked_read
from .c5_tabs import PagePin, TabFence, _seal


def _pins(values):
    require(type(values) in (set,frozenset) and values and
            all(type(value) in (IPv4Address,IPv6Address) and not value.is_reserved and
                not getattr(value,"scope_id",None) for value in values),"C4_DNS")
    names=tuple(sorted(map(str,values)))
    require(_public_ips(names),"C4_DNS")
    return digest(names)


@dataclass(frozen=True,slots=True)
class Entry:
    pin: PagePin
    refs: spark.SparkDocumentReferences
    scope: NavigationRequest
    dns: str
    receipt: str


def _snapshot(frame,scope,document,step,protected,rendered):
    require(type(scope) is NavigationRequest and type(document) is DocumentObservation
            and type(step) is DocumentLinkStep and scope.owner_session_sha256==frame.session_id
            and hex_id(scope.request_id,32) and scope.url==document.final_url
            and type(rendered) is ChromiumReadback and rendered.dom is not None
            and _seal(document.document_sha256),"C4_DOCUMENT")
    exact=NavigationRequest.from_owner(frame.session_id,scope.request_id,
                    {"url":scope.url,"origin":scope.origin},protected)
    require(scope==exact and _parse_url(scope.url)[0]==scope.url,"C4_URL")
    pins=_pins(step.pins)
    # This operation is always a new slot. Previous references would reuse the first tab.
    data,refs=spark.document_snapshot(scope,document,step,mission=frame.task_id,
                                      protected=protected,previous=None,rendered=rendered)
    require(refs.generation==data["generation"]==1 and refs.tab==data["tab"]==scope.request_id
            and refs.session==frame.session_id and refs.snapshot_sha256==data["snapshot_sha256"]
            and pins==_pins(step.pins) and refs.document_sha256==document.document_sha256
            and len({ref for ref,_ in refs.links})==len(refs.links)
            and [ref for ref,_ in refs.links]==[item["reference"] for item in data["elements"]],
            "C4_REGISTRY")
    for ref,target in refs.links:
        origin_page_url(target,scope.origin)
        require(hex_id(ref,32) and _parse_url(target)[0]==target and target!=scope.url
                and not protected(unquote(target)),"C4_LINK")
    return data,refs,pins


class TabDocuments:
    """One bounded private registry per Core task. Keep guards, grants and ledger outside it."""
    def __init__(self,fence,binding,frame):
        self.context=_bind(binding,frame)
        require(type(fence) is TabFence and not fence.pages and fence.pending is None,"C4_FENCE")
        fence.check(self.context,())
        self.fence=fence
        self.entries=()
        self.pending=None
        self.frame=canonical_sha256(frame.journal())

    def project(self,binding,frame,scope,document,step,protected,*,rendered):
        """Inside restrict_open after the real broker and independent document checks."""
        try:
            require(_bind(binding,frame)==self.context and self.frame==canonical_sha256(frame.journal())
                    and self.fence._inside and self.pending is None and len(self.entries)<2
                    and self.fence.pending==digest(scope.url),"C4_RELEASE")
            self.fence.check(self.context,tuple(e.pin for e in self.entries))
            data,refs,dns=_snapshot(frame,scope,document,step,protected,rendered)
            for prior in self.entries:
                require(prior.refs.tab!=refs.tab and
                        not {i for i,_ in prior.refs.links}.intersection(i for i,_ in refs.links)
                        and (scope.origin!=prior.scope.origin or dns==prior.dns),"C4_ALIAS")
            self.fence._live(self.context)
            self.pending=(scope,refs,dns,canonical_sha256(data))
            return data
        except BaseException:
            self.close()
            raise

    def confirm_page(self,binding,frame,pins):
        """Use actual page_pin observations from both targets while still in restrict_open."""
        try:
            require(_bind(binding,frame)==self.context and self.frame==canonical_sha256(frame.journal())
                    and self.pending is not None and type(pins) is tuple and pins
                    and self.fence._inside and type(pins[-1]) is PagePin and
                    pins[-1].snapshot==self.pending[1].snapshot_sha256,"C4_SNAPSHOT_CHANGED")
            self.fence.confirm(self.context,pins)
        except BaseException:
            self.close()
            raise

    def record(self,binding,frame,observed,attempt,data):
        """After Core independently settles the corresponding read. Never settles it here."""
        try:
            require(_bind(binding,frame)==self.context and self.frame==canonical_sha256(frame.journal())
                    and self.pending is not None and not self.fence._inside
                    and len(observed)==len(self.entries)+1,"C4_PENDING")
            self.fence.check(self.context,observed)
            scope,refs,dns,seal=self.pending
            require(canonical_sha256(data,exclude_fields={"status"})==seal and
                    observed[-1].snapshot==refs.snapshot_sha256 and observed[-1].url==digest(scope.url),
                    "C4_RECEIPT_SOURCE")
            seen=checked_read(frame,attempt,data,observed[-1])
            require(all(t.receipt!=seen for t in self.entries),"C4_DUPLICATE")
            self.entries+= (Entry(observed[-1],refs,scope,dns,seen),)
            self.pending=None
        except BaseException:
            self.close()
            raise

    def inspect_link(self,binding,frame,observed,active,slot,call,*,request,pins,protected,dom,egress):
        """Compare a separate proposed request with a current reference. Return no effect authority."""
        require(self.pending is None and _bind(binding,frame)==self.context and
                len(self.entries)==len(observed)==2,"C4_PAIR_REQUIRED")
        bound=self.fence.select(self.context,observed,slot)
        entry=self.entries[slot]
        require(bound==entry.pin and active==bound.target and type(request) is NavigationRequest
                and request.owner_session_sha256==frame.session_id and request.origin==entry.scope.origin
                and request.request_id not in {e.scope.request_id for e in self.entries}
                and _pins(pins)==entry.dns,"C4_CURRENT_PAGE")
        target=entry.refs.resolve_link(call,session=frame.session_id,origin=request.origin,
                                       dom_sha256=canonical_sha256(dom),egress_sha256=canonical_sha256(egress))
        require(target is not None and request.url==target and request==NavigationRequest.from_owner(
                frame.session_id,request.request_id,{"url":target,"origin":entry.scope.origin},protected)
                and _parse_url(target)[0]==target,"C4_REQUEST")
        self.fence.check(self.context,observed)
        return dict(state="REVIEW_REQUIRED",authority="NONE",method="GET",
                    binding_sha256=canonical_sha256([self.context,bound.target,bound.loader,
                         bound.snapshot,entry.receipt,call.evidence(),entry.dns,request.digest]))

    def close(self):
        self.fence.close()
        self.pending=None
        self.entries=()
