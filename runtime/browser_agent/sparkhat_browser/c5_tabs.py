"""Private restriction for a *separately admitted* broker-document C5 run.
There is no browser start, grant, network I/O, or authorization return value here.
The operator and the independent recorder must have separate instances.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from threading import get_ident
from time import monotonic_ns

from runtime.browser_agent.sparkhat_browser.document import POLICY
from runtime.host_authority_platform.wire import digest, fields, hex_id, require, uint

BIND = ("release", "plan", "process", "task", "profile", "core", "observer", "lease")
ZERO = "0"*64


def _seal(value):
    return hex_id(value) and value != ZERO


def _opaque(value):
    require(type(value) is str and 0 < len(value) <= 256 and value.isascii()
            and all(32 < ord(c) < 127 for c in value), "C5_ID_REQUIRED")
    return digest(value)


def popup_policy(headers):
    """The renderer requires the exact broker response, never a post-popup page event."""
    require(type(headers) is dict and all(type(k) is str for k in headers), "C5_HEADERS")
    values = [value for key, value in headers.items() if key.lower()=="content-security-policy"]
    require(values == [POLICY] and
            [s.split() for s in POLICY.split(";") if s.split()[:1]==["sandbox"]] ==
            [["sandbox","allow-scripts"]], "C5_POPUP_POLICY_REQUIRED")


@dataclass(frozen=True, slots=True)
class PagePin:
    context: str
    target: str
    loader: str
    url: str
    snapshot: str

    def __post_init__(self):
        require(all(_seal(v) for v in (self.context, self.target, self.loader, self.url, self.snapshot)),
                "C5_PAGE_PIN")


def page_pin(context, page, response, snapshot_sha256):
    """Collect handle, document and body identity using only the existing private CDP transport."""
    require(page.context is context and not page.is_closed() and len(page.frames)==1 and
            response.frame is page.main_frame and response.status==200 and response.url==page.url
            and response.request.method=="GET" and response.request.redirected_from is None
            and response.request.is_navigation_request() and not response.from_service_worker,
            "C5_BROKER_RESPONSE")
    popup_policy(response.headers)
    session = context.new_cdp_session(page)
    try:
        info = session.send("Target.getTargetInfo")["targetInfo"]
        tree = session.send("Page.getFrameTree")["frameTree"]
        frame = tree["frame"]
        require(info["type"]=="page" and not info.get("openerId") and not info.get("subtype")
                and not tree.get("childFrames") and not frame.get("parentId")
                and info["url"]==frame["url"]==response.url==page.url and not page.is_closed(),
                "C5_TARGET_CHANGED")
        return PagePin(_opaque(info["browserContextId"]), _opaque(info["targetId"]),
                       _opaque(frame["loaderId"]), digest(page.url), snapshot_sha256)
    finally:
        session.detach()


class TabFence:
    """Veto before a Core operation, including reentrant callbacks. Never replenishes slots."""

    def __init__(self, binding, urls, stop, expires_ns):
        fields(binding, BIND)
        require(all(_seal(v) for v in binding.values()) and binding["observer"]!=binding["core"]
                and type(urls) is tuple and len(urls)==2 and all(_seal(u) for u in urls)
                and urls[0]!=urls[1] and uint(expires_ns,monotonic_ns()+1), "C5_SCOPE")
        self.binding, self.urls = digest(binding), urls
        self.stop, self.expires = stop, expires_ns
        self.owner = get_ident()
        self.pages = ()
        self.pending = None
        self._inside = False
        self.stopped = False

    def _live(self, binding):
        if (self.stopped or get_ident()!=self.owner or self.stop.is_set()
                or monotonic_ns()>=self.expires or binding!=self.binding):
            self.stopped = True
            raise RuntimeError("C5_STOP_OR_BINDING")

    def check(self, binding, observed):
        self._live(binding)
        if type(observed) is not tuple or not all(type(p) is PagePin for p in observed) or observed!=self.pages:
            self.stopped = True
            raise RuntimeError("C5_PAGE_DRIFT")

    @contextmanager
    def before_create(self, binding, observed, url_sha256, *, opener=None):
        """Protected dispatcher owns the effect, its warrant and its final STOP check."""
        self.check(binding,observed)
        if self._inside or self.pending is not None:
            self.stopped = True
            raise RuntimeError("C5_IN_FLIGHT")
        require(opener is None, "C5_POPUP_DENIED")
        require(len(self.pages)<2, "C5_TAB_LIMIT")
        require(_seal(url_sha256) and url_sha256==self.urls[len(self.pages)], "C5_PLAN_DRIFT")
        self._inside = True
        self.pending = url_sha256
        try:
            self._live(binding)
            yield
            self._live(binding)
            require(self.pending is None and len(self.pages)==len(observed)+1, "C5_UNKNOWN")
        except BaseException:
            self.stopped = True
            raise
        finally:
            self._inside = False

    def confirm(self, binding, observed):
        self._live(binding)
        try:
            require(self.pending is not None and type(observed) is tuple and
                    len(observed)==len(self.pages)+1 and len(observed)<=2 and
                    all(type(p) is PagePin for p in observed) and observed[:-1]==self.pages,
                    "C5_UNEXPECTED_PAGE")
            page = observed[-1]
            require(page.url==self.pending and all(page.context==old.context and
                    page.target!=old.target and page.loader!=old.loader for old in self.pages),
                    "C5_TARGET_REPLACED")
            self.pages, self.pending = observed, None
        except BaseException:
            self.stopped = True
            raise

    def select(self, binding, observed, slot):
        self.check(binding,observed)
        require(not self._inside and self.pending is None and uint(slot,0,len(self.pages)-1), "C5_NO_SLOT")
        return self.pages[slot]

    def close(self):
        self.stopped = True


class TargetWatch:
    """Consume ordered Chromium page lifecycle events on the independent private endpoint.
    A late observer cannot claim coverage by enumerating already existing tabs.
    """
    def __init__(self,binding,context):
        fields(binding,BIND)
        require(all(_seal(v) for v in binding.values()) and binding["core"]!=binding["observer"],
                "C5_WITNESS_BINDING")
        self.binding = digest(binding)
        self.context = _opaque(context)
        self.history, self.present = [], set()
        self.mutations = self.sequence = self.peak = 0
        self.last = ZERO
        self.stopping = self.failed = self.armed = False

    def _require(self, condition, reason):
        if not condition or self.failed:
            self.failed = True
            raise RuntimeError(reason)

    def arm(self, existing):
        self._require(not self.armed and not self.stopping and type(existing) is list and
                      not existing, "C5_LATE_OBSERVER")
        self.armed = True

    def event(self, sequence, kind, event):
        try:
            self._require(self.armed and uint(sequence,self.sequence+1,self.sequence+1) and
                          type(event) is dict, "C5_EVENT_GAP")
            info = event["targetInfo"] if kind in ("targetCreated","targetInfoChanged") else event
            target = _opaque(info["targetId"])
            if kind in ("targetCreated","targetInfoChanged"):
                self._require(not self.stopping and info["type"]=="page" and
                              not info.get("openerId") and not info.get("subtype") and
                              _opaque(info["browserContextId"])==self.context, "C5_FOREIGN_OR_POPUP")
                if kind=="targetCreated":
                    self._require(len(self.history)<2 and target not in self.history, "C5_EXTRA_TARGET")
                    self.history.append(target)
                    self.present.add(target)
                    self.peak=max(self.peak,len(self.present))
                else:
                    self._require(target in self.present,"C5_UNSEEN_CHANGE")
                self.mutations+=1
            else:
                self._require(kind=="targetDestroyed" and self.stopping and target in self.present,
                              "C5_UNEXPECTED_EXIT")
                self.present.remove(target)
            self.sequence=sequence
            self.last=digest([self.last,self.binding,sequence,kind,target])
        except BaseException:
            self.failed=True
            raise

    def lost(self):
        self.failed=True

    def sample(self, pins, active):
        self._require(self.armed and not self.stopping and type(pins) is tuple and
                      all(type(p) is PagePin and p.context==self.context for p in pins) and
                      [p.target for p in pins]==self.history and self.present==set(self.history)
                      and (active in self.present if pins else active is None), "C5_UNBOUND_READBACK")
        return dict(targets=list(self.history),active=active,created_total=len(self.history),
                    peak=self.peak,sequence=self.sequence,mutations=self.mutations,event_hash=self.last)

    def stop(self):
        self._require(self.armed and not self.stopping and len(self.present)==2,"C5_PREMATURE_STOP")
        self.stopping=True

    def drained(self):
        self._require(self.stopping and not self.present and len(self.history)==self.peak==2,
                      "C5_TARGETS_REMAIN")
        return dict(state="HELD",event_hash=self.last,live_verified=False)


def attach_before_launch(session, watch, stop):
    """Dedicated, previously authenticated browser-level CDP session. No debug listener.
    No count from this process can prove kernel or transport continuity on its own.
    """
    require(type(watch) is TargetWatch and not stop.is_set(), "C5_STOPPED")
    target_filter = [{"type":"page","exclude":False},{"exclude":True}]
    def reject(*_):
        watch.lost()
        stop.set()

    def receive(kind, event):
        try:
            watch.event(watch.sequence+1,kind,event)
        except Exception:
            reject()

    try:
        for kind in ("targetCreated","targetInfoChanged","targetDestroyed","targetCrashed"):
            session.on("Target."+kind, lambda event,k=kind: receive(k,event))
        session.on("Inspector.detached",reject)
        session.send("Target.setDiscoverTargets",{"discover":True,"filter":target_filter})
        observed=session.send("Target.getTargets",{"filter":target_filter})["targetInfos"]
        require(not stop.is_set(), "C5_STOPPED")
        watch.arm(observed)
    except BaseException:
        reject()
        raise
