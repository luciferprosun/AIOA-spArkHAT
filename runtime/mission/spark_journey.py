"""Two exact Spark reads under the original ReadTurn, P1 broker and per-effect native approvals."""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import time
from functools import partial

from providers.exact import ExactCallError
from providers.tool_calling import ExecutionReceipt
from runtime.browser_agent import public_navigation as nav
from runtime.browser_agent.sparkhat_browser import c5_e2e, document_tabs, p2_route
from runtime.host_authority_platform.wire import digest, hex_id, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import MemoryPatchError
from runtime.mission import spark_tool_contract as spark
from runtime.mission.modular_connect import BrowserPage, ConnectRegistry, Service
from runtime.mission.modular_hsce import Relation, TaskFrame
from runtime.mission.modular_read import ReadTurn, Review, check
from runtime.tools.public_web import DocumentLinkStep, page_url


def named_pair(prompt, denies):
    """The two exact destinations must be supplied by the Owner. URL discovery cannot widen this set."""
    from runtime.mission.modular_intent import public_urls, requests_spark_browser
    from runtime.mission.modular_agent_policy import github_url
    if type(prompt) is not str or not requests_spark_browser(prompt) or 'no_public_tools' in denies:
        return False
    urls = public_urls(prompt)
    if len(urls) != 2 or 'no_github' in denies and any(github_url(url) for url in urls):
        return False
    try:
        hosts = {page_url(url).hostname for url in urls}
    except ExactCallError:
        return False
    return len(hosts) == 1


def _exact(frame, session, ordinal, url):
    check(type(frame) is TaskFrame and frame.status == 'BOUND' and frame.authority == 'PUBLIC_READ'
          and frame.relation is Relation.NEW_TASK and 'no_public_tools' not in frame.authorization_constraints
          and frame.session_id == sha256(session.encode()).hexdigest() and frame.original_input
          and hex_id(frame.task_id, 32) and frame.task_id != '0'*32 and len(frame.outcomes) == 2
          and all(o.via == spark.READ and o.evidence == 'READ' for o in frame.outcomes)
          and uint(ordinal, 1, 2) and frame.selected(ordinal), 'SPARK_EXACT_TASK_REQUIRED')
    from runtime.mission.modular_intent import public_urls
    check(url in public_urls(frame.outcomes[ordinal-1].scope) and url in public_urls(frame.original_input),
          'SPARK_OWNER_URL_REQUIRED')
    return c5_e2e.task_anchor(frame)


def _owner_preview(frame, session, ordinal, target, page, reads, protected):
    """Show the exact previously observed link to the person before any second READ or link admission."""
    task = _exact(frame, session, ordinal, target)
    check(_two_urls(frame.original_input)[ordinal-1] == target and not protected(target)
          and len(reads) == ordinal-1, 'SPARK_OWNER_ORDER')
    intent = dict(schema='aioa.spark.owner-pair.v2', method='GET', target=target, read=ordinal,
                  task_anchor=task, operation=spark.READ if ordinal == 1 else spark.CLICK,
                  automatic_retry=False)
    if ordinal == 1:
        check(page is None, 'SPARK_FIRST_SLOT')
        return dict(intent, link=None)
    check(type(page) is BrowserPage and len(page.responses) == 1 and page.expires > time.monotonic(),
          'SPARK_SECOND_SLOT')
    request, readback, refs, raw = page.responses[0]
    attempt, result = reads[0]
    check(type(result) is dict and type(attempt) is dict and result.get('status') == 'PAGE_READ_VERIFIED'
          and type(refs) is spark.SparkDocumentReferences and refs is page.spark_references
          and type(request) is nav.NavigationRequest and type(readback) is nav.ChromiumReadback
          and type(readback.dom) is nav.RenderedDOM and readback.dom.includes(target)
          and request.url != target and request.url == _two_urls(frame.original_input)[0]
          and request.origin == refs.origin == page.origin == 'https://' + page_url(target).hostname
          and request.owner_session_sha256 == refs.session == session and refs.mission == frame.task_id
          and not protected(request.url) and frame.accepts(attempt) and attempt.get('outcome') == 1
          and attempt.get('tool') == spark.READ and attempt.get('receipt_sha256') == ExecutionReceipt.seal(attempt)
          and attempt.get('result_sha256') == canonical_sha256(result), 'SPARK_PREVIEW_LOST')
    snapshot = {key:value for key,value in result.items() if key != 'status'}
    check(snapshot.get('url') == request.url == readback.document.final_url
          and snapshot.get('snapshot_sha256') == refs.snapshot_sha256 ==
              canonical_sha256(snapshot,exclude_fields={'snapshot_sha256'})
          and snapshot.get('document_sha256') == refs.document_sha256 == readback.document.document_sha256 ==
              sha256(raw).hexdigest()
          and snapshot.get('dom_sha256') == refs.dom_sha256 == page.dom_sha256 == canonical_sha256(readback.dom)
          and snapshot.get('egress_sha256') == refs.egress_sha256 == page.egress_sha256
          and snapshot.get('tab') == refs.tab == request.request_id and snapshot.get('generation') == refs.generation == 1,
          'SPARK_PREVIEW_LOST')
    matches = [ref for ref, url in refs.links if url == target]
    check(len(matches) == 1 and hex_id(matches[0],32), 'SPARK_VISIBLE_LINK_REQUIRED')
    correct = [row for row in snapshot['elements'] if row.get('reference') == matches[0]]
    check(len(correct) == 1 and correct[0].get('role') == 'link' and correct[0].get('operation') == 'click',
          'SPARK_VISIBLE_LINK_REQUIRED')
    label = correct[0].get('label')
    check(type(label) is str and (not label or label.isprintable()) and len(label.encode()) <= spark.MAX_LABEL_BYTES
          and not protected(label), 'SPARK_LINK_LABEL')
    return dict(intent, link=dict(source=request.url, label=label, reference=matches[0],
                                  snapshot=refs.snapshot_sha256, receipt=attempt['receipt_sha256']))


def _command(frame, ordinal, request, page, review):
    """The second target must be explicit in the active task AND linked from the first render."""
    check(ordinal in (1, 2) and type(review) is Review, 'SPARK_REVIEW_REQUIRED')
    view = json.loads(review.view)
    check(view['binding'] == canonical_sha256(frame.journal()) and view['tool'] == spark.READ
          and view['outcome'] == ordinal and view['arguments'] == {'url':request.url}
          and view['provider'] == 'spark-brokered-dom' and view['task'] == frame.task_id
          and view['turn'] == frame.turn_id and view['session'] == frame.session_id
          and view['scope'] == frame.evidence_scope_id, 'SPARK_REVIEW_CHANGED')
    common = dict(service='browser_document', id=request.request_id,
                  core_read=dict(outcome=ordinal, task=c5_e2e.task_anchor(frame),
                                 frame=view['binding'], review=canonical_sha256(review.binding())))
    if ordinal == 1:
        check(page is None and request.request_id == frame.task_id, 'SPARK_FIRST_SLOT')
        return dict(**common, action='read', operation=nav.CHROMIUM_OPERATION, navigation='spark_p2_pair',
                    arguments=dict(url=request.url, origin=request.origin)), spark.READ, None, request.digest
    check(type(page) is BrowserPage and len(page.responses) == 1 and page.expires > time.monotonic()
          and request.url != page.responses[0][0].url and request.origin == page.origin, 'SPARK_SECOND_SLOT')
    refs = page.spark_references
    matches = [ref for ref, target in refs.links if target == request.url]
    check(matches and refs.mission == frame.task_id and refs.session == request.owner_session_sha256,
          'SPARK_VISIBLE_LINK_REQUIRED')
    args = dict(observation_sha256=refs.snapshot_sha256, reference=matches[0])
    call = spark.SparkToolCall(spark.CLICK, tuple(args.items()))
    check(call.valid() and refs.resolve_link(call, session=refs.session, origin=page.origin,
          dom_sha256=page.dom_sha256, egress_sha256=page.egress_sha256) == request.url, 'SPARK_LINK_CHANGED')
    return (dict(**common, action='approve', operation=spark.CLICK, arguments=args,
                 scope=dict(method='GET', url=request.url)), spark.CLICK, refs.snapshot_sha256,
            p2_route.link_effect(request, call, page))


@dataclass(frozen=True, repr=False)
class Observed:
    frame: TaskFrame
    page: BrowserPage
    reads: tuple
    seal: str

    def current(self, session, broker):
        check(self.page.broker is broker and time.monotonic() < self.page.expires
              and len(self.reads) == len(self.page.responses) == 2 and digest(self.reads) == self.seal,
              'SPARK_PAIR_CHANGED')
        for n, ((attempt, data), (request, readback, refs, raw)) in enumerate(
                zip(self.reads, self.page.responses, strict=True), 1):
            _exact(self.frame, session, n, request.url)
            check(self.frame.accepts(attempt) and attempt['outcome'] == n
                  and attempt['receipt_sha256'] == ExecutionReceipt.seal(attempt)
                  and attempt['result_sha256'] == canonical_sha256(data)
                  and data['snapshot_sha256'] == refs.snapshot_sha256
                  and data['document_sha256'] == refs.document_sha256 == sha256(raw).hexdigest()
                  and data['url'] == request.url == readback.document.final_url
                  and data['dom_sha256'] == canonical_sha256(readback.dom)
                  and data['tab'] == refs.tab == request.request_id and data['generation'] == 1
                  and data['egress_sha256'] == self.page.egress_sha256 and refs.mission == self.frame.task_id
                  and refs.session == request.owner_session_sha256 == session, 'SPARK_PAIR_READBACK')
        return c5_e2e.task_anchor(self.frame)


class _Fence:
    """Forward transport ownership to the session cancellation object, retaining the native veto."""
    def __init__(self, token, active):
        self.token, self.active = token, active

    @property
    def cancelled(self):
        try:
            self.active()
        except Exception:
            return True
        return self.token.cancelled

    def check(self, deadline):
        self.token.check(deadline)
        self.active()

    def attach(self, handle):
        self.active()
        self.token.attach(handle)

    def detach(self):
        self.token.detach()

    def track_socket(self, sock):
        self.active()
        self.token.track_socket(sock)

    def interrupt_transport(self):
        self.token.interrupt_transport()

    def cancel(self):
        self.token.cancel()


class Journey:
    """Scoped by a protected launcher to one pending Core turn. No grant enters from a chat body."""
    def __init__(self, connect, turn, channels, guard, protected, expires):
        check(type(connect) is ConnectRegistry and type(turn) is ReadTurn and not turn.managed
              and turn.host is connect.chat.read_host and turn.guard is guard
              and type(channels) is tuple and len(channels) == 2
              and all(type(ch) is p2_route.ReviewChannel and not ch.used for ch in channels)
              and len({ch.link.identity for ch in channels}) == 2
              and expires > time.monotonic() and callable(protected), 'SPARK_PRIVATE_LINK_REQUIRED')
        self.registry, self.turn, self.channels, self.guard = connect, turn, channels, guard
        self.session, self.expires, self.protected = turn.session, expires, protected
        self.conn = connect._connection(self.session, Service.BROWSER_DOCUMENT)
        self.revision = self.conn.revision
        self.broker = connect.browser_broker
        self.page = self.review = self.result = self.frame = None
        self.reads = []
        self.failed = False

    def _current(self, cancel, deadline):
        self.guard()
        cancel.check(deadline)
        chat = self.registry.chat
        check(not self.failed and not chat.closed and chat.pending.get(self.session) is cancel
              and not self.conn.grant and not self.conn.cancel and not self.conn.review
              and self.conn.revision == self.revision and self.conn.page is self.page
              and self.registry.sessions.get(self.session, {}).get(Service.BROWSER_DOCUMENT) is self.conn
              and self.registry.browser_broker is self.broker and not self.broker.offline_chromium
              and time.monotonic() < self.expires and self.turn.spark_path is self, 'SPARK_PAIR_REVOKED')

    def preview(self, frame, tool, args, outcome, cancel, deadline):
        with self.registry.chat.lock:
            self._current(cancel, deadline)
            check(tool == spark.READ and set(args) == {'url'} and (self.frame is None or self.frame is frame)
                  and self.review is self.result is None and (not self.reads or type(self.page) is BrowserPage and self.page.broker is self.broker),
                  'SPARK_PAIR_ORDER')
            return _owner_preview(frame, self.session, outcome, args['url'], self.page, self.reads, self.protected)

    @contextmanager
    def prepare(self, frame, tool, args, outcome, review, cancel, deadline):
        """Called after the original Owner review but before taking Core's execution gate."""
        chat = self.registry.chat
        try:
            check(not self.failed and self.review is None and tool == spark.READ
                  and self.result is None and outcome == len(self.reads)+1, 'SPARK_PAIR_ORDER')
            shown = json.loads(review.view).get('spark_pair')
            check(shown == self.preview(frame, tool, args, outcome, cancel, deadline), 'SPARK_PREVIEW_LOST')
            if self.registry.program is not None:
                check(_two_urls(frame.original_input)[outcome-1] == args['url'], 'SPARK_OWNER_ORDER')
            check(frame.turn_id == self.turn.turn and (self.frame is None or self.frame is frame),
                  'SPARK_PAIR_TASK_DRIFT')
            self.frame = frame
            request_id = frame.task_id if outcome == 1 else canonical_sha256([frame.turn_id,frame.task_id,2])[:32]
            target = dict(url=args['url'], origin='https://' + page_url(args['url']).hostname)
            request = nav.NavigationRequest.from_owner(self.session, request_id, target, self.protected)
            def current():
                with chat.lock:
                    self._current(cancel, deadline)
            with chat.lock:
                self._current(cancel, deadline)
                check(not os.path.lexists(self.registry._claim_path(request_id)), 'CONNECT_NO_REPLAY')
                command, operation, parent, effect = _command(frame, outcome, request, self.page, review)
                check(operation == shown['operation'] and (outcome == 1 or
                      (shown['link']['reference'] == command['arguments']['reference'] and
                       shown['link']['snapshot'] == command['arguments']['observation_sha256'])),
                      'SPARK_PREVIEW_LOST')
                prepared = p2_route.prepare(self.broker, self.page, command, request, operation, parent,
                                            effect, min(self.expires, deadline))
            channel = self.channels[outcome-1]
            with channel.publication(prepared, command, current) as seal:
                current()
                self.review = prepared, command, operation, parent, effect, (prepared, seal, channel), review
                yield
                check(self.review is None and self.result is not None, 'SPARK_UNSETTLED')
        except BaseException:
            self.failed = True
            self.review = self.result = None
            self._revoke()
            raise

    def _revoke(self):
        with self.registry.chat.lock:
            if self.conn.page is self.page:
                self.conn.page = None
            self.page = None
            self.reads.clear()

    def read(self, task, url, cancel, deadline, protected):
        """One I/O inside ReadTurn.begin_io. A link confirmation also gets its own CLICK receipt."""
        check(self.review is not None and task is self.frame and self.turn._active is not None,
              'SPARK_ACTIVE_READ_REQUIRED')
        prepared, command, op, parent, effect, ticket, review = self.review
        self.review = None
        req, page, chat = prepared.request, self.page, self.registry.chat
        check(req.url == url and not protected(url) and not self.protected(url), 'SPARK_LINK_CHANGED')
        deadline = min(deadline, prepared.deadline_ns/1e9)
        with chat.lock:
            self._current(cancel, deadline)
            check(json.loads(review.view).get('spark_pair') ==
                  self.preview(task, spark.READ, {'url':url}, len(self.reads)+1, cancel, deadline),
                  'SPARK_PREVIEW_LOST')
            route = prepared.consume(command, page, self.broker, req, op, parent, effect, ticket)

        def active():
            with chat.lock:
                self._current(cancel, deadline)
                check(self.turn._active is not None and self.turn._active[0] is review
                      and self.turn._active[2] == {'started': True}
                      and self.turn.host._releasing == (review.key, self.turn._active[1])
                      and self.turn.host.ledger.clock() < review.warrant.expires_at, 'SPARK_RELEASE_LOST')
                route.check()

        token = _Fence(cancel, active)
        step = DocumentLinkStep(url, req.origin, () if page is None else page.pins,
                                semantic=True, send_fence=chat.lock)
        step._keep_for_pair = True
        scope = dict(id=req.request_id, operation=op, core_read=command['core_read'],
                     native_route_sha256=route.seal, request_sha256=req.digest,
                     effect_sha256=effect, automatic_retry=False)
        with chat.lock:
            active()
            path = self.registry._claim(req.request_id, dict(**scope, state='CLAIMED'))
        snapshot = refs = readback = None
        try:
            def fetch(_):
                nonlocal snapshot, refs, readback
                active()
                with step.capture():
                    readback = self.registry._read_agent_document(
                        req, partial(self.broker.render, require_spark=True),
                        partial(self.broker.verify_render, require_spark=True), active, token, deadline,
                        lambda value: self.protected(value) or protected(value))
                check(type(readback) is nav.ChromiumReadback and type(step._pair_body) is bytes
                      and 0 < len(step._pair_body) <= spark.MAX_SOURCE_BYTES and readback.content_type == 'text/html'
                      and req.url == step.final_url and step.used and readback.dom is not None, 'SPARK_PAIR_DOCUMENT')
                if page is not None:
                    check(document_tabs._pins(page.pins) == document_tabs._pins(step.pins),
                          'SPARK_LINK_DNS_CHANGED')
                snapshot, refs = spark.document_snapshot(req, readback.document, step, mission=task.task_id,
                                                         protected=protected, previous=None, rendered=readback)
                active()
                return spark.SparkObservation(snapshot, 'SPARK_BROKERED_DOM', readback.receipt['receipt_sha256'])

            click = None
            if op == spark.CLICK:
                call = spark.SparkToolCall(op, tuple(command['arguments'].items()))
                def admit(proposed):
                    active()
                    return proposed is call and effect == p2_route.link_effect(req, call, page)
                click = spark.dispatch_spark_tool(call, pep=admit, executor=fetch)
                check(click['state'] == 'OBSERVED', 'SPARK_LINK_UNCERTAIN')
            else:
                check(page is None and op == spark.READ, 'SPARK_UNEXPECTED_OPERATION')
                fetch(None)
            navigation = dict(schema='aioa.browser.document-links.v1', parent_sha256=page.receipt_sha256 if page else None,
                              document_receipt_sha256=readback.receipt['receipt_sha256'],
                              links_sha256=canonical_sha256(step.links), transport=nav.CHROMIUM_TRANSPORT,
                              native_route_sha256=route.seal, dom_sha256=refs.dom_sha256,
                              egress_sha256=refs.egress_sha256)
            navigation['receipt_sha256'] = canonical_sha256(navigation)
            responses = (page.responses if page else ()) + ((req, readback, refs, step._pair_body),)
            next_page = BrowserPage(navigation['receipt_sha256'], req.origin, nav.CHROMIUM_TRANSPORT,
                                    self.broker, self.expires, (), frozenset(step.pins), refs, refs.dom_sha256,
                                    refs.egress_sha256, responses)
            with chat.lock:
                active()
                self.registry._settle_lab_claim(path, dict(**scope, state='OBSERVED', navigation=navigation,
                                                readback=readback.receipt, snapshot_sha256=refs.snapshot_sha256,
                                                click=click['receipt'] if click else None))
                self.page = self.conn.page = next_page
                self.result = snapshot
            return req, readback, snapshot, refs, {**scope, 'navigation':navigation,
                                                   'click':click['receipt'] if click else None}
        except Exception as exc:
            if isinstance(exc, ExactCallError) and exc.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                raise
            with chat.lock:
                self.registry._settle_lab_claim(path, dict(**scope, state='UNKNOWN'))
            raise ExactCallError('SPARK_PAIR_RECONCILE_REQUIRED') from None
        finally:
            route.closed = True

    def confirmed(self, attempt, result):
        """Only accept a real settled read after the agent has persisted its execution receipt."""
        with self.registry.chat.lock:
            check(not self.failed and self.review is None and self.result is not None
                  and self.conn.page is self.page and self.conn.revision == self.revision
                  and self.turn._active is None and not self.turn._terminal
                  and result == {**self.result, 'status':'PAGE_READ_VERIFIED'}
                  and self.turn.verified_result == canonical_sha256(result) == attempt['result_sha256']
                  and attempt['receipt_sha256'] == ExecutionReceipt.seal(attempt)
                  and attempt['tool'] == spark.READ and attempt['outcome'] == len(self.reads)+1
                  and self.frame.accepts(attempt), 'SPARK_PAIR_READBACK')
            self.result = None
            self.reads.append((dict(attempt), dict(result)))
            if len(self.reads) == 2:
                pair = Observed(self.frame, self.page, tuple(self.reads), digest(self.reads))
                pair.current(self.session, self.broker)
                self.conn.observed = pair


def _two_urls(text):
    from runtime.mission.modular_intent import public_urls
    check(named_pair(text,frozenset({'no_github'})), 'SPARK_EXACT_TASK_REQUIRED')
    return tuple(sorted(public_urls(text),key=text.index))


def _pair_body(pair, session, broker, observer, process, profile, lease):
    """Derive the two-document intent only after both admitted, fully settled READs."""
    check(type(pair) is Observed and all(hex_id(v) and v != '0'*64 for v in (observer,process,profile,lease))
          and len({observer,process,profile,lease}) == 4,'C5_HOST_PINS')
    task = pair.current(session,broker)
    rows = pair.page.responses
    egress = broker.qualified_egress(session)
    check(tuple(r[0].url for r in rows) == _two_urls(pair.frame.original_input)
          and rows[0][1].dom.includes(rows[1][0].url)
          and rows[1][0].url in dict(rows[0][2].links).values(), 'C5_PAIR_CHANGED')
    binding = dict(lease=lease, profile=profile, process=process, observer=observer,
                   task=task, core=canonical_sha256(egress), release=digest(egress.source),
                   plan=digest([[r[1].receipt['receipt_sha256'],r[2].snapshot_sha256] for r in rows]))
    request = digest(['aioa.live44.c5.retained.v2',binding,pair.seal])[:32]
    check(request not in ('0'*32,pair.frame.turn_id,*(r[0].request_id for r in rows)),'C5_REQUEST_REPLAY')
    return dict(service='browser_document',action='approve',operation=p2_route.PAIR,id=request,
                arguments=dict(url=rows[1][0].url,origin=pair.page.origin),binding=binding)


class CoreTurn:
    """Bind the existing runtime, journal, writer, P1 object and owner session for one Program."""
    def __init__(self, runtime, question, program, watch):
        from runtime.core_admission import Capability
        from runtime.mission.modular_read import ReadHost
        from runtime.mission.spark_p1_qualification import SparkP1Qualification

        self.runtime, self.question, self.program = runtime, question, program
        chat = self.chat = question.modular
        self.registry, self.host, self.p1 = chat.connect, chat.read_host, chat.spark_p1
        self.core, self.epoch = question.core, question._read_epoch
        check(type(program) is Program and type(self.host) is ReadHost and type(self.p1) is SparkP1Qualification
              and type(self.registry) is ConnectRegistry and type(self.registry.browser_broker) is nav.PublicNavigationBroker
              and chat.read_only and chat.agent_loop and not chat.coding and uint(self.epoch, 1)
              and self.host.core is self.core is self.host.ledger.core is self.host.journal.governor.core
              and self.host.ledger.runner is self.host.journal.governor.runner
              and self.host.ledger.scope == question.scope, 'SPARK_PROGRAM_UNBOUND')
        from pathlib import Path
        from runtime.host_authority_platform.launch_contract import IMAGE
        from runtime.meta_hackathon.runtime_adapter import ROOT
        check(ROOT == IMAGE, 'P2_INSTALLED_CORE')
        import p2_supervisor
        check(Path(p2_supervisor.__file__) == IMAGE / 'p2_supervisor.py' and type(watch) is p2_supervisor.CoreWatch
              and watch.core.pin.instance_sha256 == program.pins[1] and watch.observer.pin == program.observer_pin
              and watch.links == (*(c.link for c in program.channels), program.witness, program.decisions)
              and watch.source == (self.host.source['head'], self.host.source['seal']), 'P2_INSTALLED_CORE')
        self.watch = watch
        self.writer = self.registry.interlock.idle(program.session)
        self.generation = self.registry.interlock.generation
        self.broker = self.registry.browser_broker
        self.binding = self.broker.qualified_egress(program.session)
        active = [s for s in question._sessions.values()
                  if s.identity_sha256 == program.session and s.expires > time.monotonic()]
        check(len(active) == 1 and active[0].identity_sha256 == program.session
              and program.until <= int(active[0].expires * 10**9), 'SPARK_PROGRAM_SCOPE')
        self.session = active[0]
        self.host.current()
        reader = self.core.local_operator(Capability.READ)
        self.core.require(reader, Capability.READ, scope=question.scope)
        check(program.model in reader.model_binding_ids, 'READ_MODEL_DENIED')
        self.reader, self.governor = reader, self.host.journal.governor
        self._check_epoch()
        self._bound()

    def _check_epoch(self):
        # The retained C5 phase has no further READ warrant to catch a change of epoch.
        check(self.host.journal.governor is self.governor, 'READ_EPOCH_CHANGED')
        state = self.governor.inspect(self.reader)
        check(type(state) is dict and state.get('kill') is False and uint(state.get('epoch'), 1)
              and state['epoch'] == self.epoch, 'READ_EPOCH_CHANGED')

    def _bound(self):
        from runtime.browser_agent.sparkhat_browser.owner_interval import _writer
        rt, q, chat, reg = self.runtime, self.question, self.chat, self.registry
        check(not rt._agent_closed and not rt.safeguards.kill_switch and rt._inspection_only
              and rt._agent_bindings is rt._read_agent is rt._coding_tasks is rt.executor is None
              and not rt._owns_memory_patch_admission and not rt._memory_patch_closed
              and rt._memory_patch_admission is q.core is self.core is self.host.core
              and not q._closed and q.runtime is rt and q.modular is chat and not chat.closed
              and chat.read_only and chat.connect is reg and reg.chat is chat and q._read_epoch == self.epoch
              and chat.read_host is self.host and chat.spark_p1 is self.p1 and self.p1.chat is chat
              and self.broker is self.p1.browser_broker is reg.browser_broker and self.broker._spark is self.p1
              and self.binding is self.p1.egress_binding is self.broker._egress and self.p1.has_current_binding()
              and self.binding.source == self.broker._source == (self.host.source['head'], self.host.source['seal'])
              and self.binding.owner_session == self.session.identity_sha256 == self.program.session
              and time.monotonic() < self.session.expires and time.monotonic_ns() < self.program.until
              and any(s is self.session for s in q._sessions.copy().values())
              and reg.interlock.generation == self.generation and not self.program.stop.is_set()
              and self.writer == _writer(chat), 'SPARK_PROGRAM_REVOKED')
        self.watch.check()

    def current(self):
        try:
            check(self.runtime._spark_turn is self and self.registry.program is self.program,
                  'SPARK_PROGRAM_REVOKED')
            self._bound()
            self._check_epoch()
        except (ExactCallError, MemoryPatchError, OSError, ValueError):
            self.program.stop.set()
            raise ExactCallError('SPARK_PROGRAM_REVOKED') from None


class Program:
    """One host-armed owner turn, consumed at the original HTTP admission boundary, never by a chat field.

    The caller owns the supervised lifetime and inherited pidfds. A run uses three distinct one-shot
    publication links and separate witness and focus links. Nothing here issues a decision or a grant.
    """
    def __init__(self, *, session, prompt_sha256, model, channels, witness, observer_pin, decisions,
                 process, profile, lease, until_ns):
        from dataclasses import asdict
        from threading import Event
        from runtime.host_authority_platform import linux
        from runtime.host_authority_platform.launch_channel import ControlLink

        check(type(channels) is tuple and len(channels) == 3 and
              all(type(c) is p2_route.ReviewChannel and not c.used for c in channels)
              and type(witness) is type(decisions) is ControlLink and decisions.peer[1:] == (0,0)
              and type(observer_pin) is linux.ProcessPin and observer_pin.peer.pid == witness.peer[0]
              and all(type(link) is ControlLink and link._stop is not None
                      for link in (witness,decisions,*(c.link for c in channels)))
              and len({witness.identity,decisions.identity,*(c.link.identity for c in channels)}) == 5,
              'SPARK_PRIVATE_LINK_REQUIRED')
        observer = digest(asdict(observer_pin))
        check(all(hex_id(h) and h != '0'*64 for h in (session,prompt_sha256,observer,process,profile,lease))
              and len({session,prompt_sha256,observer,process,profile,lease}) == 6 and type(model) is str and model
              and uint(until_ns,time.monotonic_ns()+1), 'SPARK_PROGRAM_SCOPE')
        self.pins = (observer,process,profile,lease)
        self.witness,self.observer_pin,self.decisions = witness,observer_pin,decisions
        self.channels,self.session,self.prompt_sha256 = channels,session,prompt_sha256
        self.model,self.until = model,until_ns
        self.stop,self.consumed,self.running = Event(),False,False
        self.finished = Event()
        self.measured = False

    def close(self):
        self.stop.set()
        for link in (self.witness,self.decisions,*(c.link for c in self.channels)):
            link.close()

    def match(self, session, body):
        check(session == self.session and type(body) is dict and set(body) == {'id','mode','model','prompt'}
              and body['mode'] == 'AUTO' and body['model'] == self.model and hex_id(body['id'],32)
              and body['id'] != '0'*32 and type(body['prompt']) is str
              and sha256(body['prompt'].encode()).hexdigest() == self.prompt_sha256,
              'SPARK_PROGRAM_SCOPE')
        return _two_urls(body['prompt'])

    def execute(self, registry, session, body, expires, protected, guard, turn):
        check(type(registry) is ConnectRegistry, 'SPARK_PROGRAM_SCOPE')
        lock = registry.chat.lock
        def current():
            guard()
            check(registry.program is self and self.running and not self.stop.is_set()
                  and time.monotonic_ns() < self.until and time.monotonic() < expires,'SPARK_PROGRAM_REVOKED')

        with lock:
            registry.interlock.guard()
            check(not self.consumed and not self.running and registry.program is self,'SPARK_PROGRAM_SPENT')
            self.consumed,self.running = True,True
        try:
            current()
            if type(body) is not dict:
                raise ExactCallError('SPARK_PROGRAM_SCOPE')
            urls = self.match(session,body)
            envelope = dict(body)
            with registry.pair_for_turn(session,body['id'],self.channels[:2]):
                current()
                status,answer = turn(current)
                current()
            with lock:
                current()
                conn = registry._connection(session,Service.BROWSER_DOCUMENT)
                pair = conn.observed
                check(status == 200 and type(answer) is dict and pair is not None and type(pair) is Observed
                      and pair.frame.turn_id == envelope['id'] and pair.frame.original_input == envelope['prompt']
                      and tuple(row[0].url for row in pair.page.responses) == urls and pair.page is conn.page,
                      'SPARK_PAIR_NOT_SETTLED')
                command = _pair_body(pair,session,registry.browser_broker,*self.pins)
            code,measurement = registry.retained_pair(session,command,min(expires,self.until/1e9),protected,
                current,self.channels[2],witness=self.witness,observer_pin=self.observer_pin,decisions=self.decisions)
            with lock:
                current()
                check(code == 200 and measurement['state'] == 'HELD' and measurement['live_verified'] is False
                      and measurement['cleanup'] == 'VERIFIED', 'C5_RELEASE_UNVERIFIED')
                self.measured = True
            return status,dict(answer,c5_measurement=measurement)
        finally:
            with lock:
                self.running = False
                if registry.program is self:
                    conn = registry.sessions.get(self.session,{}).get(Service.BROWSER_DOCUMENT)
                    if conn and conn.observed is not None:
                        conn.disconnect(private=True)
                    registry.program = None
                try:
                    self.close()
                finally:
                    self.finished.set()
