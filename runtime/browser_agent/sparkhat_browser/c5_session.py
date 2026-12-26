"""Retain both isolated broker documents for one task. No public socket, authority or browser launch."""
from dataclasses import asdict
import json
import os
from time import monotonic_ns

from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import (
    canonical_bytes, digest, fields, reject_number, require, uint, unique_object,
)
from .c5_tabs import PagePin, ZERO, _seal

MARKS = ('observing', 'first', 'second', 'deny-third', 'deny-popup', 'followup', 'stop')
VERSION = 'aioa.live44.c5.retained.v2'


def _parse(raw, limit):
    require(type(raw) is bytes and 0 < len(raw) < limit, 'C5_FRAME_SIZE')
    frame = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object, parse_float=reject_number,
                       parse_constant=reject_number)
    require(type(frame) is dict and canonical_bytes(frame) == raw, 'C5_FRAME_ENCODING')
    return frame


def _command(binding, number, previous, proof=None):
    require(_seal(binding) and uint(number, 0, len(MARKS)-1) and
            (previous == ZERO if not number else _seal(previous)), 'C5_FRAME_ORDER')
    if number in (2, 6):
        fields(proof, ('owner', 'target', 'step'))
        require(_seal(proof['owner']) and _seal(proof['target']) and proof['owner'] != proof['target']
                and proof['step'] == ('SHOW_SECOND' if number == 2 else 'OWNER_STOP'), 'C5_OWNER_EVIDENCE')
    elif number == 5:
        fields(proof, ('subject', 'decision', 'from_target', 'to_target'))
        require(all(_seal(h) for h in proof.values()) and len(set(proof.values())) == 4, 'C5_FOCUS_APPROVAL')
    else:
        require(proof is None, 'C5_UNSOLICITED_APPROVAL')
    return dict(schema=VERSION, binding=binding, event=MARKS[number], sequence=number, previous=previous, proof=proof)


def _negative(fence, pins, tag):
    """Use the command fence before target creation. Claim nothing about external effects here."""
    expected = 'C5_TAB_LIMIT' if tag == 'deny-third' else 'C5_POPUP_DENIED'
    opener = None if tag == 'deny-third' else pins[1].target
    try:
        with fence.before_create(fence.binding, pins, pins[0].url, opener=opener):
            raise RuntimeError('C5_VETO_FAILED')
    except PlatformHeld as error:
        require(str(error) == expected, 'C5_DENIAL_CLASS')
    fence.check(fence.binding, pins)
    return expected


def _visible(pages, slot):
    page = pages.handles[slot][0]
    require(pages.browser._page is page and page.evaluate('document.visibilityState') == 'visible',
            'C5_HIDDEN_TARGET')


def _receive():
    # The only producer is the existing gated parent pipe, with one atomic command outstanding.
    raw = os.read(0, 1025)
    require(raw.endswith(b'\n') and len(raw) <= 1024, 'C5_FRAME_INCOMPLETE')
    return _parse(raw[:-1], 1024)


def await_terminal(fd=0):
    """Output remains gated until the parent has consumed the last ACK and closed the command pipe."""
    require(os.read(fd, 1) == b'', 'WORKER_UNEXPECTED_FINAL_COMMAND')


def _respond(value):
    frame = canonical_bytes(value) + b'\n'
    require(len(frame) <= 4096 and os.write(1, frame) == len(frame), 'C5_ACK_UNKNOWN')


def hold_pages(pages, watch, documents, meta):
    """Worker owns the actual page handles. The parent must release each step, including first open."""
    fence = pages.fence
    previous = ZERO
    fixed = None
    samples = []
    for index, tag in enumerate(MARKS):
        fence._live(fence.binding)
        request = _receive()
        fence._live(fence.binding)
        proof = request.get('proof')
        expected = _command(fence.binding, index, previous, proof)
        require(canonical_bytes(request) == canonical_bytes(expected), 'C5_FRAME_DRIFT')
        pins = pages.pins()
        fence.check(fence.binding, pins)
        detail = None
        if index == 0:
            require(not pins and watch.armed, 'C5_MISSING_OBSERVER')
            sample = watch.sample((), None)
        elif index in (1, 2):
            if index == 2:
                require(proof['target'] == digest(meta['documents'][1]['url']), 'C5_OTHER_LINK')
            sample = pages.open(watch, meta['documents'][index-1], documents[index-1])
            _visible(pages, index-1)
            if index == 2:
                fixed = fence.pages
                detail = dict(approval=digest(proof), heading=pages.heading_digest())
        else:
            require(pins == fixed and len(pins) == 2, 'C5_LOST_HANDLE')
            slot = int(index < 6)
            _visible(pages, slot)
            if index == 5:
                require(proof['from_target'] == pins[1].target and proof['to_target'] == pins[0].target,
                        'C5_FOCUS_DRIFT')
                sample = pages.focus(0, watch)
                detail = digest(proof)
            else:
                if index == 6:
                    require(proof['target'] == pins[0].target, 'C5_STOP_TARGET')
                    detail = digest(proof)
                if index in (3, 4):
                    detail = _negative(fence, pins, tag)
                sample = watch.sample(pins, pins[slot].target)
        fence.check(fence.binding, pages.pins())
        require(sample == watch.sample(fence.pages, sample['active']), 'C5_EVENT_DRIFT')
        checkpoint = dict(request=digest(expected), sample=sample, context=watch.context,
                          pages=[asdict(p) for p in fence.pages], detail=detail,
                          visible=[digest(d['visible_sha256']) for d in pages.proofs])
        previous = digest(checkpoint)
        samples.append(sample)
        if tag == 'stop':
            # Latch before the ACK. Only teardown may follow.
            watch.stop()
            fence.close()
            fence.stop.set()
        _respond(checkpoint)
    return samples, previous


class Dialogue:
    """Parent-side projection of worker events. It cannot certify independent observation."""
    def __init__(self, binding, documents, visible):
        self.binding = digest(binding)
        self.wanted = tuple(digest(row['url']) for row in documents)
        self.visible = tuple(digest(v) for v in visible)
        require(len(self.wanted) == len(set(self.wanted)) == len(self.visible) == 2, 'C5_PAIR_REQUIRED')
        self.notes = []
        self.pins = ()
        self.pending = None
        self.failed = False

    @classmethod
    def from_commitments(cls, binding, documents, seals):
        """Recheck a witness's signed samples without handing DOM content to the supervisor."""
        require(type(seals) is list and len(seals) == 2 and all(_seal(x) for x in seals),'C5_PAIR_REQUIRED')
        result = cls(binding, documents, ((),()))
        result.visible = tuple(seals)
        return result

    @property
    def tip(self):
        return digest(self.notes[-1]) if self.notes else ZERO

    def request(self, proof=None):
        require(not self.failed and self.pending is None, 'C5_IN_FLIGHT')
        self.failed = True
        self.pending = _command(self.binding, len(self.notes), self.tip, proof)
        frame = canonical_bytes(self.pending) + b'\n'
        require(len(frame) <= 1024, 'C5_FRAME_SIZE')
        self.failed = False
        return frame

    def accept(self, raw):
        require(not self.failed and self.pending is not None, 'C5_UNSOLICITED')
        self.failed = True
        header, self.pending = self.pending, None
        n = len(self.notes)
        count = min(n, 2)
        row = _parse(raw, 4096)
        fields(row, ('request', 'context', 'pages', 'detail', 'sample', 'visible'))
        require(row['request'] == digest(header) and _seal(row['context'])
                and (not n or self.notes[0]['context'] == row['context'])
                and row['visible'] == list(self.visible[:count]) and type(row['pages']) is list
                and len(row['pages']) == count, 'C5_READBACK_CHANGED')
        pins = tuple(PagePin(**p) for p in row['pages'])
        require(pins[:len(self.pins)] == self.pins and tuple(p.url for p in pins) == self.wanted[:count]
                and all(p.context == row['context'] for p in pins)
                and all(len({getattr(p, k) for p in pins}) == count for k in ('target','loader','snapshot')),
                'C5_LOST_HANDLE')
        sample = row['sample']
        fields(sample, ('targets', 'active', 'created_total', 'peak', 'sequence', 'mutations', 'event_hash'))
        seq = sample['sequence']
        previous = self.notes[-1]['sample']['sequence'] if n else 0
        active = pins[0 if n in (1, 5, 6) else 1].target if n else None
        require(sample['targets'] == [p.target for p in pins] and sample['active'] == active
                and uint(sample['created_total'], count, count) and uint(sample['peak'], count, count)
                and uint(seq, previous+int(n in (1, 2))) and uint(sample['mutations'], seq, seq)
                and (seq == 0 and sample['event_hash'] == ZERO if not n else _seal(sample['event_hash'])),
                'C5_EVENT_GAP')
        detail = {3:'C5_TAB_LIMIT', 4:'C5_POPUP_DENIED', 5:digest(header['proof']), 6:digest(header['proof'])}.get(n)
        if n == 2:
            fields(row['detail'], ('approval', 'heading'))
            require(header['proof']['target'] == pins[1].url and _seal(row['detail']['heading']), 'C5_HEADING_HELD')
            detail = dict(approval=digest(header['proof']), heading=row['detail']['heading'])
        if n == 6:
            require(header['proof']['target'] == pins[0].target, 'C5_STOP_TARGET')
        require(row['detail'] == detail, 'C5_EVENT_PROOF')
        if n > 2:
            require(seq == previous and sample['event_hash'] == self.notes[-1]['sample']['event_hash'],
                    'C5_UNEXPECTED_MUTATION')
        if n == 5:
            require(header['proof']['from_target'] == pins[1].target
                    and header['proof']['to_target'] == pins[0].target, 'C5_FOCUS_DRIFT')
        self.notes.append(row)
        self.pins, self.failed = pins, False
        return digest(row)

    def verify_shutdown(self, result):
        require(not self.failed and self.pending is None and len(self.notes) == len(MARKS)
                and result['tip'] == self.tip and result['pages'] == [asdict(p) for p in self.pins]
                and result['samples'] == [row['sample'] for row in self.notes]
                and result['event_hash'] != self.notes[-1]['sample']['event_hash']
                and result['state'] == 'HELD' and result['live_verified'] is False, 'C5_STOP_UNKNOWN')
