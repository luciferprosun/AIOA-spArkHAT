"""OPR-03 offline qualification. Socket/TLS stand-ins only, no browser or external API."""
from decimal import Decimal
import json
import threading
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.mission.modular_agent_usage import AgentUsage
from runtime.tools import public_web
from test_owner_public_read import OwnerWire


def test_search_claim_counts_towards_month_without_repricing_other_profiles(tmp_path, monkeypatch):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.0336896')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.04')
    claim = tmp_path / ('connect-' + 'a' * 32 + '.json')
    usage = AgentUsage(tmp_path, lambda: None, claim=claim)
    previous = dict(month=usage.month, brave=0,
                    model=[dict(state='UNKNOWN', charged_usd='0.0101376', reserved_usd='0.0101376')])
    for name, profile in [('a', 'OWNER_PUBLIC_SEARCH_V1'), ('b', 'OWNER_PUBLIC_SEARCH_V1'),
                          ('c', 'OWNER_PUBLIC_READ_V1')]:
        (tmp_path / ('connect-' + name * 32 + '.json')).write_text(
            json.dumps(dict(id=name * 32, profile=profile, agent_usage=previous)))
    (tmp_path / 'turn-previous.json').write_text(json.dumps(dict(agent_usage=previous)))
    usage._read_usage()
    assert usage.prior_cost == Decimal('0.0202752')
    with pytest.raises(ExactCallError, match='MOD_AGENT_COST_LIMIT'):
        usage.reserve_model(Decimal('0.0336896'), {})
    assert not usage.model


def _index(monkeypatch, wire, cancel):
    # Cover the non-fixture branch inside _get without opening a socket or resolving DNS.
    monkeypatch.setattr(public_web.socket, 'getaddrinfo', wire.resolve)
    monkeypatch.setattr(public_web.socket, 'socket', wire.socket)
    monkeypatch.setattr(public_web.ssl, 'create_default_context', lambda: wire)
    monkeypatch.setattr(public_web.ssl, 'SSLContext', lambda protocol: wire)
    wire.load_default_certs = lambda: None
    target = public_web.WIBY.endpoint({'q': 'Andromeda Galaxy'})

    def check(method, url):
        assert (method, url) == ('GET', target)

    return public_web._get(target, cancel, time.monotonic() + 2, search=True,
                           protected=lambda _: False, request_admission=check, send_fence=threading.Lock())


@pytest.mark.parametrize('fault, reason', [
    ('peer', 'WEB_PEER_DENIED'), ('length', 'WEB_RESPONSE_FRAMING_DENIED'),
    ('content', 'WEB_CONTENT_UNSUPPORTED'), ('disposition', 'WEB_CONTENT_UNSUPPORTED'),
    ('range', 'WEB_CONTENT_UNSUPPORTED'), ('oversized', 'WEB_DOCUMENT_TOO_LARGE'),
])
def test_reviewed_index_enforces_wire_checks_without_fixture_flag(monkeypatch, fault, reason):
    wire = OwnerWire()
    headers = b'Content-Type: application/json\r\n'
    if fault == 'peer':
        wire.peer = ('93.184.216.35', 443)
    if fault == 'length':
        headers += b'Content-Length: 2\r\n'
    if fault == 'content':
        headers += b'Content-Type: application/json\r\n'
    if fault == 'disposition':
        headers += b'Content-Disposition: inline\r\n'
    if fault == 'range':
        headers += b'Content-Range: bytes 0-1/15\r\n'
    wire.responses = [wire.ok(b' ' * (public_web._MAX_BYTES + 1) if fault == 'oversized' else b'[]', headers)]
    with pytest.raises(ExactCallError, match=reason):
        _index(monkeypatch, wire, CancellationToken())
    assert len(wire.requests) == int(fault != 'peer') and not wire.open_sockets


@pytest.mark.parametrize('bad', ['fence', 'review', 'alternate'])
def test_reviewed_index_needs_both_controls_and_exact_provider(monkeypatch, bad):
    def forbidden(*args, **kwargs):
        pytest.fail('An incomplete or changed reviewed request must not enter DNS')

    monkeypatch.setattr(public_web.socket, 'getaddrinfo', forbidden)
    index = public_web.BRAVE if bad == 'alternate' else public_web.WIBY
    with pytest.raises(ExactCallError, match='OWNER_READ_SCOPE_DENIED'):
        public_web._get(index.endpoint({'q': 'Andromeda Galaxy'}), CancellationToken(),
                        time.monotonic() + 2, search=True, protected=lambda _: False,
                        request_admission=None if bad == 'review' else lambda *_: None,
                        send_fence=None if bad == 'fence' else threading.Lock())


@pytest.mark.parametrize('case, reason', [
    ('ok', None), ('mixed', 'WEB_DNS_DENIED'), ('redirect', 'WEB_REDIRECT_DENIED'),
    ('stop', 'CANCELLED'), ('compressed', 'WEB_CONTENT_UNSUPPORTED'),
])
def test_reviewed_index_anonymous_one_get_no_fallback(monkeypatch, case, reason):
    wire = OwnerWire()
    token = CancellationToken()
    headers = b'Content-Type: application/json\r\n'
    if case == 'compressed':
        headers += b'Content-Encoding: gzip\r\n'
    wire.responses = [wire.ok(b'[]', headers)]
    if case == 'mixed':
        wire.answers[0] += ('127.0.0.1',)
    if case == 'redirect':
        wire.responses = [wire.redirect(b'https://redirect.example.org/')]
    if case == 'stop':
        token.cancel()
    if reason:
        with pytest.raises(ExactCallError, match=reason):
            _index(monkeypatch, wire, token)
    else:
        response = _index(monkeypatch, wire, token)
        assert response == ('https://wiby.me/json/?q=Andromeda+Galaxy', 'application/json', b'[]', False)
    assert not wire.open_sockets and len(wire.requests) == int(case not in ('mixed', 'stop'))
    for raw in wire.requests:
        assert raw.startswith(b'GET /json/?q=Andromeda+Galaxy HTTP/1.1\r\n')
        assert b'User-Agent: AIOA-spArkHAT/0.2\r\n' in raw and b'github.com' not in raw
        assert all(h not in raw.lower() for h in (b'authorization:', b'cookie:', b'subscription-token:', b'referer:'))


@pytest.mark.parametrize('bad', [
    {}, {'state': 'OBSERVED', 'charged_usd': '-0.0001'},
    {'state': 'OBSERVED', 'charged_usd': 'NaN'},
    {'state': 'POST_INTENT', 'charged_usd': '0', 'reserved_usd': '0.0101376'},
    {'state': 'UNKNOWN', 'charged_usd': '0.003', 'reserved_usd': '0.0101376'},
])
def test_bad_billing_record_holds_budget(tmp_path, monkeypatch, bad):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '1')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '1')
    usage = AgentUsage(tmp_path, lambda: None)
    ident = 'e' * 32
    (tmp_path / ('connect-' + ident + '.json')).write_text(json.dumps(dict(
        profile='OWNER_PUBLIC_SEARCH_V1', id=ident,
        agent_usage=dict(month=usage.month, model=[dict(state='OBSERVED', charged_usd='0.1'), bad], brave=0))))
    with pytest.raises(ExactCallError, match='MOD_AGENT_BUDGET_UNAVAILABLE'):
        usage.reserve_model(Decimal('0.01'), {})
    assert not usage.model
