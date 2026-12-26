from types import SimpleNamespace
import pytest
from providers.exact import ExactCallError
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.browser_agent.sparkhat_browser.document import BrokerDocument, POLICY
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.mission.spark_p1_qualification import SparkP1Qualification


def test_unqualified_and_persisted_status_cannot_activate_renderer(tmp_path):
    broker = PublicNavigationBroker()
    chat = SimpleNamespace(connect=SimpleNamespace(browser_broker=broker), closed=False)
    qualification = SparkP1Qualification(chat, 'a' * 64)
    qualification.receipt = {'state': 'LIVE_PASS'}
    for attempt in (qualification, SimpleNamespace(verified_source=broker._source)):
        with pytest.raises(ExactCallError, match='P1_RECEIPT_UNVERIFIED'):
            broker.activate_spark(attempt)
    assert not broker.chromium_enabled
    with pytest.raises(BlockedUrl):
        BrokerDocument('https://example.org/', 'text/html', b'body').check(tmp_path)


def test_sealed_document_served_once_never_forwards_network():
    url = 'https://example.org/'
    doc = BrokerDocument(url, 'text/html', b'<p>OK</p>')
    events = []
    port = SimpleNamespace(abort=lambda: events.append('abort'),
                           fulfill=lambda **kw: events.append(kw))
    request = dict(method='GET', url=url, is_navigation_request=lambda: True, redirected_from=None,
                   resource_type='document', frame=SimpleNamespace(parent_frame=None))
    for override in ({'method': 'POST'}, {'url': url + 'other'}, {'resource_type': 'script'},
                     {'frame': SimpleNamespace(parent_frame=True)}, {'redirected_from': True}):
        doc.route(port, SimpleNamespace(**{**request, **override}))
    doc.route(port, SimpleNamespace(**request))
    doc.route(port, SimpleNamespace(**request))
    assert events[:5] == ['abort'] * 5 and events[-1] == 'abort'
    assert events[5]['body'] == b'<p>OK</p>' and events[5]['headers']['Content-Security-Policy'] == POLICY
    assert "connect-src 'none'" in POLICY and "form-action 'none'" in POLICY


def test_spark_document_receipt_distinguishes_anonymous_dom_from_offline():
    from runtime.browser_agent import public_navigation as nav

    scope = nav.NavigationRequest('1' * 64, '2' * 32, 'https://example.org', 'https://example.org/')
    doc = nav.DocumentObservation(scope.url, 'test', 'body', False, 'b' * 64)
    args = scope, doc, 'text/html', ('a' * 40, 'b' * 64)
    dom = nav._chromium_receipt(*args, 'SPARK_BROKERED_DOM')
    fixture = nav._chromium_receipt(*args, 'OFFLINE_FIXTURE')
    assert dom['chromium_launched'] and dom['chromium'] == 'ISOLATED_DOM_VERIFIED'
    assert not fixture['chromium_launched'] and fixture['chromium'] == nav.LIVE_BLOCKER
    assert dom['binding_sha256'] != fixture['binding_sha256']
