"""Focused document-quality tests: deterministic transport, no model calls."""
import hashlib
import time

import pytest
from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent import public_navigation as nav
from test_spark_public_navigation import ORIGIN, REQUEST_ID, WireFixture


def observe(body, protected=lambda _: False, content_type=b'text/html'):
    wire = WireFixture()
    wire.responses = [wire.ok(body, headers=b'Content-Type: '+content_type+b'\r\n')]
    broker = nav.PublicNavigationBroker(offline_wire=wire)
    request = nav.NavigationRequest.from_owner('f' * 64, REQUEST_ID,
        {'url': ORIGIN + '/start', 'origin': ORIGIN}, protected)
    result = broker.read(request, CancellationToken(), time.monotonic() + 10,
                         protected=protected)
    assert broker.verify(request, result, protected=protected) == result
    assert result.receipt['transport_mode'] == 'OFFLINE_FIXTURE'
    assert result.document.document_sha256 == hashlib.sha256(body).hexdigest()
    assert result.observation()['content_is_untrusted'] is True
    assert result.observation()['can_authorize_effects'] is False
    assert len(wire.requests) == 1 and not wire.open_sockets
    return result.document


def test_main_preferred_over_article_and_site_navigation():
    doc = observe(b'<html><head><title>Report</title></head><body><header>Site chrome</header>'
        b'<article>Article intro<main><h1>Main heading</h1><p>Relevant text.</p>'
        b'<nav>Menu</nav><aside>Sidebar</aside><footer>Footer</footer>'
        b'<div hidden>Hidden secret</div><script>hidden script</script>'
        b'</main>After main</article></body></html>')
    assert doc.title == 'Report'
    assert doc.text == 'Main heading Relevant text.'


def test_article_preferred_when_main_absent():
    assert observe(b'<nav>Menu</nav><article><h1>Heading</h1><p>Facts.</p>'
        b'<aside>Ads</aside></article><footer>Site footer</footer>').text == 'Heading Facts.'


@pytest.mark.parametrize('body,expected', [
    (b'<p>Ordinary document.</p><p>Second paragraph.</p>', 'Ordinary document. Second paragraph.'),
    (b'<header>Intro</header><main>Unclosed content', 'Intro Unclosed content'),
    (b'<header>Intro</header><main><nav>Menu</main>Text</nav>', 'Intro Menu Text'),
    (b'<main hidden>Hidden</main><p>Fallback.</p>', 'Fallback.'),
    (b'<main> \n <nav>Menu</nav></main><p>Fallback.</p>', 'Menu Fallback.'),
])
def test_missing_or_unusable_landmarks_preserve_original_fallback(body, expected):
    assert observe(body).text == expected


def test_full_visible_body_protected_check_precedes_excerpt_selection():
    body = b'<nav>private-demo-value</nav><main>Public content.</main>'
    with pytest.raises(ExactCallError, match='WEB_PROTECTED_VALUE'):
        observe(body, protected=lambda value: 'private-demo-value' in value)


def test_long_navigation_no_longer_consumes_content_limit():
    doc = observe(b'<nav>' + b'x' * 5500 + b'</nav><main>Important result.</main>')
    assert doc.text == 'Important result.' and not doc.truncated


def test_plain_text_is_not_interpreted_as_html():
    doc = observe(b'Plain text <main> is not markup.', content_type=b'text/plain')
    assert doc.text == 'Plain text <main> is not markup.'


def test_preferred_excerpt_is_still_bounded():
    doc = observe(b'<main>'+b'a'*5000+b'</main>')
    assert len(doc.text)==4500 and doc.truncated
