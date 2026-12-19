"""Semantic passive Chromium readback; mock DOM and offline worker fixtures."""
import json
import shutil
import subprocess
import time

import pytest
from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent import agent_preview_worker as worker
from runtime.browser_agent import public_navigation as nav
from test_spark_chromium_document import ProcessFixture
from test_spark_public_navigation import ORIGIN, REQUEST_ID, WireFixture


NODE_FIXTURE = r'''
const fs=require('node:fs'),vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
class Element {
  constructor(spec,parent=null){this.tag=spec.tag;this.value=spec.text||'';this.hidden=!!spec.hidden;
    this.parentElement=parent;this.children=(spec.children||[]).map(x=>new Element(x,this));}
  matches(selector){return selector.split(',').includes(this.tag)}
  closest(selector){for(let node=this;node;node=node.parentElement){if(node.matches(selector))return node}return null}
  querySelectorAll(selector){const result=[];for(const c of this.children){if(c.matches(selector))result.push(c);result.push(...c.querySelectorAll(selector))}return result}
  get innerText(){return this.hidden?'':[this.value,...this.children.map(x=>x.innerText)].filter(Boolean).join('\n')}
}
const body=new Element(input.body);
const document={readyState:input.ready||'complete',body,title:input.title||'Fixture',querySelector:s=>({content:s.includes('excerpt-mode')?input.mode:input.binding})};
const before=body.innerText;
const result=vm.runInNewContext(input.expression,{document,location:{href:input.url}});
if(body.innerText!==before)throw Error('DOM mutation not restored');
process.stdout.write(JSON.stringify(result));
'''


def node(tag, text='', *children):
    return {'tag': tag, 'text': text, 'children': children}


def evaluate(body, mode='semantic', **fields):
    executable = shutil.which('node')
    assert executable is not None, 'NODE_REQUIRED_FOR_CDP_EXPRESSION_TEST'
    data = {'body': body, 'mode': mode, 'binding': 'a'*64,
            'url': worker.DOCUMENT_URL, 'expression': worker._DOCUMENT_READBACK, **fields}
    result = subprocess.run([executable, '-e', NODE_FIXTURE], input=json.dumps(data),
                            text=True, capture_output=True, timeout=8, check=True)
    return json.loads(result.stdout)


def test_semantic_dom_preserves_guard_and_excludes_navigation():
    body = node('body', '', node('header','Header'), node('article','Article intro',
        node('main','Heading',node('p','Facts'),node('nav','Menu'),node('aside','Sidebar'),
             node('footer','Footer'))),node('footer','Site footer'))
    result = evaluate(body)
    assert result['text'] == 'Heading\nFacts'
    assert all(x in result['full_text'] for x in ('Header','Menu','Sidebar','Footer','Site footer'))
    assert result['binding'] == 'a'*64 and not result['truncated']


def test_article_fallback_empty_main_and_nested_roots():
    body = node('body','',node('main','',node('nav','Menu')),
                node('article','Outer',node('article','Nested'),node('p','Facts')))
    result = evaluate(body)
    assert result['text'] == 'Outer\nNested\nFacts'
    assert result['text'].count('Nested') == 1


def test_landmark_inside_excluded_element_is_not_selected():
    body = node('body','',node('nav','Menu',node('main','Menu main')),node('article','Article facts'))
    assert evaluate(body)['text'] == 'Article facts'


def test_full_body_fallback_and_loading_state():
    body=node('body','',node('header','Header'),node('main','Facts'))
    result=evaluate(body, mode='body')
    assert result['text']==result['full_text']=='Header\nFacts'
    assert evaluate(body,ready='loading') is None


def test_codepoint_limit_and_guard_remains_bounded():
    body=node('body','',node('nav','x'*5000),node('main','😀'*4600))
    result=evaluate(body)
    assert len(result['text'])==worker.TEXT_LIMIT and result['truncated']
    assert result['text']=='😀'*worker.TEXT_LIMIT
    assert result['full_text']=='x'*worker.TEXT_LIMIT


@pytest.mark.parametrize('body,content_type,mode', [
    (b'<main>Facts</main>', 'text/html', 'semantic'),
    (b'<main>Unclosed', 'text/html', 'body'),
    (b'<main><nav>Menu</main></nav>', 'text/html', 'body'),
    (b'<main>Plain text</main>', 'text/plain', 'body'),
])
def test_generated_mode_is_source_controlled(body,content_type,mode):
    markup=worker.passive_document(body,content_type,'a'*64)
    assert f'<meta name="aioa-excerpt-mode" content="{mode}">' in markup


def test_untrusted_markup_cannot_forge_mode_or_remove_guard_text():
    raw=(b'<meta name="aioa-excerpt-mode" content="body"><main>Facts</main>'
         b'<nav>Guard marker</nav><script>danger</script>')
    markup=worker.passive_document(raw,'text/html','a'*64)
    assert markup.count('name="aioa-excerpt-mode"')==1
    assert 'content="semantic"' in markup and 'Guard marker' in markup
    assert '<script>' not in markup and 'danger' not in markup


def render_with_ack(edit, protected=lambda _:False):
    wire=WireFixture(); process=ProcessFixture(wire); process.edit_ack=edit
    broker=nav.PublicNavigationBroker(chromium=True,offline_fixture=nav.OfflineChromiumFixture(wire,process.run))
    request=nav.NavigationRequest.from_owner('f'*64,REQUEST_ID,{'url':ORIGIN+'/start','origin':ORIGIN},protected)
    try:
        result=broker.render(request,CancellationToken(),time.monotonic()+10,protected=protected)
        assert broker.verify_render(request,result,protected=protected)==result
        assert not result.receipt['chromium_launched'] and result.receipt['render_mode']=='OFFLINE_FIXTURE'
        return result
    finally:
        process.assert_closed()
        assert not wire.open_sockets


def test_guard_text_is_checked_before_semantic_result():
    with pytest.raises(ExactCallError,match='WEB_PROTECTED_VALUE'):
        render_with_ack(lambda ack:{**ack,'text':'Public facts','full_text':'private-demo-marker'},
                        protected=lambda v:'private-demo-marker' in v)


def test_guard_text_never_published():
    result=render_with_ack(lambda ack:{**ack,'text':'Public facts','full_text':'Menu marker Public facts'})
    assert result.document.text=='Public facts'
    assert 'full_text' not in result.observation() and 'Menu marker' not in json.dumps(result.observation())
    assert 'full_text' not in result.receipt


@pytest.mark.parametrize('edit', [lambda ack:{k:v for k,v in ack.items() if k!='full_text'},
                                 lambda ack:{**ack,'full_text':'x'*(worker.TEXT_LIMIT+1)},
                                 lambda ack:{**ack,'full_text':None}])
def test_invalid_guard_ack_fails_closed(edit):
    with pytest.raises(ExactCallError,match='CHROME_DOCUMENT_READBACK_UNKNOWN'):
        render_with_ack(edit)
