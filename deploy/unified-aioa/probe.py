"""Authenticated loopback rollout probe. Never emits credentials or session tokens."""
import argparse
import base64
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

from prepare_state import read_operator


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(args):
    origin = f'http://127.0.0.1:{args.port}'
    auth = 'Basic ' + base64.b64encode(b'operator:' + read_operator(args.state / 'operator.env')).decode()
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(path, headers, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        with opener.open(Request(origin + path, data=data, headers=headers), timeout=35) as response:
            return response.read()

    for path in ('/', '/api/session', '/api/mod/status'):
        try:
            request(path, {})
        except HTTPError as error:
            if error.code == 401:
                continue
            raise
        raise ValueError('Unauthenticated probe was accepted')

    headers = {'Authorization': auth}
    if b'AIOA spArkHAT' not in request('/', headers):
        raise ValueError('Unexpected operator UI')
    session = json.loads(request('/api/session', headers))
    headers['X-AIOA-Session-Token'] = session['token']
    status = json.loads(request('/api/mod/status', headers))
    required = ('DIRECT_CHAT', 'AGENT', 'CODING', 'SWARM')
    if any(status['modes'].get(mode) != 'READY' for mode in required):
        raise ValueError('Required profile mode unavailable')

    result = {'url': origin + '/', 'authenticated': True, 'unauthenticated_status': 401,
              'modes': status['modes'], 'provider': status['provider_readiness'],
              'coding_destinations': len(status['coding_workspace']['destinations'])}
    if result['coding_destinations'] != 1:
        raise ValueError('Scoped coding destination unavailable')

    if args.local_only:
        connections = json.loads(request('/api/mod/connections', headers))
        services = {row['id']: row for row in connections['services']}
        publication = status['github_workspace']['publication']
        if (services['browser_document']['state'] != 'READY' or services['browser_login']['available']
                or publication['scope'] != 'REVIEW_ONLY' or publication['production'] != 'DISABLED'
                or status['unified']['cpl']['state'] != 'HELD'):
            raise ValueError('Expected owner boundaries were not observed')
        result.update(catalog_refreshed=False, browser_document=services['browser_document']['state'],
                      github_publication=publication['production'], cpl=status['unified']['cpl']['state'])
        return result

    catalog = json.loads(request('/api/mod/models', headers))
    if catalog['reason'] or not any(row.get('agent_supported') for row in catalog['models']):
        raise ValueError('Catalog held: ' + (catalog['reason'] or 'NO_TOOL_CAPABLE_MODELS'))
    if args.live_model is not None:
        if not any(row['id'] == args.live_model for row in catalog['models']):
            raise ValueError('Requested exact model unavailable')
        turn = uuid.uuid4().hex
        chat = json.loads(request('/api/mod/chat', {
            **headers, 'Origin': origin, 'Content-Type': 'application/json',
        }, {'id': turn, 'prompt': 'Reply with the single word Juniper.',
            'mode': 'DIRECT_CHAT', 'model': args.live_model}))
        if chat['state'] != 'LIVE' or chat['model'] != args.live_model or 'juniper' not in chat['reply'].lower():
            raise ValueError('Expected LIVE reply was not observed')
        result['live_receipt'] = {'turn': turn, **{name: chat[name] for name in (
            'model', 'cost_usd', 'usage', 'generation_sha256', 'finish_reason')}}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', type=Path)
    parser.add_argument('--port', type=int, choices=(40917, 40920), default=40917)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--local-only', action='store_true', help='Check local readiness without refreshing any catalog')
    mode.add_argument('--live-model', help='Make one project-billed Direct Chat call with this exact model ID')
    try:
        print(json.dumps(probe(parser.parse_args()), indent=2))
    except HTTPError as error:
        raise SystemExit(f'Loopback probe failed with HTTP {error.code}') from None
    except (OSError, URLError, ValueError, KeyError) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit(f'Loopback probe failed: {detail}') from None
