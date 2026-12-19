import base64
import http.client
import io
import json
import os
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from providers import openrouter_catalog as catalog
from providers.config import ProviderManager, load_api_environment, read_openrouter_api_key
from providers.exact import ExactCallError
from runtime.mission.question import QuestionMission, _exact_manager
from webapp import WebRuntimeService, make_server


FIXTURE_KEY = 'sk-or-v1-' + '1' * 64


def fixture_catalog():
    def row(id, name, pricing, parameters):
        return {'id': id, 'name': name, 'context_length': 65536, 'pricing': pricing,
                'architecture': {'input_modalities': ['text', 'image'], 'output_modalities': ['text']},
                'supported_parameters': parameters, 'description': 'Excluded from the projection.'}

    return {'data': [
        row('fixture/aurora:free', 'Aurora TEST', {'prompt': '0', 'completion': '0.00'}, ['tools']),
        row('fixture/cedar', 'Cedar TEST', {'prompt': '0.00000012345678901234567890123', 'completion': '3e-7',
                                          'input_cache_read': '0.000002'}, ['response_format']),
        row('fixture/delta:free', 'Delta TEST', {'prompt': '0'}, ['structured_outputs']),
        row('fixture/sable', 'Sable TEST', {'prompt': '0', 'completion': '0'},
            ['reasoning', 'response_format']),
    ]}


class FixtureFileTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch('providers.config.Path.home', return_value=self.home))
        self.primary = self.home / '.config/sparkhat/secrets/openrouter-shell.key'
        self.canonical = self.home / '.config/aoia/secrets/openrouter.env'
        self.enterContext(patch('providers.config.API_FILE_CANDIDATES', [self.canonical]))
        self.put(self.primary, FIXTURE_KEY + '\n')
        self.put(self.canonical, f'export OPENROUTER_API_KEY="{FIXTURE_KEY}"\nUNRELATED_SETTING=unchanged\n')

    @staticmethod
    def put(path, text):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)

    def test_exact_private_binding_does_not_export_or_fallback(self):
        with patch.dict(os.environ, {'OPENROUTER_API_KEY': 'inherited-unused-fixture'}):
            self.assertTrue(read_openrouter_api_key() == FIXTURE_KEY)
            load_api_environment()
            self.assertEqual(os.environ['OPENROUTER_API_KEY'], 'inherited-unused-fixture')
        with patch.dict(os.environ):
            os.environ.pop('OPENROUTER_API_KEY', None)
            load_api_environment()
            self.assertNotIn('OPENROUTER_API_KEY', os.environ)

    def test_stale_canonical_store_does_not_dispatch(self):
        self.put(self.canonical, 'OPENROUTER_API_KEY=sk-or-v1-' + '2' * 64 + '\n')
        with patch('providers.openrouter_catalog._read_json') as transport:
            result = catalog.discover(read_openrouter_api_key)
            transport.assert_not_called()
        self.assertEqual(result['reason'], 'OPENROUTER_CREDENTIAL_MISMATCH')
        self.assertEqual(result['models'], [])

    def test_missing_or_untrusted_store_is_not_overridden(self):
        self.primary.chmod(0o644)
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_INVALID'):
            read_openrouter_api_key()
        self.primary.unlink()
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_MISSING'):
            read_openrouter_api_key()
        self.primary.symlink_to(self.canonical)
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_INVALID'):
            read_openrouter_api_key()

    def test_nonregular_file_and_parent_symlink_are_denied(self):
        self.primary.unlink()
        os.mkfifo(self.primary, 0o600)
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_INVALID'):
            read_openrouter_api_key()
        self.primary.unlink()
        self.primary.parent.rmdir()
        self.primary.parent.symlink_to(self.canonical.parent, target_is_directory=True)
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_INVALID'):
            read_openrouter_api_key()

    def test_hardlink_and_duplicate_env_assignment_are_denied(self):
        alias = self.home / 'linked'
        os.link(self.primary, alias)
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_PRIMARY_STORE_INVALID'):
            read_openrouter_api_key()
        alias.unlink()
        self.put(self.canonical, f'OPENROUTER_API_KEY={FIXTURE_KEY}\nOPENROUTER_API_KEY={FIXTURE_KEY}\n')
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_CANONICAL_FORMAT_INVALID'):
            read_openrouter_api_key()

    def test_existing_owner_billing_and_matching_key_are_still_required(self):
        state = self.home / 'private-question'
        self.put(state / 'provider.env', f'OPENROUTER_API_KEY={FIXTURE_KEY}\n')
        with self.assertRaisesRegex(ExactCallError, 'FREE_WORKSPACE_BILLING_REVIEW_REQUIRED'):
            _exact_manager(state, free_openrouter=True)
        self.put(state / 'provider.env', 'OPENROUTER_API_KEY=old-fixture\nAIOA_OPENROUTER_ZERO_COST_SCOPE=VERIFIED\n')
        with self.assertRaisesRegex(ExactCallError, 'OPENROUTER_OWNER_CREDENTIAL_MISMATCH'):
            _exact_manager(state, free_openrouter=True)
        self.put(state / 'provider.env', f'OPENROUTER_API_KEY={FIXTURE_KEY}\nAIOA_OPENROUTER_ZERO_COST_SCOPE=VERIFIED\n')
        self.assertTrue(_exact_manager(state, free_openrouter=True).free_openrouter)


def _wire(payload, *, status=200, headers=None):
    body = payload if type(payload) is bytes else json.dumps(payload).encode('utf-8')
    if headers is None:
        headers = f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n'
    return f'HTTP/1.1 {status} Fixture\r\n{headers}\r\n'.encode() + body


class _Socket:
    def __init__(self, body):
        self.body = body

    def makefile(self, _mode):
        return io.BytesIO(self.body)

    def settimeout(self, _timeout):
        pass

    def shutdown(self, _how):
        pass


class CatalogTests(unittest.TestCase):
    def discovery(self, replies):
        requests = []
        test = self
        responses = iter(replies)

        class FixtureConnection:
            def __init__(self, host, port, *, timeout, context):
                test.assertEqual((host, port), ('openrouter.ai', 443))
                test.assertTrue(0 < timeout <= catalog.TIMEOUT_SECONDS)
                test.assertTrue(context.check_hostname)
                test.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.sock = _Socket(next(responses))

            def connect(self):
                pass

            def request(self, method, path, *, headers):
                test.assertEqual(self.auto_open, 0)
                test.assertTrue(headers.get('Authorization') == 'Bearer ' + FIXTURE_KEY)
                requests.append((method, path))

            def getresponse(self):
                response = self.response_class(self.sock, method='GET')
                response.begin()
                return response

            def close(self):
                pass

        with patch.object(http.client, 'HTTPSConnection', FixtureConnection):
            result = catalog.discover(lambda: FIXTURE_KEY)
        return result, requests

    def test_authenticated_discovery_is_two_fixed_gets_and_safe_projection(self):
        key_metadata = {'data': {'is_free_tier': False, 'usage': 0.1, 'label': FIXTURE_KEY,
                                 'workspace_id': 'private-fixture-workspace'}}
        data, calls = self.discovery([_wire(key_metadata), _wire(fixture_catalog())])
        self.assertEqual(calls, [('GET', catalog.KEY_PATH), ('GET', catalog.MODELS_PATH)])
        self.assertEqual(data['authentication_status'], 'AUTHENTICATION_VERIFIED')
        self.assertEqual(data['status'], 'CATALOG_AVAILABLE')
        self.assertEqual(data['counts'], {'total': 4, 'free': 2, 'paid': 1, 'unknown': 1})
        self.assertEqual((data['authority'], data['live_status']), ('NONE', 'LIVE_NOT_AUTHORIZED'))
        self.assertTrue(FIXTURE_KEY not in json.dumps(data) and 'private-fixture-workspace' not in json.dumps(data))
        models = {row['id']: row for row in data['models']}
        self.assertEqual(models['fixture/cedar']['pricing_usd']['prompt'], '0.00000012345678901234567890123')
        self.assertEqual(models['fixture/cedar']['pricing_usd']['completion'], '0.0000003')
        self.assertTrue(models['fixture/aurora:free']['features']['tool_calling'])
        self.assertEqual(models['fixture/delta:free']['price_class'], 'UNKNOWN')

    def test_redirect_invalid_key_and_auth_rejection_never_fetch_models(self):
        for wire, reason in [
                (_wire({}, status=302, headers='Location: https://unrelated.invalid/\r\nContent-Length: 2\r\n'),
                 'CATALOG_REDIRECT_DENIED'),
                (_wire({}, status=401), 'CATALOG_HTTP_401'),
                (_wire({'data': {'label': FIXTURE_KEY}}), 'CATALOG_KEY_RESPONSE_INVALID')]:
            with self.subTest(reason=reason):
                result, calls = self.discovery([wire])
                self.assertEqual(calls, [('GET', catalog.KEY_PATH)])
                self.assertEqual((result['status'], result['reason']), ('CATALOG_HELD', reason))
                self.assertTrue(FIXTURE_KEY not in json.dumps(result))

    def test_chunked_and_incomplete_body_handling(self):
        body = json.dumps(fixture_catalog()).encode()
        chunk = f'{len(body):X}\r\n'.encode() + body + b'\r\n0\r\n'
        head = 'Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n'
        key = _wire({'data': {'is_free_tier': True, 'usage': 0}})
        result, _ = self.discovery([key, _wire(chunk + b'\r\n', headers=head)])
        self.assertEqual(result['status'], 'CATALOG_AVAILABLE')
        result, _ = self.discovery([key, _wire(chunk, headers=head)])
        self.assertEqual(result['status'], 'CATALOG_HELD')
        result, _ = self.discovery([key, _wire(body, headers='Content-Type: application/json\r\nContent-Length: 999999999\r\n')])
        self.assertEqual(result['reason'], 'CATALOG_BODY_LIMIT')
        self.assertEqual(result['authentication_status'], 'AUTHENTICATION_VERIFIED')

    def test_rejects_malformed_and_credential_bearing_projection(self):
        bad = fixture_catalog()
        bad['data'][0]['name'] = FIXTURE_KEY
        with self.assertRaisesRegex(ExactCallError, 'CATALOG_UNSAFE_METADATA'):
            catalog.normalize_models(bad, credential=FIXTURE_KEY)
        for value in [False, 'nan', '-0.001', '5e-999999', '0x10', {'price': '0'}]:
            bad = fixture_catalog()
            bad['data'][0]['pricing']['prompt'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ExactCallError, 'CATALOG_PRICE_INVALID'):
                catalog.normalize_models(bad, credential=FIXTURE_KEY)
        result, _ = self.discovery([_wire(b'{"data": {}, "data": {}}')])
        self.assertEqual(result['reason'], 'CATALOG_JSON_INVALID')

    def test_paid_extras_and_unknown_rates_do_not_use_suffix(self):
        payload = fixture_catalog()
        payload['data'][0]['pricing']['request'] = '0.001'
        payload['data'][1]['pricing'] = {'prompt': '-1', 'completion': '0'}
        payload['data'].append({'id': '@preset/private-name'})
        models, omitted = catalog.normalize_models(payload, credential=FIXTURE_KEY)
        self.assertEqual(omitted, 1)
        self.assertEqual([model['price_class'] for model in models], ['PAID', 'UNKNOWN', 'UNKNOWN', 'FREE'])
        self.assertNotIn('private-name', json.dumps(models))

    def test_latest_alias_and_conditional_pricing_are_metadata_only(self):
        payload = fixture_catalog()
        payload['data'][0]['id'] = '~fixture/aurora-latest'
        payload['data'][0]['pricing']['overrides'] = [{'private_note': 'opaque price condition'}]
        payload['data'][1]['pricing']['overrides'] = [{}]
        models, _ = catalog.normalize_models(payload, credential=FIXTURE_KEY)
        indexed = {row['id']: row for row in models}
        alias = indexed['~fixture/aurora-latest']
        self.assertEqual((alias['kind'], alias['proposal_selectable'], alias['price_class']), ('ALIAS', False, 'UNKNOWN'))
        self.assertEqual(alias['pricing_override_count'], 1)
        self.assertEqual(indexed['fixture/cedar']['price_class'], 'PAID')
        self.assertNotIn('opaque price condition', json.dumps(models))
        payload['data'][1]['pricing']['overrides'] = {'prompt': '0'}
        with self.assertRaisesRegex(ExactCallError, 'CATALOG_PRICE_INVALID'):
            catalog.normalize_models(payload, credential=FIXTURE_KEY)

    def test_transport_gate_and_expired_scope_send_no_network(self):
        with patch.object(http.client, 'HTTPSConnection') as transport:
            with self.assertRaisesRegex(ExactCallError, 'CATALOG_DESTINATION_DENIED'):
                catalog._read_json('/api/v1/chat/completions', FIXTURE_KEY, 0, lambda: None)
            def stopped():
                raise ExactCallError('QUESTION_STOPPED')
            self.assertEqual(catalog.discover(lambda: FIXTURE_KEY, guard=stopped)['reason'], 'QUESTION_STOPPED')
            transport.assert_not_called()
        with patch.object(http.client, 'HTTPSConnection') as transport:
            transport.return_value.connect.side_effect = PermissionError('synthetic denial')
            result = catalog.discover(lambda: FIXTURE_KEY)
            self.assertEqual(result['reason'], 'CATALOG_NETWORK_DENIED')
            transport.return_value.request.assert_not_called()

    def test_catalog_cache_does_not_change_provider_or_enable_generation(self):
        with tempfile.TemporaryDirectory() as state:
            manager = ProviderManager(Path(state), fixture_base_url='http://127.0.0.1:9', state_dir=Path(state))
            exact = manager.describe()
            view = catalog.catalog_view(models=catalog.normalize_models(fixture_catalog(), credential=FIXTURE_KEY)[0])
            with patch('providers.openrouter_catalog.discover', return_value=view) as fetch:
                self.assertEqual(manager.openrouter_catalog()['reason'], 'REFRESH_REQUIRED')
                fetch.assert_not_called()
                published = manager.openrouter_catalog(refresh=True)
                published['models'].clear()
                self.assertEqual(len(manager.openrouter_catalog()['models']), 4)
                fetch.assert_called_once()
            self.assertEqual(manager.describe(), exact)
            with self.assertRaisesRegex(RuntimeError, 'TEST_TRANSPORT_ONLY'):
                manager.generate('Should not generate')


class CatalogWebTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.operator = '2' * 64
        config = self.root / 'operator.env'
        config.write_text('AIOA_QUESTION_TOKEN=' + self.operator + '\n')
        config.chmod(0o600)
        self.question = QuestionMission(self.root, fixture=True, openrouter_catalog=True)
        self.addCleanup(self.question.close)
        self.server = self.enterContext(make_server('127.0.0.1', 0, WebRuntimeService(question=self.question)))
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, *, authenticated=True, headers=None, body=None):
        headers = dict(headers or {})
        if authenticated:
            headers['Authorization'] = 'Basic ' + base64.b64encode(('operator:' + self.operator).encode()).decode()
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=4)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_private_core_session_intent_and_pinning(self):
        status, session = self.request('GET', '/api/session')
        self.assertEqual(status, 200)
        headers = {'X-AIOA-Session-Token': session['token'], 'Content-Type': 'application/json'}
        refresh = {**headers, 'X-AIOA-Intent': catalog.REFRESH_INTENT}
        with patch('providers.openrouter_catalog._read_json', side_effect=[
                {'data': {'is_free_tier': False, 'usage': 0, 'label': FIXTURE_KEY}}, fixture_catalog()]) as get:
            with patch('providers.config.read_openrouter_api_key', return_value=FIXTURE_KEY):
                self.assertEqual(self.request('GET', catalog.REFRESH_PATH, authenticated=False, headers=refresh)[0], 401)
                self.assertEqual(self.request('GET', catalog.REFRESH_PATH, headers=headers)[0], 403)
                self.assertEqual(self.request('POST', catalog.REFRESH_PATH, headers=refresh, body='{}')[0], 403)
                self.assertEqual(self.request('GET', catalog.CATALOG_PATH, headers=headers)[1]['reason'], 'REFRESH_REQUIRED')
                get.assert_not_called()
                status, snapshot = self.request('GET', catalog.REFRESH_PATH, headers=refresh)
                self.assertEqual((status, snapshot['status']), (200, 'CATALOG_AVAILABLE'))
                self.assertEqual(get.call_count, 2)
                self.assertEqual(self.request('GET', catalog.CATALOG_PATH, headers=headers)[1], snapshot)
                self.assertEqual(get.call_count, 2)
        intent = {'prompt': 'Private TEST question', 'mode': 'cpl'}
        self.assertEqual(self.request('POST', '/api/chat', headers=headers,
                                     body=json.dumps({**intent, 'models': ['fixture/cedar'] * 4}))[0], 400)
        status, response = self.request('POST', '/api/chat', headers=headers, body=json.dumps(intent))
        self.assertEqual(status, 201)
        self.assertEqual(response['cpl']['plan']['models'], ['fixture/synthetic'] * 4)
        self.assertEqual(self.question._fixture.requests, [])
