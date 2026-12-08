"""Root publication of a signed, single-use PolicyKit authentication result."""

import ctypes
import hashlib
import os
import secrets

from .console import ACTION
from .launch_contract import ETC, LIBCRYPTO, RUN, SEC, nonzero_hash
from .review import decode_offer, render_review
from .wire import canonical_bytes, digest, fields, hex_id, require, uint


_PENDING = ('schema', 'action', 'boot', 'launch_sha256', 'enrollment_sha256', 'enrollment_revision',
            'policy_sha256', 'account_sha256', 'session_sha256', 'subject', 'user', 'seat', 'session_id',
            'offer_sha256', 'display_sha256', 'challenge', 'console_instance', 'issued_ns', 'go_ns',
            'deadline_ns', 'attempt')
DETAILS = (
    ('aioa.offer_sha256', 'offer_sha256'), ('aioa.challenge', 'challenge'),
    ('aioa.console_instance', 'console_instance'), ('aioa.policy_sha256', 'policy_sha256'),
    ('aioa.enrollment_revision', 'enrollment_revision'), ('aioa.go_boottime_ns', 'go_ns'),
    ('aioa.launch_sha256', 'launch_sha256'), ('aioa.subject_start_ticks', 'start_ticks'),
    ('aioa.subject_uid', 'uid'), ('aioa.pending_attempt', 'attempt'),
)


def display_hash(offer):
    return hashlib.sha256(render_review(offer)).hexdigest()


def auth_binding(launch, enrollment):
    from .supervisor import _process_pin

    pin = _process_pin(enrollment['human']['process'])
    return {
        'launch_sha256': digest(launch), 'enrollment_revision': enrollment['revision'],
        'subject': {'pid': pin.peer.pid, 'uid': pin.peer.uid, 'gid': pin.peer.gid, 'start_ticks': pin.start_ticks,
                    'instance_sha256': pin.instance_sha256},
    }


def detail_values(pending):
    values = {**pending, **pending['subject']}
    return tuple(str(values[field]) for _, field in DETAILS)


def check_pending(pending, launch, enrollment, now):
    fields(pending, _PENDING)
    session = enrollment['session']
    exact = {**auth_binding(launch, enrollment), 'schema': 'aioa.direct-chat.pending-go.v1',
             'action': ACTION, 'boot': launch['boot'], 'enrollment_sha256': digest(enrollment),
             'policy_sha256': enrollment['policy_sha256'], 'account_sha256': enrollment['account_sha256'],
             'session_sha256': enrollment['console_session_sha256'], 'user': enrollment['human']['user'],
             'seat': session['seat'], 'session_id': session['session_id'],
             'console_instance': launch['instances']['console']}
    require(canonical_bytes({key: pending[key] for key in exact}) == canonical_bytes(exact)
            and all(nonzero_hash(pending[key]) for key in ('offer_sha256', 'display_sha256', 'challenge', 'attempt'))
            and all(uint(pending[key], 1) for key in ('issued_ns', 'go_ns', 'deadline_ns'))
            and pending['issued_ns'] <= pending['go_ns'] <= now < pending['deadline_ns'] <= launch['expires_ns']
            and pending['deadline_ns'] - pending['issued_ns'] <= 60 * SEC, 'HOST_PENDING_GO_CHANGED')


def pkcheck_argv(pending):
    """Exact invocation data for the future qualified authentication integration."""
    subject = pending['subject']
    argv = ['/usr/bin/pkcheck', '--action-id', ACTION, '--process',
            f'{subject["pid"]},{subject["start_ticks"]},{subject["uid"]}']
    for (name, _), value in zip(DETAILS, detail_values(pending), strict=True):
        argv.extend(('--detail', name, value))
    return (*argv, '--allow-user-interaction')


def verify_subject(pending, launch, enrollment, args, now):
    check_pending(pending, launch, enrollment, now)
    subject = (str(pending['subject']['pid']), pending['user'], pending['session_id'], pending['seat'])
    require(tuple(args) == (*subject, *detail_values(pending)), 'HOST_POLICYKIT_SUBJECT_CHANGED')


class SignatureVerifier:
    """Use the host-pinned OpenSSL 3 Ed25519 verifier. This process holds public keys only."""

    def __init__(self, enrollment):
        from .supervisor import _root_bytes

        require(hashlib.sha256(_root_bytes(LIBCRYPTO, 32 * 1024 * 1024)).hexdigest()
                == enrollment['libcrypto_sha256'], 'HOST_CRYPTO_IMAGE_CHANGED')
        library = ctypes.CDLL(str(LIBCRYPTO))
        ptr, blob, length = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
        self._key = self._symbol(library.EVP_PKEY_new_raw_public_key_ex, ptr, ptr, blob, blob, blob, length)
        self._key_free = self._symbol(library.EVP_PKEY_free, None, ptr)
        self._context = self._symbol(library.EVP_MD_CTX_new, ptr)
        self._context_free = self._symbol(library.EVP_MD_CTX_free, None, ptr)
        self._start = self._symbol(library.EVP_DigestVerifyInit, ctypes.c_int, ptr, ptr, ptr, ptr, ptr)
        self._verify = self._symbol(library.EVP_DigestVerify, ctypes.c_int, ptr, blob, length, blob, length)

    @staticmethod
    def _symbol(function, result, *arguments):
        function.restype, function.argtypes = result, arguments
        return function

    def open(self, domain, envelope, public_key):
        fields(envelope, ('body', 'signature'))
        require(type(envelope['body']) is dict and hex_id(envelope['signature'], 128)
                and nonzero_hash(public_key), 'HOST_SIGNED_RECORD_REQUIRED')
        raw = canonical_bytes([domain, envelope['body']])
        key = self._key(None, b'ED25519', None, bytes.fromhex(public_key), 32)
        context = self._context()
        try:
            require(key and context and self._start(context, None, None, None, key) == 1
                    and self._verify(context, bytes.fromhex(envelope['signature']), 64, raw, len(raw)) == 1,
                    'HOST_SIGNATURE_DENIED')
        finally:
            self._context_free(context)
            self._key_free(key)
        return envelope['body']


class AuthenticationWindow:
    """A positive result requires both the live GO and the independent issuer's receipt."""

    def __init__(self, launch, enrollment):
        self.launch, self.enrollment = launch, enrollment
        self.offer = self.pending = self.result = None

    def register(self, packet, now):
        require(self.offer is None, 'HOST_OFFER_ALREADY_REGISTERED')
        offer = decode_offer(packet)
        pins = self.launch['instances']
        require((offer.core_instance, offer.broker_instance, offer.console_instance)
                == (pins['core'], pins['broker'], pins['console'])
                and offer.issued_ns <= now < offer.expires_ns <= self.launch['expires_ns']
                and offer.plan.direct_review_json is not None
                and offer.plan.policy_sha256 == self.enrollment['policy_sha256']
                and offer.plan.enrollment_revision == self.enrollment['revision']
                and offer.plan.scope == tuple(self.enrollment['scope'])
                and offer.plan.deployment == self.enrollment['deployment']
                and (offer.plan.source_head, offer.plan.source_tree, offer.plan.source_manifest_sha256)
                == tuple(self.enrollment[key] for key in ('source_head', 'source_tree', 'source_sha256')),
                'HOST_OFFER_BINDING_CHANGED')
        self.offer = offer

    def go(self, value, now):
        fields(value, ('offer_sha256', 'display_sha256', 'go_ns'))
        offer, enrollment, launch = self.offer, self.enrollment, self.launch
        require(offer is not None and self.pending is None and self.result is None
                and (value['offer_sha256'], value['display_sha256']) == (offer.sha256, display_hash(offer))
                and uint(value['go_ns'], 1) and 0 <= now - value['go_ns'] <= 2 * SEC, 'HOST_GO_DENIED')
        session = enrollment['session']
        pending = {**value, **auth_binding(launch, enrollment), 'schema': 'aioa.direct-chat.pending-go.v1',
                   'action': ACTION, 'boot': launch['boot'], 'enrollment_sha256': digest(enrollment),
                   'policy_sha256': enrollment['policy_sha256'], 'account_sha256': enrollment['account_sha256'],
                   'session_sha256': enrollment['console_session_sha256'], 'user': enrollment['human']['user'],
                   'seat': session['seat'], 'session_id': session['session_id'],
                   'console_instance': offer.console_instance, 'challenge': offer.challenge,
                   'issued_ns': offer.issued_ns, 'deadline_ns': offer.expires_ns, 'attempt': secrets.token_hex(32)}
        check_pending(pending, launch, enrollment, now)
        self.pending = pending
        return pending

    def approve(self, body, proof_sha256, now):
        pending = self.pending
        require(pending is not None and self.result is None and nonzero_hash(proof_sha256),
                'HOST_AUTHENTICATION_ALREADY_CONSUMED')
        check_pending(pending, self.launch, self.enrollment, now)
        fields(body, ('schema', 'pending_sha256', 'action', 'authentication', 'subject',
                      'identity_user', 'pam_service', 'cached', 'fallback_admin', 'polkit_cookie_sha256',
                      'authenticated_ns'))
        require(body['schema'] == 'aioa.direct-chat.polkit-receipt.v1'
                and body['pending_sha256'] == digest(pending) and body['action'] == ACTION
                and body['authentication'] == 'fresh_auth_self'
                and canonical_bytes(body['subject']) == canonical_bytes(pending['subject'])
                and body['identity_user'] == pending['user'] and body['pam_service'] == 'polkit-1'
                and body['cached'] is False and body['fallback_admin'] is False
                and nonzero_hash(body['polkit_cookie_sha256']) and uint(body['authenticated_ns'], 1)
                and pending['go_ns'] < body['authenticated_ns'] <= now < pending['deadline_ns'],
                'HOST_FRESH_AUTH_SELF_DENIED')
        keys = ('action', 'offer_sha256', 'challenge', 'console_instance', 'session_sha256',
                'account_sha256', 'policy_sha256', 'boot', 'go_ns', 'display_sha256', 'deadline_ns',
                'launch_sha256', 'enrollment_revision', 'subject')
        self.result = {**{key: pending[key] for key in keys}, 'choice': 'GO', 'authentication': 'fresh_auth_self',
                       'authenticated_ns': body['authenticated_ns'], 'pending_sha256': body['pending_sha256'],
                       'issuer_proof_sha256': proof_sha256}
        return self.result


def verifier_main(args):
    """PolicyKit calls this read-only predicate. A successful answer requests fresh auth."""
    from .linux import boot_id, boottime_ns
    from .supervisor import _root_json

    enrollment = _root_json(ETC / 'enrollment.json')
    launch = _root_json(RUN / 'launch.json')
    active = _root_json(RUN / 'active.json')
    pending = _root_json(RUN / 'pending-go.json', 8192)
    require(launch['boot'] == boot_id() and active == {'launch_sha256': digest(launch)}
            and not os.path.lexists(RUN / 'stop.json'), 'HOST_LAUNCH_REVOKED')
    verify_subject(pending, launch, enrollment, args, boottime_ns())
