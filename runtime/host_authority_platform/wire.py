"""Closed canonical packet framing for the Linux platform candidate."""

import hashlib
import json
import re

from . import PlatformHeld


SCHEMA = 'aioa.host-authority-platform.v1'
MAX_PACKET_BYTES = 16_384
MAX_INT = (1 << 63) - 1
KINDS = frozenset({'read-request', 'core-readback', 'offer', 'decision', 'handoff', 'handoff-receipt', 'stop', 'close'})


def require(condition, reason):
    if not condition:
        raise PlatformHeld(reason)


def uint(value, minimum=0, maximum=MAX_INT):
    return type(value) is int and minimum <= value <= maximum


def hex_id(value, size=64):
    return type(value) is str and len(value) == size and re.fullmatch('[a-f0-9]+', value) is not None


def fields(value, expected):
    require(type(value) is dict and value.keys() == set(expected), 'PACKET_FIELDS_DENIED')


def _validate_tree(value, depth=0):
    require(depth <= 24, 'PACKET_DEPTH_EXCEEDED')
    if type(value) is dict:
        require(all(type(key) is str for key in value), 'PACKET_TYPE_DENIED')
        for item in value.values():
            _validate_tree(item, depth + 1)
    elif type(value) in (list, tuple):
        for item in value:
            _validate_tree(item, depth + 1)
    else:
        require(value is None or type(value) in (str, bool) or uint(value), 'PACKET_TYPE_DENIED')


def canonical_bytes(value):
    _validate_tree(value)
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def encode_packet(kind, payload):
    require(type(kind) is str and kind in KINDS and type(payload) is dict, 'PACKET_KIND_DENIED')
    require(kind not in ('stop', 'close') or not payload, 'FENCE_PAYLOAD_DENIED')
    packet = canonical_bytes({'schema': SCHEMA, 'version': 1, 'kind': kind, 'payload': payload})
    require(len(packet) <= MAX_PACKET_BYTES, 'PACKET_SIZE_DENIED')
    return packet


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'PACKET_DUPLICATE_KEY')
        result[key] = value
    return result


def reject_number(_value):
    raise PlatformHeld('PACKET_NUMBER_DENIED')


def decode_packet(packet, allowed):
    require(type(packet) is bytes and 0 < len(packet) <= MAX_PACKET_BYTES, 'PACKET_SIZE_DENIED')
    try:
        envelope = json.loads(packet.decode('ascii'), object_pairs_hook=unique_object,
                              parse_constant=reject_number, parse_float=reject_number)
    except PlatformHeld:
        raise
    except (ValueError, RecursionError):
        raise PlatformHeld('PACKET_JSON_DENIED') from None
    fields(envelope, ('schema', 'version', 'kind', 'payload'))
    kind, body = envelope['kind'], envelope['payload']
    require(envelope['schema'] == SCHEMA and type(envelope['version']) is int and envelope['version'] == 1,
            'PACKET_VERSION_DENIED')
    require(type(kind) is str and kind in allowed, 'PACKET_DIRECTION_DENIED')
    require(encode_packet(kind, body) == packet, 'PACKET_NOT_CANONICAL')
    return kind, body
