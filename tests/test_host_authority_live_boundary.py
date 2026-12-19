"""The offline boundary never promotes caller evidence into host authority."""

from unittest.mock import patch

import pytest

from runtime.host_authority_platform import PlatformHeld, open_protected_endpoint
from runtime.host_authority_platform.wire import decode_packet, encode_packet


def test_handoff_has_a_distinct_authenticated_receipt_frame():
    body = {'id': 'cpl-' + '1' * 32, 'state': 'CONSUMED', 'effect_authority': False}
    assert decode_packet(encode_packet('handoff-receipt', body), {'handoff-receipt'}) == ('handoff-receipt', body)


def test_unqualified_bootstrap_checks_fixed_host_materials_and_refuses():
    with patch('os.open', side_effect=FileNotFoundError) as files:
        with pytest.raises(PlatformHeld, match='HOST_AUTHORITY_BLOCKED_AUTH'):
            open_protected_endpoint('core')
        assert files.call_count == 1
    with patch('os.open', side_effect=AssertionError('caller input reached the OS')):
        with pytest.raises(PlatformHeld, match='HOST_AUTHORITY_BLOCKED_AUTH'):
            open_protected_endpoint('core', bootstrap={'fresh': True})
