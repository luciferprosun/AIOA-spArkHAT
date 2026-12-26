import errno
from pathlib import Path
from unittest.mock import Mock

import pytest

from runtime.mobile_gateway import chrome_console


@pytest.mark.parametrize('persistent', (False, True))
def test_owned_profile_enotempty_does_not_hide_primary_failure(tmp_path, monkeypatch, persistent):
    personal = tmp_path / 'existing-profile'
    personal.mkdir()
    original = chrome_console.shutil.rmtree

    def remove(path):
        if persistent or cleanup.call_count == 1:
            raise OSError(errno.ENOTEMPTY, 'fixture-owned profile is being flushed')
        original(path)

    cleanup = Mock(side_effect=remove)
    cleanup.avoids_symlink_attacks = True
    monkeypatch.setattr(chrome_console.shutil, 'rmtree', cleanup)
    monkeypatch.setattr(chrome_console.time, 'sleep', Mock())
    with pytest.raises(ValueError, match='original coding error') as failure:
        with chrome_console.owned_chrome_profile(tmp_path, prefix='test-') as name:
            owned = Path(name)
            assert owned.is_dir()
            raise ValueError('original coding error')
    assert all(call.args == (owned,) for call in cleanup.call_args_list)
    assert cleanup.call_count == (4 if persistent else 2)
    assert owned.exists() is persistent
    assert personal.is_dir()
    assert getattr(failure.value, '__notes__', []) == (['CHROME_PROFILE_CLEANUP_FAILED'] if persistent else [])
