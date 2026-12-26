"""Supply an in-memory operator identity to an isolated QuestionMission test."""

from contextlib import contextmanager
from unittest.mock import patch

from runtime.mission import question


@contextmanager
def operator_fixture(state, fixture_token):
    """Keep the real parser for every configuration except this fixture's operator file."""
    original = question._read_api_file
    expected_path = state / 'operator.env'
    expected_fields = frozenset({'AIOA_QUESTION_TOKEN'})

    def read(path, allowed, **options):
        if path == expected_path and allowed == expected_fields:
            return {'AIOA_QUESTION_TOKEN': fixture_token}
        return original(path, allowed, **options)

    with patch.object(question, '_read_api_file', side_effect=read):
        yield
