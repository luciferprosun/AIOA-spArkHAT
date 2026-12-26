import json

import pytest

from providers.exact import ExactCallError
from runtime.mission.modular_intent import Skill, classify, zenodo_download_request
from runtime.tools import public_web


RECORD = 'https://zenodo.org/records/42'
METADATA = 'https://zenodo.org/api/records/42'
FILE = METADATA + '/files/observed.pdf/content'


def test_natural_public_read_routing():
    assert classify('Znajdź pracę na Zenodo dotyczącą LuciferSun Constant').skill is Skill.WEB
    assert zenodo_download_request('Pobierz tę publiczną pracę i zrób streszczenie PDF') == (None, None, True)
    assert zenodo_download_request(f'Download {RECORD} file `observed.pdf`') == (RECORD, 'observed.pdf', False)
    assert zenodo_download_request(f'Download {RECORD} and send it by email') is None
    assert zenodo_download_request('Explain how to download ' + RECORD) is None
    assert zenodo_download_request('Download https://zenodo.org.evil/records/42') is None
    intent = classify('Sprawdź README w luciferprosun/AIOA-spArkHAT')
    assert intent.github == ('luciferprosun/AIOA-spArkHAT', 'main', 'README.md')
    assert intent.issue == 'MOD_EXPLICIT_TOOL_CONSENT_REQUIRED'
    assert classify('Explain 2/3').skill is Skill.CHAT


def file_entry(name='observed.pdf', url=FILE, size=384):
    return {'key': name, 'links': {'self': url}, 'size': size}


def metadata(monkeypatch, files, *, access='open', record_id=42):
    def fetch(url, cancel, deadline, *, search, protected, allowed_urls):
        assert url == METADATA and search and allowed_urls(url) and not allowed_urls(FILE)
        assert public_web.page_url(url, search=True).hostname == 'zenodo.org'
        body = json.dumps({'id': record_id, 'files': files, 'metadata': {'access_right': access}})
        return url, 'application/json', body.encode(), False
    monkeypatch.setattr(public_web, '_get', fetch)


def test_one_exact_pdf_with_explicit_file_selection(monkeypatch):
    metadata(monkeypatch, [file_entry(), file_entry('other.pdf', METADATA + '/files/other.pdf/content')])
    assert public_web.resolve_zenodo_pdf(RECORD, 'observed.pdf', None, 1, protected=lambda _: False) == (FILE, 384)


@pytest.mark.parametrize(('files', 'kwargs', 'error'), [
    ([file_entry(), file_entry('other.pdf', METADATA + '/files/other.pdf/content')], {}, 'ZENODO_PDF_AMBIGUOUS'),
    ([file_entry(url='https://other.example/files/observed.pdf/content')], {}, 'ZENODO_FILE_SCOPE'),
    ([file_entry(url='https://zenodo.org/api/records/99/files/observed.pdf/content')], {}, 'ZENODO_FILE_SCOPE'),
    ([file_entry(size=10 * 1024 * 1024 + 1)], {}, 'ZENODO_PDF_TOO_LARGE'),
    ([file_entry()], {'access': 'restricted'}, 'ZENODO_RECORD_NOT_OPEN'),
    ([file_entry()], {'record_id': 99}, 'ZENODO_RECORD_RESPONSE_INVALID'),
    ([], {}, 'ZENODO_PDF_UNAVAILABLE'),
])
def test_record_metadata_cannot_broaden_approved_file(monkeypatch, files, kwargs, error):
    metadata(monkeypatch, files, **kwargs)
    with pytest.raises(ExactCallError) as rejected:
        public_web.resolve_zenodo_pdf(RECORD, None, None, 1, protected=lambda _: False)
    assert rejected.value.code == error
