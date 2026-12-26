"""Describe the selected Core path without granting tools."""
from dataclasses import dataclass
from importlib.util import find_spec
import shutil

from runtime.mission import spark_tool_contract as spark


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    id: str
    adapter: str
    version: int
    readiness: str
    blocker: str | None
    operations: tuple[str, ...]
    route: str
    scope: tuple[str, ...]
    authorization: str
    limits: tuple[tuple[str, int], ...]
    evidence_contract: str
    model: str
    model_tools: bool | None


def runtime_inventory(chat, *, managed=False, model='', model_tools=None, route='', auto_tools=None):
    """Project existing process bindings and policy without invoking a port."""
    from runtime.browser_agent.sparkhat_browser.core import OWNER_TOOL_BINDING_UNVERIFIED
    from runtime.browser_agent.sparkhat_browser.download_stream import DownloadWireBudget
    from runtime.browser_agent.sparkhat_browser.egress import SYSTEM_EGRESS_UNVERIFIED
    from runtime.mission.github_qualification import OWNER_AUTHORITY_MISSING
    from runtime.mission.modular_connect import Service

    from runtime.tools.public_web import search_provider

    backend = search_provider()

    web = chat.web_agent and not managed
    broker = web and chat.connect._available(Service.BROWSER_DOCUMENT)
    workspace = web and not (chat.read_only and chat.spark_p1 is not None)
    github_preview = workspace and chat.connect._available(Service.GITHUB)
    pdf = workspace and shutil.which('pdftotext') is not None
    spark_ready = broker and chat._spark_ready()
    renderer = pdf and find_spec('cairo') and find_spec('gi')
    coding = chat.coding and chat.coding_effects is not None
    coding_blockers = chat.coding_effects.blockers() if coding else ('CODING_EXECUTION_NOT_BOUND',)

    def row(id_, available, blocker, ops, adapter, transport, limits=(), *, degraded=False, evidence='CORE_RECEIPT'):
        readiness = 'READY' if available else 'DEGRADED' if degraded else 'HELD'
        return CapabilitySnapshot(id_, adapter, 1, readiness, None if available else blocker,
                                  tuple(ops), transport, (), 'CORE_ADMISSION', limits, evidence, model, model_tools)

    def auto_ready(name, legacy):
        return legacy if auto_tools is None else name in auto_tools

    return (
        row('public_https', auto_ready('web_fetch', broker), 'BROWSER_DOCUMENT_BROKER_UNBOUND', ('web_fetch',),
            'PublicNavigationBroker.read', 'bounded_https', (('seconds', 10),)),
        row('spark_brokered_dom', spark_ready,
            SYSTEM_EGRESS_UNVERIFIED, (spark.READ,) if spark_ready else (),
            'PublicNavigationBroker.render', 'spark_brokered_dom', (('seconds', 10),)),
        row('spark_browser_public', False, SYSTEM_EGRESS_UNVERIFIED, (), 'SparkhatBrowser', 'p2'),
        row('zenodo_search', auto_ready('zenodo_search', web), 'MOD_SKILL_HELD',
            ('web_search',) if auto_tools is None else ('zenodo_search',), 'public_web.search_zenodo', 'Zenodo',
            (('results', 3), ('query_bytes', 200)), evidence='OBSERVED_RESULT'),
        row('web_search', auto_ready('web_search', web and backend is not None and model_tools is True),
            'SEARCH_PROVIDER_UNAVAILABLE' if backend is None else
            'MOD_AGENT_SEARCH_QUOTA' if auto_tools is not None and model_tools else 'MOD_TOOL_MODEL_REQUIRED',
            ('web_search',), 'public_web.search_pages', backend.name if backend else 'unavailable', (('results', 3), ('query_bytes', 200)),
            degraded=web and backend is not None and model_tools is None),
        row('public_download', workspace, 'MOD_SKILL_HELD', ('web_download',), 'DownloadWireBudget', 'bounded_https',
            DownloadWireBudget.OWNER_SESSION_LIMITS),
        # The public Commander path has no registered GitHub READ target.
        # An enrolled GitHub App has a separate, owner-scoped connection.
        row('github_read', False, 'READ_HOST_REQUIRED' if github_preview else 'MOD_GITHUB_SCOPE_DENIED',
            (), 'CommanderTurn', 'allowlisted_public_get'),
        row('session_files', workspace, 'MOD_DOCUMENT_SCOPE_DENIED', ('file_read',), 'AgentDocuments', 'session_workspace'),
        row('pdf_excerpt', bool(renderer), 'MOD_PDF_RENDERER_UNAVAILABLE' if pdf else 'MOD_PDF_PARSER_UNAVAILABLE',
            ('pdf_extract', 'pdf_export'), 'AgentDocuments', 'session_workspace', degraded=pdf),
        row('provider_generation', bool(route) and route != 'core', 'MOD_MODEL_ROUTE_UNSELECTED', (),
            'ExactRequest', route or 'unselected', evidence='PROVIDER_GENERATION_RECEIPT'),
        row('native_chrome', False, OWNER_TOOL_BINDING_UNVERIFIED, (), 'owner_browser', 'protected'),
        row('github_write', False, OWNER_AUTHORITY_MISSING, (), 'selected_publication', 'protected'),
        row('coding_execution', not coding_blockers, next(iter(coding_blockers), None), (),
            'CodingEffects', 'protected'),
    )


def execution_evidence_description(polish=False):
    if polish:
        return ('Deklaracja zdolności opisuje możliwą funkcję. Implementacja i kwalifikacja mówią o gotowości. '
                'Zgoda dotyczy konkretnej operacji. Wysłanie żądania, wykonanie operacji i potwierdzenie wyniku '
                'to oddzielne zdarzenia. Wykonanie wymaga właściwego receiptu, a wynik odpowiedniej obserwacji '
                'lub niezależnego odczytu. Sam hash potwierdza zgodność danych, nie wynik operacji.')
    return ('A declared capability describes a possible function. Implementation and qualification describe readiness. '
            'Authorization applies to a particular operation. Dispatch, execution, and result verification are separate. '
            'Execution requires its own receipt. A verified result requires the matching observation or independent '
            'readback. A hash can check data integrity, but does not prove execution.')


def capability_answer(inventory, *, polish=False):
    states = {item.id: item.readiness for item in inventory}
    provider = next((item.route for item in inventory if item.id == 'web_search'), '')
    if polish:
        opening = ('Mogę automatycznie odczytać publiczną stronę po podaniu dokładnego adresu HTTPS.'
                   if states['public_https'] == 'READY' else
                   'Odczyt publicznych stron HTTPS jest wstrzymany w tym profilu.')
        zenodo = 'Mogę wyszukiwać rekordy w Zenodo.' if states['zenodo_search'] == 'READY' else ''
        github = ('Mogę odczytywać publiczne dane z dopuszczonych repozytoriów GitHub.'
                  if states['github_read'] == 'READY' else 'Odczyty publiczne z GitHub są wstrzymane w tym profilu.')
        return ' '.join(filter(None, ('Jestem agentem AIOA spArkHAT.', opening, zenodo, github,
                      f'Mogę wyszukiwać strony przez {provider}.' if states['web_search'] == 'READY'
                      else 'Wyszukiwarka WWW jest niedostępna.',
                      'Stan chronionych funkcji: Chromium ' + states['native_chrome'] +
                      ', zapis GitHub ' + states['github_write'] + '.')))
    opening = ('I can automatically read a public page when you supply its exact HTTPS URL.'
               if states['public_https'] == 'READY' else 'Public HTTPS page reading is held for this profile.')
    zenodo = 'I can search public Zenodo records.' if states['zenodo_search'] == 'READY' else ''
    github = ('I can read public data from allowlisted GitHub repositories.' if states['github_read'] == 'READY'
              else 'Public GitHub reads are held for this profile.')
    return ' '.join(filter(None, ('I am the AIOA spArkHAT agent.', opening, zenodo, github,
                  f'I can search the web with {provider}.' if states['web_search'] == 'READY'
                  else 'General web search is unavailable.',
                  'Protected capabilities: Chromium ' + states['native_chrome'] + ', GitHub write ' +
                  states['github_write'] + '.')))


@dataclass(frozen=True, slots=True)
class PublicReadTool:
    name: str
    adapter: str
    argument: str
    max_bytes: int
    description: str
    scope: str
    effect: str = 'PUBLIC_READ'

    def definition(self):
        return {'type': 'function', 'function': {
            'name': spark.transport_name(self.name) or self.name, 'description': self.description,
            'parameters': {'type': 'object', 'additionalProperties': False,
                           'properties': {self.argument: {'type': 'string', 'maxLength': self.max_bytes}},
                           'required': [self.argument]},
        }}


def public_read_tools(*, search, https, spark_document=False):
    """The owner-scoped AUTO registry. Other lanes retain their own grants."""
    tools = [
        PublicReadTool('zenodo_search', 'public_web.search_zenodo', 'query', 200,
                       'Find candidate research records in Zenodo. A hit is not a verified record.',
                       'https://zenodo.org/api/records'),
    ]
    if search is not None:
        tools.append(PublicReadTool(
            'web_search', 'public_web.search_pages', 'query', 200,
            f'Search the public web with {search.name}. Return candidates, without reading them.',
            'https://' + search.host))
    if https:
        tools.append(PublicReadTool(
            'web_fetch', 'PublicNavigationBroker.read / Zenodo record', 'url', 1024,
            'Read one exact public HTTPS page or Zenodo record from the user or a current candidate. '
            'Use the read to verify its identity and relevance.',
            'owner URLs and validated candidates in this turn'))
    if spark_document:
        tools.append(PublicReadTool(
            spark.READ, 'PublicNavigationBroker.render', 'url', 1024,
            'Read one exact owner-supplied public HTTPS document using an isolated Spark renderer.',
            'owner URLs in this turn'))
    return {spark.transport_name(tool.name) or tool.name: tool for tool in tools}


DISCOVER = 'discover_public_tools'


def discovery_schema():
    return {'type': 'function', 'function': {
        'name': DISCOVER,
        'description': 'Read public capability descriptions or request exact schemas. Does not grant execution.',
        'parameters': {'type': 'object', 'additionalProperties': False, 'properties': {
            'query': {'type': 'string', 'maxLength': 160},
            'names': {'type': 'array', 'maxItems': 3, 'items': {'type': 'string', 'maxLength': 64}},
        }},
    }}


def discover_public_tools(tools, fields):
    """Project this turn's existing registry. Never read or mutate grants."""
    from providers.exact import ExactCallError

    query, names = fields.get('query', ''), fields.get('names', [])
    if (set(fields) - {'query', 'names'} or type(query) is not str or len(query.encode()) > 160
            or type(names) is not list or len(names) > 3
            or any(type(name) is not str or len(name) > 64 for name in names)):
        raise ExactCallError('DISCOVERY_ARGUMENTS_INVALID')
    if set(names) - tools.keys():
        raise ExactCallError('DISCOVERY_SCHEMA_UNAVAILABLE')
    terms = set(query.casefold().replace('_', ' ').split())
    ranked = sorted(tools.items(), key=lambda item: (
        -len(terms & set((item[0].replace('_', ' ') + ' ' + item[1].description).casefold().split())), item[0]))
    return {'catalog': [{'name': name, 'description': tool.description} for name, tool in ranked[:3]],
            'schemas': [tools[name].definition() for name in dict.fromkeys(names)],
            'authority': 'NONE', 'external_effect': False}
