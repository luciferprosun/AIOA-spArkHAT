"""Bound the skills inferred from the owner's turn. This module grants no tools."""

from dataclasses import dataclass
from enum import StrEnum
import re
import unicodedata

from runtime.mission.modular_pdf import requested


class Skill(StrEnum):
    CHAT = 'conversation'
    WEB = 'public_read'
    PDF = 'pdf_report'
    FILES = 'session_files'
    CONNECTOR = 'scoped_tool'
    CODING = 'coding_draft'
    MISSION = 'mission'


OUTPUT_TOKENS = {
    Skill.CHAT: 2048,
    Skill.CODING: 4096,
    **dict.fromkeys((Skill.WEB, Skill.PDF, Skill.FILES, Skill.CONNECTOR, Skill.MISSION), 3072),
}

HTTPS = re.compile(r'https://[^\s<>"\x27`„”’]+', re.IGNORECASE)
ACTION = re.compile(r'^(?:(?:please|prosz[eę])[ ,]+)?(?:(?:can|cn|could|would) you |(?:czy )?mo[zż]esz )?', re.I)
DISCUSSION = re.compile(r'^(?:what|why|how|explain|describe|compare|co|czym|jak|dlaczego|wyjaśnij|opisz|porównaj)\b', re.I)
_SALUTATION = re.compile(r'^(?:hello|hi|hey|cze[sś][cć]|hej|dzie[nń] dobry)(?:[\s,!]+(?=\S))', re.I)
PROMPT_BYTES = 4096


def prompt_within_budget(text, maximum=PROMPT_BYTES):
    if type(text) is not str or len(text) > maximum or not text.strip():
        return False
    try:
        return len(text.encode('utf-8')) <= maximum
    except UnicodeEncodeError:
        return False


@dataclass(frozen=True, slots=True)
class IntentFrame:
    raw_text: str
    action: str
    shell: str
    targets: tuple[tuple[str, int, int], ...]

    @classmethod
    def parse(cls, text):
        prose = _SALUTATION.sub('', text.strip(), count=1)
        action = ACTION.sub('', prose, count=1)
        patterns = (('https', HTTPS), ('doi', _DOI), ('repository', REPO_NAME),
                    ('branch', REPO_BRANCH), ('path', REPO_FILE))
        targets = tuple((kind, match.start(), match.end()) for kind, pattern in patterns
                        for match in pattern.finditer(text)) + tuple(
                            ('quoted', start, end) for start, end in _quoted_spans(text))
        return cls(text, action, linguistic(HTTPS.sub('', action)), targets)


def linguistic(text):
    """Normalize only text used to recognize intent, never a request target."""
    folded = unicodedata.normalize('NFKD', text.casefold().replace('ł', 'l'))
    return ''.join(char for char in folded if not unicodedata.combining(char))


_NEGATION = re.compile(r"^(?:nie\b|(?:i\s+)?(?:do not|don['’]t|never|cannot|can['’]t)\b)")
_DISCUSSION = re.compile(linguistic(DISCUSSION.pattern))
_CAPABILITY_PL = re.compile(
    r'(?:(?:czy )?mozesz (?:(?:otwierac|otworzyc|czytac) (?:publiczne )?(?:linki|strony(?: internetowe)?)|'
    r'korzystac z internetu|(?:przeszukiwac|przegladac) (?:internet|siec))|'
    r'czy jestes agentem aioa|jaki masz dostep do githuba?)[?!.]*')
_CAPABILITY_EN = re.compile(
    r'(?:(?:can|could) you (?:open (?:public )?links|read (?:web )?pages|'
    r'(?:access|browse|search|use) (?:the )?(?:internet|web))|'
    r'are you (?:an? )?aioa agent|what access do you have to github)[?!.]*')
_LINK_CONTENT = re.compile(
    r'(?:co (?:tam jest|(?:jest|znajduje sie) pod tym linkiem|zawiera ta strona)|'
    r'what (?:is on this page|is behind this link|does this page (?:say|contain)))')
_LINK_JOIN = re.compile(r'[\s?.,:!]+(?:or|and|albo|lub|i)\b')


def capability_question_language(prompt):
    normalized = linguistic(_SALUTATION.sub('', prompt.strip(), count=1))
    if _CAPABILITY_PL.fullmatch(normalized):
        return 'pl'
    if _CAPABILITY_EN.fullmatch(normalized):
        return 'en'
    return None


def asks_about_link(prompt):
    """Recognize a bare content question paired with a current-turn link."""
    urls = public_urls(prompt)
    if not urls:
        return False
    prose = ' '.join(linguistic(HTTPS.sub(' ', _SALUTATION.sub('', prompt.strip(), count=1))).split())
    if len(urls) > 1:
        prose = _LINK_JOIN.sub(' ', prose)
    return bool(_LINK_CONTENT.fullmatch(prose.strip(' .?!:;()<>[]')))


def conversation_only(prompt):
    frame = IntentFrame.parse(prompt)
    return (frame.action.startswith(('"', "'", '`', '„', '“')) or bool(_NEGATION.match(frame.shell))
            or bool(_DISCUSSION.match(frame.shell) and not asks_about_link(prompt)))


# A direct request to search/find something is an external read-only task,
# never plain conversation: in chat the model has no tools and can only
# promise a search it never runs. Discussion ("how do I find..."), negation
# and quoted text stay conversation (see conversation_only).
_SEARCH_REQUEST = re.compile(
    r'^(?:find|search(?:\s+for)?|look\s+up|locate|znajdz|znalezc|szukaj|wyszukaj|poszukaj|'
    r'odszukaj)\b\s*\S')
_SEARCH_FOLLOWUP = re.compile(
    r'^(?:(?:did|have)\s+you\s+(?:find|found|search)|you\s+find\b|'
    r'(?:czy\s+)?(?:znalazles|znalazlas|udalo\s+ci\s+sie\s+znalezc)\b)')


def requests_search(prompt):
    """Owner asks to search/find, or asks whether the search found it."""
    if conversation_only(prompt):
        return False
    shell = IntentFrame.parse(prompt).shell
    return bool(_SEARCH_REQUEST.match(shell) or _SEARCH_FOLLOWUP.match(shell))


# A reply that declares an external action ("I will search... please wait")
# is only honest when a tool receipt from this turn backs it. Without one
# the model is promising work no operation is doing.
_PROMISED_ACTION = re.compile(
    r"\b(?:i\s*(?:will|'ll|am\s+going\s+to)\s+(?:now\s+)?"
    r'(?:search|look|find|check|fetch|browse|open|read)\b'
    r'|let\s+me\s+(?:\w+\s+){0,3}?(?:search|look|find|check|fetch|browse)\b'
    r'|(?:perform|conduct|do|run)\s+(?:a\s+)?(?:quick\s+)?search\b'
    r"|i(?:'m|\s+am)\s+(?:now\s+)?(?:searching|looking|checking|fetching)\b"
    r'|(?:please\s+)?(?:wait|hold\s+on)\b[^.!?]{0,60}\b(?:search|look|find|check)\b'
    r'|(?:search|look|find|check)\b[^.!?]{0,60}\b(?:please\s+)?(?:wait|hold\s+on)\b'
    r'|(?:zaraz|juz|teraz)\s+(?:wyszukam|znajde|sprawdze|poszukam|szukam)\b'
    r'|(?:wyszukam|znajde|poszukam)\b[^.!?]{0,60}\bpoczekaj\b'
    r'|poczekaj\b[^.!?]{0,60}\b(?:wyszukam|znajde|sprawdze|szukam)\b)', re.I)


def promises_action(reply):
    return type(reply) is str and bool(_PROMISED_ACTION.search(linguistic(reply)))


def guard_unexecuted_promise(reply, *, tool_evidence, prompt=''):
    """Block a promised action with no tool receipt; return (reply, blocked).

    With real tool evidence from this turn the reply passes unchanged.
    Without it the owner gets an honest status instead of "please wait"
    for an operation that is not running.
    """
    if tool_evidence or not promises_action(reply):
        return reply, False
    polish = bool(re.search(r'[ąćęłńóśźż]|\b(?:znajdź|szukaj|wyszukaj|repozytorium|proszę)\b',
                            prompt or '', re.I))
    if polish:
        return ('Nie wykonałem tego wyszukiwania — w tej turze nie wywołałem '
                'żadnego narzędzia i nie mam receiptu. Nic się w tle nie dzieje. '
                'Poproś wprost o wyszukanie, a uruchomię narzędzie read-only '
                'albo powiem uczciwie, że jest HELD.'), True
    return ('I did not run that search — no tool was called in this turn and '
            'there is no receipt. Nothing is running in the background. '
            'Ask me directly to search and I will run the read-only tool, '
            'or say honestly that it is HELD.'), True


WEB = re.compile(
    r'\b(?:search|research|look up|verify online|check online|find (?:public |current )?sources|'
    r'public https|fresh (?:public|page)|on (?:the web|wikipedia)|wyszukaj|poszukaj|'
    r'zweryfikuj (?:online|w internecie)|sprawdź (?:online|w internecie)|znajdź źródła|w wikipedii)\b', re.I)
SEARCH = re.compile(r'\b(?:search|look up|find (?:public |current )?sources|wyszukaj|poszukaj|znajdź źródła)\b', re.I)
_ZENODO = re.compile(r'\bzenodo(?:\.org)?\b', re.I)
_SEARCH_ACTION = re.compile(r'^(?:search|look up|find|wyszukaj|poszukaj|szukaj|znajd[zź]|znale[zź][cć]|(?:po|wy)?szuka[cć])\b', re.I)
_ZENODO_SCOPE = re.compile(r'\b(?:(?:on|in|at|na|w)\s+)?zenodo(?:\.org)?\b', re.I)
_SEARCH_FILLER = re.compile(
    r'^(?:(?:for|an?|the|my\s+research|my|moje|moj[aą])(?:\s+|$))*'
    r'(?:(?:articles?|papers?|records?|works?|artyku[lł]\w*|publikacj\w*|'
    r'prac[ęeay])(?:\s+|$))?')
_CLAUSE_JOIN = r'(?:and(?: then)?|then|also|or|i|oraz|lub|albo|a tak[zż]e|nast[eę]pnie|potem)\s+'
_REPORT_TAIL_SPLIT = re.compile(rf'[.!?,;]\s+|(?<!\S)(?={_CLAUSE_JOIN})', re.I)
# Closed vocabulary for read-only reporting instructions that may accompany a
# Zenodo search ("... and provide the DOI and direct link"). Anything outside
# this vocabulary keeps the request at NEEDS_SCOPE; protected effects such as
# downloads or publication are never admitted through this tail.
_REPORT_COMPOSE = (
    r'(?:(?:write|prepare|create|make|draft) (?:a )?(?:(?:short|concise) )?report|'
    r'(?:przygotuj|napisz) (?:krotki )?raport)')
_REPORT_VERB = (
    r'(?:provide|give|show|list|report|return|include|search|read|check|verify|review|'
    r'summari[sz]e|tell|send me|podaj|poka[zż]|wypisz|wymie[nń]|zwr[oó][cć]|do[lł][aą]cz|'
    r'przeczytaj|sprawd[zź]|zweryfikuj|podsumuj|stre[sś][cć]|przeszukaj|przegl[aą]daj|'
    r'szukaj|wy[sś]lij mi|analy[sz]e|przeanalizuj|'
    r'(?:write|prepare|create|make|draft) (?:a )?(?:(?:short|concise) )?report|'
    r'(?:przygotuj|napisz) (?:kr[oó]tki )?raport)')
_REPORT_TAIL_START = re.compile(rf'^{_REPORT_VERB}\b', re.I)
_OBSERVED_SOURCES_ONLY = re.compile(r'\s+based only on the sources you actually read[.!?]*$', re.I)
_SOURCE_READ = re.compile(
    r'\b(?:read|review|summari[sz]e|analy[sz]e|przeczytaj|podsumuj|stresc|przeanalizuj|'
    r'(?:verify|check) (?:the )?(?:original )?(?:sources?|pages?|records?)|'
    r'(?:sprawdz|zweryfikuj) (?:oryginalne )?(?:zrodla?|strony?)|'
    rf'{_REPORT_COMPOSE}|a (?:short |concise )?report|(?:krotki )?raport)\b')
_METADATA_FIELDS = {
    'authors': re.compile(r'\b(?:authors?|autorzy|autorow)\b'),
    'publication_date': re.compile(r'\b(?:date|data|date publikacji)\b'),
    'abstract': re.compile(r'\b(?:abstract|abstrakt)\b'),
}
_REPORT_WORDS = frozenset(
    'provide give show list report return include search read check verify review summarize '
    'summarise tell send podaj pokaz wypisz wymien zwroc dolacz przeczytaj sprawdz zweryfikuj '
    'podsumuj stresc przeszukaj przegladaj szukaj wyslij '
    'title version doi direct link url source sources original author authors date publication '
    'abstract summary internet web online record records result results page pages paper papers findings about '
    'tytul wersje wersja zrodla zrodlo zrodel oryginalne strone strony wyniki wynikach podstawie abstrakt '
    'autorow autorzy data publikacji streszczenie podsumowanie bezposredni sieci siec '
    'and i oraz a takze then nastepnie potem also please prosze the its it them me mi je ich '
    'analyze analyse przeanalizuj short concise report krotki raport '
    'tego tej ten ta to of for with all wszystkie na w z ze do'.split())
_PROTECTED_TAIL = re.compile(
    r'\b(?:download|publish|push|merge|delete|deploy|upload|commit|email|install|execute|'
    r'pobierz|opublikuj|wypchnij|usun|wgraj|zainstaluj|uruchom|zapisz|zmien|wdroz|zatwierdz)\b'
    r'|\bsend\b(?!\s+me\b)|\bwyslij\b(?!\s+mi\b)')


def _readonly_tail(text):
    """True only when every word is bounded read-only reporting vocabulary."""
    if not _REPORT_TAIL_START.match(text):
        return False
    folded = linguistic(_OBSERVED_SOURCES_ONLY.sub('', text))
    if _PROTECTED_TAIL.search(folded):
        return False
    folded = re.sub(rf'\b{_REPORT_COMPOSE}\b', 'report', folded)
    return all(word in _REPORT_WORDS for word in re.findall(r'\w+', folded))


def _zenodo_subject(text, tails, *, follows_subject=False):
    """Keep one subject and validate any separate instruction."""
    masked = _mask_quoted(text, zenodo=True, preserve_offsets=True)
    match = _REPORT_TAIL_SPLIT.search(masked)
    if follows_subject and _REPORT_TAIL_START.match(text):
        if not _readonly_tail(text):
            return None
        tails.append(text)
        return ''
    if not match:
        return text.strip(' ?.!,;')
    head, tail = text[:match.start()].strip(' ?.!,;'), text[match.end():]
    # "or" and its Polish equivalents introduce alternatives, not reports.
    tail = re.sub(rf'^(?!(?:or|lub|albo)\b){_CLAUSE_JOIN}', '', tail, count=1, flags=re.I)
    if not _readonly_tail(tail):
        return None
    tails.append(tail)
    return head


def searches_zenodo(prompt):
    action = IntentFrame.parse(prompt).action
    prose = _mask_quoted(HTTPS.sub(' ', action), zenodo=True)
    return bool(_ZENODO.search(prose) and _SEARCH_ACTION.match(prose) and not DISCUSSION.match(prose))


def zenodo_search_query(prompt):
    """Derive one bounded search query from the current owner message."""
    plan = _zenodo_search_plan(prompt)
    return plan[0] if plan else None


def _zenodo_search_plan(prompt):
    action = IntentFrame.parse(prompt).action
    verb = _SEARCH_ACTION.match(action)
    masked = _mask_quoted(action, zenodo=True, preserve_offsets=True)
    scopes = list(_ZENODO_SCOPE.finditer(masked))
    if not verb or len(scopes) != 1 or not action.isprintable() or HTTPS.search(action):
        return None
    scope, = scopes
    before = action[verb.end():scope.start()].strip(' ?.!,')
    after = action[scope.end():].strip()
    if re.fullmatch(r'(?:co[sś]\s+)?(?:w internecie|online)|co[sś]', before, re.I):
        before = ''
        after = after.lstrip('? ')
    tails = []
    before = _zenodo_subject(before, tails)
    if before == '':
        after = after.removeprefix(',').lstrip()
    after = _zenodo_subject(after, tails, follows_subject=bool(before))
    if before is None or after is None or (before and after):
        return None
    query = _SEARCH_FILLER.sub('', before or after)
    first_quote = next(_quoted_spans(query, zenodo=True), None)
    quoted = first_quote == (0, len(query))
    if (not query or len(query.encode()) > 200 or not any(char.isalnum() for char in query)
            or not quoted and (
                first_quote
                or re.search(r'[;?"`„“”‘]|^(?:co[sś]|something|anything|papers?|records?|'
                          r'articles?|works?|research|artyku[lł]|publikacj[aeę])$', query, re.I)
                or _PROTECTED_TAIL.search(linguistic(query)))):
        return None
    reporting = linguistic(' '.join(tails))
    fields = tuple(field for field, matcher in _METADATA_FIELDS.items() if matcher.search(reporting))
    return query, bool(_SOURCE_READ.search(reporting)), fields


ZENODO_PLAN_SCHEMA = {
    'type': 'object',
    'properties': {
        'decision': {'type': 'string', 'enum': ['PUBLIC_SEARCH', 'NEEDS_SCOPE', 'CHAT']},
        'message': {'type': 'string', 'enum': ['current', 'previous']},
        'start': {'type': 'integer', 'minimum': 0, 'maximum': PROMPT_BYTES},
        'end': {'type': 'integer', 'minimum': 0, 'maximum': PROMPT_BYTES},
        'read_sources': {'type': 'boolean'},
        'metadata': {'type': 'array', 'maxItems': len(_METADATA_FIELDS),
                     'items': {'type': 'string', 'enum': list(_METADATA_FIELDS)}},
    },
    'required': ['decision', 'message', 'start', 'end', 'read_sources', 'metadata'],
    'additionalProperties': False,
}


def permits_public_planning(prompt):
    """Keep ambiguous effects out of the model's read-only planning lane."""
    if not prompt_within_budget(prompt) or public_urls(prompt) or requested(prompt):
        return False
    masked = linguistic(_mask_quoted(prompt, zenodo=True))
    return not (_PROTECTED_TAIL.search(masked) or GITHUB_EFFECT.search(masked) or EFFECT.match(masked))


def zenodo_planner_candidate(prompt):
    if not permits_public_planning(prompt) or conversation_only(prompt):
        return False
    masking = _mask_quoted(prompt, zenodo=True)
    return sum(1 for _ in _ZENODO_SCOPE.finditer(masking)) == 1


def names_spark_browser(prompt):
    """Match the named transport outside quoted content and URL text."""
    prose = _mask_quoted(HTTPS.sub(' ', prompt), zenodo=True)
    return bool(re.search(r'\bspark\s+browser\b', prose, re.I))


def requests_spark_browser(prompt):
    prose = HTTPS.sub(' ', IntentFrame.parse(prompt).action)
    return (names_spark_browser(prose) and not conversation_only(prompt)
            and bool(public_urls(prompt) or WEB.search(prose) or _READ_ACTION.match(linguistic(prose))))


def admit_zenodo_proposal(proposal, current, previous=None):
    """Bind the plan to a verbatim, bounded owner subject; the index is fixed by Core."""
    if type(proposal) is not dict or set(proposal) != set(ZENODO_PLAN_SCHEMA['required']):
        return None
    decision, message, start, end = (proposal[key] for key in ('decision', 'message', 'start', 'end'))
    read, metadata = proposal['read_sources'], proposal['metadata']
    if (type(read) is not bool or type(metadata) is not list
            or len(metadata) > len(_METADATA_FIELDS)
            or any(type(field) is not str or field not in _METADATA_FIELDS for field in metadata)
            or len(set(metadata)) != len(metadata)
            or type(start) is not int or type(end) is not int or message not in ('current', 'previous')):
        return None
    if decision in ('NEEDS_SCOPE', 'CHAT'):
        return (decision, None, False, ()) if (message, start, end, read, metadata) == (
            'current', 0, 0, False, []) else None
    text = current if message == 'current' else previous
    if (decision != 'PUBLIC_SEARCH' or text is None or not 0 <= start < end <= len(text)
            or not permits_public_planning(text)):
        return None
    subject = text[start:end]
    if (subject != subject.strip() or not subject.isprintable() or len(subject.encode()) > 200
            or not any(char.isalnum() for char in subject)
            or _ZENODO_SCOPE.search(_mask_quoted(subject, zenodo=True))
            or _PROTECTED_TAIL.search(linguistic(_mask_quoted(subject, zenodo=True)))):
        return None
    return decision, subject, read, tuple(metadata)

_READ_VERBS = ('read|fetch|open|visit|summari[sz]e|check|review|verify|use|przeczytaj|otwórz|'
               'odczytaj|streść|sprawdź|podsumuj|zbadaj|użyj')
READ = re.compile(rf'^(?:{_READ_VERBS})\b', re.I)
_READ_ACTION = re.compile(rf'^(?:{linguistic(_READ_VERBS)}|otworzyc|przeczytac|odczytac|sprawdzic|odwiedz|odwiedzic)\b')
FOLLOW_UP = re.compile(r'\b(?:same (?:page|link|source)|that (?:page|link|source)|'
                       r'(?:tę|tą|tej|tej samej) stron\w*|ten sam link|z tego źródła)\b', re.I)
MISSION = re.compile(
    r'^(?:(?:run|start|plan and execute|carry out)\b.{0,50}\b(?:mission|multi-step|multi-stage)|'
    r'(?:mission|multi-step mission)\s*:|(?:uruchom|wykonaj|rozpocznij)\b.{0,55}\b(?:misj\w*|wieloetapow\w*))', re.I)
STAGES = re.compile(r'\b(?:first\b.{0,500}\bthen\b.{0,500}\b(?:finally|after that)|'
                    r'najpierw\b.{0,500}\bpotem\b.{0,500}\b(?:na koniec|następnie))\b', re.I | re.S)
DRAFT = re.compile(
    r'^(?:draft|build|create|write|implement|modify|update|change|edit|revise|fix|add|patch|'
    r'napisz|utwórz|zbuduj|zaimplementuj|zmień|popraw|dodaj|przygotuj|zaktualizuj)\b', re.I)
CODE = re.compile(r'\b(?:python|project|script|module|repository|repozytori\w*|repo|skrypt|plik\w*)\b|\.py\b', re.I)
PYTHON = re.compile(r'\bpython\b|\.py\b', re.I)
APPLICATION = re.compile(r'\b(?:app|application|program|aplikacj\w*)\b', re.I)
BUILD = re.compile(r'^(?:build|create|write|implement|napisz|utwórz|zbuduj|zaimplementuj)\b', re.I)
TEST = re.compile(r'\b(?:and\s+(?:then\s+)?(?:run|test|verify)|then\s+(?:run|test)|run\s+(?:its\s+|the\s+)?tests?|'
                  r'(?:i|potem|następnie)\s+(?:uruchom|przetestuj|sprawdź))\b', re.I)
REVISE = re.compile(r'\b(?:previous|existing|the draft|the script|the file|that code|'
                    r'istniejąc\w*|poprzedni\w*|ten skrypt|ten plik)\b', re.I)
REPO = re.compile(r'\b(?:repository|repozytori\w*|repo|github)\b', re.I)
REPO_NAME = re.compile(r'(?<![\w/.-])([\w.-]+/[\w.-]+)(?![\w/.-])', re.ASCII)
REPO_URL = re.compile(r'https://github\.com/([\w.-]+/[\w.-]+)(?=[/\s?#),.`]|$)', re.I | re.ASCII)
REPO_FILE = re.compile(r'(?:`([^\x60\n]+)`|(?<![\w/.-])([\w./-]+\.(?:py|md|txt|js|json|yaml|toml|css|html))\b)', re.I)
BARE_README = re.compile(r'(?<![\w/.-])README(?![\w/.-])', re.I)
EXPLICIT_REPO_FILE = re.compile(r'\b(?:file|plik)\w*\s+`([^`\n]+)`', re.I)
REPO_BRANCH = re.compile(r'\b(?:branch|gałąź|gałęzi)\s+`?([\w./-]+)`?', re.I)
_DOI = re.compile(r'\b10\.[0-9]{4,9}/[^\s<>"`]+', re.I)
# The 64-character fence info limit is local intent policy.
_FENCE_OPEN = re.compile(r'```[^\n`]{0,64}\n')
_QUOTE_END = {'„': '”', '“': '”', '"': '"', '`': '`'}
_ZENODO_QUOTE_END = {**_QUOTE_END, '‘': '’', "'": "'"}
_CLOSING_QUOTES = frozenset(_ZENODO_QUOTE_END.values())


def _word_at(text, index):
    return 0 <= index < len(text) and (text[index].isalnum() or text[index] == '_')


def _quoted_spans(text, *, zenodo=False):
    """Find the same leftmost complete spans without rescanning unmatched tails."""
    closers = _ZENODO_QUOTE_END if zenodo else _QUOTE_END
    upcoming = {}
    ends = [0] * len(text)
    next_fence = line_fence = next_line = len(text)
    for index in range(len(text) - 1, -1, -1):
        char = text[index]
        if char == '\n':
            next_line, line_fence = index, next_fence
        if char == '`' and text.startswith('```', index):
            next_fence = index
            if line_fence < len(text) and _FENCE_OPEN.match(text, index):
                ends[index] = line_fence + 3
        if not ends[index] and char in closers:
            end = upcoming.get(closers[char], len(text))
            if (index + 1 < end < len(text) and (char != '`' or end < next_line)
                    and (char != "'" or not (_word_at(text, index - 1) or _word_at(text, end + 1)))):
                ends[index] = end + 1
        if char in _CLOSING_QUOTES:
            upcoming[char] = index
    previous_end = 0
    for start, end in enumerate(ends):
        if end and start >= previous_end:
            yield start, end
            previous_end = end


def _mask_quoted(text, *, zenodo=False, preserve_offsets=False):
    parts = []
    last = 0
    for start, end in _quoted_spans(text, zenodo=zenodo):
        parts.extend((text[last:start], '_' * (end - start) if preserve_offsets else ' '))
        last = end
    return ''.join((*parts, text[last:])) if parts else text


_READ_PROPOSAL = re.compile(r'(?:take a (?:look|peek) at|have a look at|zerknij na|rzuc okiem na)[\s?.:!<>]*')
INTENT_PLAN_SCHEMA = {
    'name': 'aioa_intent_plan', 'strict': True, 'schema': {
        'type': 'object', 'additionalProperties': False,
        'properties': {
            'intent': {'type': 'string', 'enum': ['PUBLIC_READ', 'NEEDS_SCOPE']},
            'start': {'type': 'integer'}, 'end': {'type': 'integer'},
        },
        'required': ['intent', 'start', 'end'],
    },
}


def admits_read_proposal(prompt, proposal, exact_url):
    """Compare coordinates to the owner span and the already admitted scope."""
    frame = IntentFrame.parse(prompt)
    if (type(proposal) is not dict or set(proposal) != {'intent', 'start', 'end'}
            or proposal['intent'] != 'PUBLIC_READ' or not _READ_PROPOSAL.fullmatch(frame.shell)
            or type(proposal['start']) is not int or type(proposal['end']) is not int):
        return False
    return any(kind == 'https' and (start, end) == (proposal['start'], proposal['end'])
               and prompt[start:end] == exact_url for kind, start, end in frame.targets)
INTEGRATION_BRANCH = 'integration/one-aioa-core-muse-mobile-20261101'
GITHUB_READ = re.compile(r'^(?:list|show|poka[zż]|wymie[nń])\b', re.I)
GITHUB_READ_KINDS = {
    'github_diff': r'\bdiff\b',
    'github_commits': r'\b(?:commits?|histori[aeę]|history)\b',
    'github_branches': r'\b(?:branches|ga[lł][eę]zie)\b',
    'github_issues': r'\b(?:issues?|tickets?|zg[lł]oszenia)\b',
    'github_pull_requests': r'\b(?:pull requests?|PR)\b',
    'github_codeql': r'\bcodeql\b',
    'github_directory': r'\b(?:directory|folder|katalog)\b',
    'github_ci': r'\b(?:ci|actions|workflows?|pipeline)\b',
}
GITHUB_EFFECT = re.compile(
    r'\b(?:then|and|also|i|oraz|potem)\s+(?:publish|push|merge|delete|deploy|run|execute|write|update|'
    r'commit|opublikuj|wdro[zż]|usu[nń]|uruchom|zapisz|zmie[nń])\b', re.I)
EXACT_REPLACEMENT = re.compile(
    r'(?P<target>(?:prepare|propose|przygotuj|zaproponuj) (?:a )?(?:patch|poprawk[ęe])[^\r\n]{1,300})\n'
    r'(?:replace|zamie[nń]) `(?P<before>[^`\r\n]{1,240})` (?:with|na) `(?P<after>[^`\r\n]{0,240})`[.!]?',
    re.I,
)
CONNECTOR = re.compile(r'\b(?:browser lab|mcp)\b', re.I)
EFFECT = re.compile(
    r'^(?:(?:send(?!\s+me\b)|publish|push|merge|delete|deploy|install|execute|commit|wyślij|opublikuj|'
    r'wdroż|usuń|zainstaluj|zatwierdź|wypchnij)\b|run\s+(?:python|tests|pytest|the script|this code)\b)', re.I)


@dataclass(frozen=True)
class Intent:
    skill: Skill
    issue: str | None = None
    source: str | None = None
    github: tuple[str, str, str] | None = None
    python_execution: bool = False
    zenodo_query: str | None = None
    zenodo_read: bool = False
    zenodo_metadata: tuple[str, ...] = ()
    github_tools: tuple[str, ...] = ()
    github_replacement: tuple[str, str] | None = None
    capability_question: bool = False
    exact_read: str | None = None
    plan_read: bool = False
    native_auto: bool = False


def public_urls(text):
    urls = set()
    for match in HTTPS.finditer(text):
        url = match[0]
        # A query may contain terminal punctuation. Remove a surrounding
        # prose delimiter only when its matching opening delimiter is present.
        preceding = text[match.start() - 1:match.start()]
        closing = {'(': ')', '[': ']'}.get(preceding)
        if closing:
            end = url.rstrip('.,;!')
            if end.endswith(closing) and end.count(closing) > end.count(preceding):
                url = end[:-1]
        if '?' not in url and preceding not in ('<', '"', "'", '`'):
            url = url.rstrip('.,;!')
        urls.add(url)
    return urls


def public_download_scope(prompt):
    """Only this current-turn command grants a source and workspace filename."""
    action = ACTION.sub('', prompt.strip(), count=1)
    match = re.fullmatch(r'(?:download|pobierz) (https://[^\s]+) (?:as|jako) ([^\s]+)', action, re.I)
    return match.groups() if match else None


def zenodo_download_request(prompt, *, followup_only=False):
    """Recognize the owner's instruction to download a specific or just-observed record."""
    action = ACTION.sub('', prompt.strip(), count=1)
    target = r'https://zenodo\.org/records/[1-9][0-9]{0,18}'
    work = (r'(?:tę (?:publiczną )?(?:pracę|publikację)|wybraną (?:publiczną )?pracę|'
            r'(?:this|the selected) (?:public )?(?:paper|record))')
    match = re.fullmatch(
        rf'(?:download|pobierz) (?:(?P<url>{target})|{work}(?: (?:from|z) (?P<reference>{target}))?)'
        r'(?: (?:file|plik) `(?P<file>[\w.-]{1,80}\.pdf)`)?'
        r'(?P<summary> (?:and (?:make a PDF summary|summarize (?:it )?as (?:a )?PDF)|'
        r'i (?:zrób streszczenie PDF|(?:streść|podsumuj)(?: ją)? jako PDF)))?[.!?]?',
        action, re.IGNORECASE,
    )
    if match and not (followup_only and match['url']):
        return match['url'] or match['reference'], match['file'], bool(match['summary'])
    return None


def verified_pdf_request(prompt):
    """Select an existing receipt by its exact session-scoped operation ID."""
    action = ACTION.sub('', prompt.strip(), count=1)
    match = re.fullmatch(
        r'(analyze|analyse|export|przeanalizuj|wyeksportuj) (?:verified|zweryfikowany) PDF '
        r'([a-f0-9]{32})[.!?]?', action, re.I,
    )
    if match:
        return match[2].lower(), match[1].lower() in ('export', 'wyeksportuj')
    return None


def repository_targets(prompt):
    """Extract explicit names, branches and paths without selecting a grant."""
    body = HTTPS.sub('', prompt)
    branches = set(REPO_BRANCH.findall(body))
    body = REPO_BRANCH.sub('', body)
    paths = {first or second for first, second in REPO_FILE.findall(body)}
    paths = {path for path in paths if not REPO_NAME.fullmatch(path) or '.' in path.split('/')[-1]}
    paths.update(EXPLICIT_REPO_FILE.findall(body))
    paths.update(re.findall(r'(?i)\b(?:directory|folder|katalog)\s+`?([\w./-]+)`?', body))
    if not paths and BARE_README.search(body):
        paths.add('README.md')
    names = {name.rstrip('.') for name in REPO_URL.findall(prompt)} | {
        name.rstrip('.') for name in REPO_NAME.findall(body) if name not in paths
    }
    github_paths = re.findall(
        rf'https://github\.com/[^/\s]+/[^/\s]+/blob/({re.escape(INTEGRATION_BRANCH)}|[^/\s]+)/([^\s`<>]+)',
        prompt,
    )
    paths -= names
    paths.update(path.rstrip('.,;)]') for _, path in github_paths)
    branches.update(branch for branch, _ in github_paths)
    branches.update(re.findall(r'https://github\.com/[^/\s]+/[^/\s]+/tree/([^\s`<>]+)', prompt, re.I))
    return names, {branch.rstrip('.,;)]') for branch in branches}, paths


def github_connect_read(prompt):
    """Keep other GitHub intents in the existing explicit tool selector."""
    for url in public_urls(prompt):
        if not re.fullmatch(r'https://github\.com/[\w.-]+/[\w.-]+(?:/blob/[\w.-]+/[\w./-]+)?', url):
            return False
    prose = REPO_BRANCH.sub('', REPO_FILE.sub('', HTTPS.sub('', prompt)))
    return not re.search(r'\b(?:diff|issues?|tickets?|pull requests?|commits?|branches|actions|workflows?|ci|'
                         r'codeql|directory|folder|katalog|history|compare|write|push|publish|merge|delete|edycja|zgłoszenia|porównaj)\b',
                         prose, re.I)


def github_read_operations(prose, paths):
    """Use a closed menu of typed reads for a clear owner request."""
    text = REPO_BRANCH.sub('', REPO_FILE.sub('', prose))
    operations = tuple(name for name, pattern in GITHUB_READ_KINDS.items() if re.search(pattern, text, re.I))
    if paths and not {'github_diff', 'github_directory'}.intersection(operations):
        operations = ('github_source', *operations)
    if len(operations) > 2 or GITHUB_EFFECT.search(text):
        return ()
    return operations or ('github_repository',)


def classify(prompt, *, files=False, connector=False, github_grant=False, recent='', has_draft=False,
             repository_context=None):
    frame = IntentFrame.parse(prompt)
    action = frame.action
    urls = public_urls(action)
    prose = HTTPS.sub('', action)
    matching = frame.shell
    if not urls and capability_question_language(prompt):
        return Intent(Skill.CHAT, capability_question=True)
    if conversation_only(prompt):
        return Intent(Skill.CHAT)
    if asks_about_link(prompt):
        if len(urls) != 1 or files or connector:
            return Intent(Skill.WEB, 'MOD_EXACT_SOURCE_REQUIRED')
        return Intent(Skill.WEB, exact_read=next(iter(urls)))
    if _READ_PROPOSAL.fullmatch(matching) and urls:
        if len(urls) != 1 or files or connector or any(kind == 'quoted' for kind, *_ in frame.targets):
            return Intent(Skill.WEB, 'MOD_EXACT_SOURCE_REQUIRED')
        return Intent(Skill.WEB, exact_read=next(iter(urls)), plan_read=True)
    if EFFECT.match(prose):
        return Intent(Skill.CHAT, 'MOD_UNIFIED_EFFECT_HELD')
    if public_download_scope(prompt) or zenodo_download_request(prompt):
        return Intent(Skill.WEB, 'DOWNLOAD_SCOPE' if files or connector else None)
    if patch := EXACT_REPLACEMENT.fullmatch(action):
        if GITHUB_EFFECT.search(patch['target']):
            return Intent(Skill.CHAT, 'MOD_UNIFIED_EFFECT_HELD')
        names, branches, paths = repository_targets(patch['target'])
        if not names and repository_context:
            names.add(repository_context[0])
        if len(names) != 1 or len(branches) > 1 or len(paths) != 1:
            return Intent(Skill.CONNECTOR, 'MOD_EXACT_REPOSITORY_PATH_REQUIRED')
        name, = names
        ref = repository_context[1] if repository_context and name == repository_context[0] else 'main'
        return Intent(Skill.CONNECTOR, 'MOD_EXPLICIT_TOOL_CONSENT_REQUIRED',
                      github=(name, next(iter(branches), ref), next(iter(paths))),
                      github_tools=('github_source',), github_replacement=(patch['before'], patch['after']))
    drafting = DRAFT.match(prose) and (CODE.search(prose) or has_draft and REVISE.search(prose))
    read = _READ_ACTION.match(matching)
    repo = (REPO.search(prose) or REPO_URL.search(action)
            or GITHUB_READ.match(prose) and REPO_NAME.search(prose) and not urls
            and any(re.search(pattern, prose, re.I) for pattern in GITHUB_READ_KINDS.values())
            or read and not urls and REPO_NAME.search(prose)
            and (BARE_README.search(prose) or REPO_FILE.search(prose))
            or repository_context and (read or GITHUB_READ.match(prose))
            and (BARE_README.search(prose) or REPO_FILE.search(prose)
                                       or any(re.search(pattern, prose, re.I)
                                              for pattern in GITHUB_READ_KINDS.values())))
    target = None
    ambiguous = False
    if repo:
        names, branches, paths = repository_targets(action)
        ambiguous = max(len(names), len(branches), len(paths)) > 1
        if not names and repository_context:
            names.add(repository_context[0])
        if len(names) == 1 and not ambiguous:
            name, = names
            default_branch = (repository_context[1] if repository_context and name == repository_context[0] else 'main')
            target = name, next(iter(branches), default_branch), next(iter(paths), '')
    if drafting and repo:
        return Intent(Skill.CODING, 'MOD_REPOSITORY_EDIT_HELD' if target and target[2]
                      else 'MOD_EXACT_REPOSITORY_PATH_REQUIRED', github=target)
    if searches_zenodo(action) and not (files or connector):
        plan = _zenodo_search_plan(prompt)
        if plan is None:
            return Intent(Skill.WEB, 'ZENODO_QUERY_SELECTION_REQUIRED')
        query, read_sources, fields = plan
        return Intent(Skill.WEB, zenodo_query=query, zenodo_read=read_sources, zenodo_metadata=fields)
    if not DISCUSSION.match(prose) and (MISSION.match(prose) or not drafting and STAGES.search(prose)):
        return Intent(Skill.MISSION)
    if CONNECTOR.search(prose) and not DISCUSSION.match(prose) and not connector:
        return Intent(Skill.CONNECTOR, 'MOD_EXPLICIT_TOOL_CONSENT_REQUIRED')
    github_read = repo and (read or GITHUB_READ.match(prose))
    if github_read:
        if ambiguous or not github_grant and (
                not target or re.search(r'\b(?:file|diff|plik)\w*\b', prose, re.I) and not target[2]):
            return Intent(Skill.CONNECTOR, 'MOD_EXACT_REPOSITORY_PATH_REQUIRED')
        operations = github_read_operations(prose, (target[2],) if target and target[2] else ())
        return Intent(Skill.CONNECTOR, None if github_grant else 'MOD_EXPLICIT_TOOL_CONSENT_REQUIRED',
                      github=target, github_tools=() if github_grant else operations)
    if drafting:
        if files or connector:
            return Intent(Skill.CODING, 'MOD_CODING_SCOPE_CONFLICT')
        if has_draft and REVISE.search(prose) and not REPO_FILE.search(prose):
            return Intent(Skill.CODING, 'MOD_EXACT_DRAFT_PATH_REQUIRED')
        return Intent(Skill.CODING, python_execution=bool(
            PYTHON.search(prose) and (TEST.search(prose) or BUILD.match(prose) and APPLICATION.search(prose))
            and not urls and not requested(prose)))
    if connector:
        return Intent(Skill.CONNECTOR)
    if files:
        return Intent(Skill.FILES)
    same_source = FOLLOW_UP.search(prose)
    if not urls and (same_source or requested(prose)):
        previous = public_urls(recent)
        if len(previous) == 1:
            urls = previous
        elif same_source and not DISCUSSION.match(prose):
            return Intent(Skill.PDF if requested(prose) else Skill.WEB, 'MOD_EXACT_SOURCE_REQUIRED')
    source = next(iter(urls)) if len(urls) == 1 and not public_urls(action) else None
    if requested(prose) and not DISCUSSION.match(prose):
        return Intent(Skill.PDF, source=source)
    if urls and (read or not prose.strip(' .?!()<>')):
        if len(urls) != 1 or GITHUB_EFFECT.search(matching) or re.search(r'\b(?:i nie|and (?:do not|don.t))\b', matching):
            return Intent(Skill.WEB, 'MOD_EXACT_SOURCE_REQUIRED')
        return Intent(Skill.WEB, source=source, exact_read=next(iter(urls)))
    if requests_search(prompt) and not files and not connector:
        # Search/find is a read-only tool task (agent lane, require_read),
        # never tool-less conversation where the model only promises it.
        if GITHUB_EFFECT.search(matching) or _PROTECTED_TAIL.search(matching):
            return Intent(Skill.CHAT, 'MOD_UNIFIED_EFFECT_HELD')
        return Intent(Skill.WEB, source=source)
    if not DISCUSSION.match(prose) and (
            WEB.search(_mask_quoted(prose)) or searches_zenodo(action)
            or _SEARCH_ACTION.match(prose) and re.search(r'\b(?:w internecie|online)\b', prose, re.I)
            or urls and (READ.match(prose) or not prose.strip(' .?!'))):
        return Intent(Skill.WEB, source=source)
    return Intent(Skill.CHAT)
