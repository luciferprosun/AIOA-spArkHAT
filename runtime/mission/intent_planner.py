"""General Intent Planner (LIVE-37, decision D-B).

The model proposes a structured, read-only plan for a compound natural
language request (Polish or English). The planner never authorizes: Core
validates the proposal fail-closed against the verbatim owner message and
the turn grant, and Guardian/PEP still enforces every tool call. Protected
effects (download, publish, commit, push, file writes) are not plan tools;
a request carrying them never enters this lane (see
``modular_intent.permits_public_planning``) and a proposal naming one is
rejected whole.
"""

from dataclasses import dataclass
import re

from runtime.mission.modular_intent import (
    _METADATA_FIELDS, _PROTECTED_TAIL, _SEARCH_ACTION, _ZENODO_SCOPE, _mask_quoted,
    conversation_only, linguistic, permits_public_planning, zenodo_planner_candidate,
)

# Tools a read-only plan may name. ``synthesize`` is the model answering from
# observed evidence, not an external effect. Anything else is rejected.
PLAN_TOOLS = ('zenodo_search', 'web_search', 'web_fetch', 'synthesize')
STEP_PURPOSES = ('search', 'read_record', 'read_page', 'synthesize', 'clarify')
REQUIREMENTS = ('title', 'year', 'doi', 'link', 'authors', 'latest_version',
                'abstract_summary', 'assumptions', 'findings', 'status_if_fail')
DECISIONS = ('PUBLIC_SEARCH', 'CHAT', 'NEEDS_SCOPE', 'PROTECTED_HELD')
MAX_STEPS = 4

GENERAL_PLAN_SCHEMA = {
    'type': 'object',
    'properties': {
        'decision': {'type': 'string', 'enum': list(DECISIONS)},
        'message': {'type': 'string', 'enum': ['current', 'previous']},
        'start': {'type': 'integer', 'minimum': 0, 'maximum': 4096},
        'end': {'type': 'integer', 'minimum': 0, 'maximum': 4096},
        'read_sources': {'type': 'boolean'},
        'metadata': {'type': 'array', 'maxItems': len(_METADATA_FIELDS),
                     'items': {'type': 'string', 'enum': list(_METADATA_FIELDS)}},
        'steps': {'type': 'array', 'maxItems': MAX_STEPS, 'items': {
            'type': 'object', 'additionalProperties': False,
            'properties': {
                'tool': {'type': 'string', 'enum': list(PLAN_TOOLS)},
                'purpose': {'type': 'string', 'enum': list(STEP_PURPOSES)},
            },
            'required': ['tool', 'purpose'],
        }},
        'constraints': {'type': 'object', 'additionalProperties': False, 'properties': {
            'no_files': {'type': 'boolean'},
            'no_github': {'type': 'boolean'},
            'no_download': {'type': 'boolean'},
        }, 'required': ['no_files', 'no_github', 'no_download']},
        'requirements': {'type': 'array', 'maxItems': len(REQUIREMENTS),
                         'items': {'type': 'string', 'enum': list(REQUIREMENTS)}},
        'language': {'type': 'string', 'enum': ['pl', 'en', 'other']},
    },
    'required': ['decision', 'message', 'start', 'end', 'read_sources', 'metadata',
                 'steps', 'constraints', 'requirements', 'language'],
    'additionalProperties': False,
}

# Wire wrapper for OpenRouter/OpenAI structured outputs. The local
# validator keeps using the raw GENERAL_PLAN_SCHEMA above; only the
# provider request carries {name, strict, schema} (LIVE37-R1).
GENERAL_PLAN_RESPONSE_FORMAT = {
    'name': 'aioa_general_intent_plan', 'strict': True,
    'schema': GENERAL_PLAN_SCHEMA,
}

_LEGACY_KEYS = {'decision', 'message', 'start', 'end', 'read_sources', 'metadata'}

# Owner-stated exclusions, derived by Core from the verbatim message. The
# model may add constraints; it can never remove one the owner stated.
_CONSTRAINT_PATTERNS = {
    'no_files': re.compile(
        r'\b(?:bez|nie)\b[^.!?]{0,40}\b(?:plik|zapis|file|sav\w*)|\bno files?\b|'
        r'\bwithout (?:saving|writing|files?)\b|'
        r'\b(?:do not|don[\x27’]t|never) (?:save|write|create)\b[^.!?]{0,40}\bfiles?\b', re.I),
    'no_github': re.compile(
        r'\b(?:bez|nie)\b[^.!?]{0,40}\bgithub|\bno github\b|\bwithout github\b|'
        r'\b(?:do not|don[\x27’]t|never)\b[^.!?]{0,40}\bgithub\b', re.I),
    'no_download': re.compile(
        r'\b(?:bez|nie)\b[^.!?]{0,40}\b(?:pobier|download)|\bno download\w*\b|'
        r'\bwithout downloading\b|\b(?:do not|don[\x27’]t|never) download\b', re.I),
}


def owner_constraints(text):
    """Exclusions the owner stated, as a frozenset of constraint names."""
    if type(text) is not str:
        return frozenset()
    folded = linguistic(text)
    return frozenset(name for name, pattern in _CONSTRAINT_PATTERNS.items()
                     if pattern.search(folded))


@dataclass(frozen=True, slots=True)
class GeneralPlan:
    decision: str
    subject: str | None
    read_sources: bool
    metadata: tuple
    steps: tuple          # tuple[tuple[tool, purpose], ...]
    constraints: frozenset
    requirements: tuple
    language: str
    result_limit: int = 3


# Planner metadata aliases the model commonly emits. doi/title/link are
# answer requirements, not record metadata fields; year is publication_date.
_METADATA_ALIASES = {'year': 'publication_date', 'date': 'publication_date',
                     'doi': None, 'title': None, 'link': None, 'url': None,
                     'latest_version': None, 'version': None}
_SINGLE_RESULT = re.compile(
    r'\b(?:jedn\w+\s+(?:publikacj\w*|prac\w*|rekord\w*|artyku\w*)|'
    r'one\s+(?:publication|paper|record|article|result)|'
    r'single\s+(?:publication|paper|record|article|result))\b', re.I)


def owner_result_limit(text):
    """'jedna publikacja' / 'one publication' caps reads at one record."""
    return 1 if type(text) is str and _SINGLE_RESULT.search(linguistic(text)) else 3


_TOPIC = re.compile(r'(?:about|regarding|concerning|o|na temat)\s+(?:the\s+)?', re.I)
_PUBLICATION = re.compile(
    r'(?:(?:for|a|an|the|one|single|jedn\w*)\s+){0,3}'
    r'(?:publications?|papers?|articles?|records?|works?|publikacj\w+|prac\w+|artykuł\w*|rekord\w*)\s+', re.I)


def _owner_topics(text):
    """Bound explicit topics to whole spans of the first search clause, never later instructions."""
    if not zenodo_planner_candidate(text):
        return ()
    verb = _SEARCH_ACTION.match(text)
    scope = _ZENODO_SCOPE.search(_mask_quoted(text, zenodo=True, preserve_offsets=True))
    if not verb or not scope or scope.start() <= verb.end():
        return ()
    left = text[verb.end():scope.start()].strip()
    right = re.split(r'[.!?](?:\s|$)', text[scope.end():].strip(), maxsplit=1)[0].strip()
    if left and right and (qualifier := _TOPIC.match(right)):
        parts = (left, right[qualifier.end():].strip())
    else:
        clause = left or right
        prefix = _PUBLICATION.match(clause)
        if not prefix or not (topic := _TOPIC.match(clause, prefix.end())):
            return ()
        parts = (clause[topic.end():].strip(),)
    if (len(' '.join(parts).encode()) > 200 or
            any(not re.fullmatch(r'[\w -]+', part) or not any(c.isalnum() for c in part)
                or re.search(r'\b(?:or|lub|albo|then|potem)\b', part, re.I)
                or _PROTECTED_TAIL.search(linguistic(part)) for part in parts)):
        return ()
    return parts


def _bound_subject(text, start, end):
    """Repair imprecise model offsets only with overlapping, unambiguous owner text."""
    subject = text[start:end].strip()
    if not subject or not subject.isprintable() or len(subject.encode()) > 200:
        return None
    parts = _owner_topics(text)
    if parts:
        for part in parts:
            pos = text.find(part)
            if pos < 0 or text.count(part) != 1:
                continue
            overlap = text[max(start, pos):min(end, pos + len(part))]
            if any(char.isalnum() for char in overlap):
                return part
        return None
    if ((start and text[start-1].isalnum() and text[start].isalnum())
            or (end < len(text) and text[end-1].isalnum() and text[end].isalnum())):
        return None
    return subject


def qualified_subject(text, subject):
    """Preserve both verbatim terms when the named index separates subject and topic."""
    parts = _owner_topics(text)
    if subject in parts:
        return ' '.join(parts), parts
    return subject, ()


def general_planner_candidate(prompt):
    """Compound read-only requests reach the planner, not a closed dictionary.

    Today the executable lane is the fixed public Zenodo index plus a
    clarification continuation; the plan itself is general (steps, tools,
    constraints, requirements) so further read-only tools join by grant,
    not by new scenario parsers.
    """
    return zenodo_planner_candidate(prompt)


def _legacy_to_general(proposal):
    if type(proposal) is not dict or set(proposal) != _LEGACY_KEYS:
        return None
    decision = proposal.get('decision')
    steps = []
    if decision == 'PUBLIC_SEARCH':
        steps = [{'tool': 'zenodo_search', 'purpose': 'search'}]
        if proposal.get('read_sources'):
            steps.append({'tool': 'web_fetch', 'purpose': 'read_record'})
        steps.append({'tool': 'synthesize', 'purpose': 'synthesize'})
    return {**proposal, 'steps': steps,
            'constraints': {'no_files': False, 'no_github': False, 'no_download': False},
            'requirements': [], 'language': 'other'}


def admit_general_plan(proposal, current, previous=None,
                       granted_tools=('web_search', 'web_fetch')):
    plan, _reason = admit_general_plan_diagnosed(
        proposal, current, previous, granted_tools=granted_tools)
    return plan


def admit_general_plan_diagnosed(proposal, current, previous=None,
                                 granted_tools=('web_search', 'web_fetch'), *, diagnostics=None):
    """Validate a model proposal fail-closed; return (GeneralPlan|None, reason|None).

    Reason is a stable validator code (PLAN_INVALID_RANGE, _METADATA,
    _TOOL, _SCHEMA, _SUBJECT) kept in the receipt without the raw prompt
    or proposal, so an invalid plan is distinguishable from a genuine
    clarification question (Codex orchestration audit 2026-12-12).

    The search subject stays bound to a verbatim span of an owner message
    (current, or the pending clarification's previous message), every step
    tool must be inside the turn grant, and owner constraints are unioned
    in by Core. The planner proposes; this admission plus Guardian/PEP at
    each tool call decide.
    """
    proposal = _legacy_to_general(proposal) or proposal
    if type(proposal) is not dict or set(proposal) != set(GENERAL_PLAN_SCHEMA['required']):
        return None, 'PLAN_INVALID_SCHEMA'
    decision, message = proposal['decision'], proposal['message']
    start, end = proposal['start'], proposal['end']
    read, metadata = proposal['read_sources'], proposal['metadata']
    steps, constraints = proposal['steps'], proposal['constraints']
    requirements, language = proposal['requirements'], proposal['language']
    if type(metadata) is list:
        # Tolerate known aliases (doi/year/...); unknown fields stay invalid.
        mapped = []
        for field in metadata:
            if type(field) is not str:
                return None, 'PLAN_INVALID_METADATA'
            field = _METADATA_ALIASES.get(field, field)
            if field is not None and field not in mapped:
                mapped.append(field)
        metadata = mapped
    if (type(metadata) is not list or len(metadata) > len(_METADATA_FIELDS)
            or any(field not in _METADATA_FIELDS for field in metadata)):
        return None, 'PLAN_INVALID_METADATA'
    if (decision not in DECISIONS or message not in ('current', 'previous')
            or type(start) is not int or type(end) is not int
            or type(read) is not bool
            or type(steps) is not list or len(steps) > MAX_STEPS
            or type(constraints) is not dict
            or set(constraints) != {'no_files', 'no_github', 'no_download'}
            or any(type(value) is not bool for value in constraints.values())
            or type(requirements) is not list or len(requirements) > len(REQUIREMENTS)
            or any(type(item) is not str or item not in REQUIREMENTS for item in requirements)
            or len(set(requirements)) != len(requirements)
            or language not in ('pl', 'en', 'other')):
        return None, 'PLAN_INVALID_SCHEMA'
    parsed_steps = []
    for step in steps:
        if (type(step) is not dict or set(step) != {'tool', 'purpose'}
                or step['tool'] not in PLAN_TOOLS or step['purpose'] not in STEP_PURPOSES):
            return None, 'PLAN_INVALID_TOOL'
        parsed_steps.append((step['tool'], step['purpose']))
    grant = set(granted_tools) | {'synthesize'}
    if 'web_search' in grant:
        grant.add('zenodo_search')
    if any(tool not in grant for tool, _ in parsed_steps):
        return None, 'PLAN_INVALID_TOOL'
    owner_text = current if previous is None else f'{previous}\n{current}'
    merged = frozenset(name for name, value in constraints.items() if value) \
        | owner_constraints(owner_text)
    if decision in ('CHAT', 'NEEDS_SCOPE', 'PROTECTED_HELD'):
        if (message, start, end, read, metadata, parsed_steps) != \
                ('current', 0, 0, False, [], []):
            return None, 'PLAN_INVALID_SCHEMA'
        return GeneralPlan(decision, None, False, (), (), merged,
                           tuple(requirements), language), None
    text = current if message == 'current' else previous
    if text is None or not 0 <= start < end <= len(text):
        return None, 'PLAN_INVALID_RANGE'
    if not permits_public_planning(text) or conversation_only(text):
        if diagnostics is not None:
            diagnostics['subject_reason'] = 'PUBLIC_PLANNING_SCOPE'
        return None, 'PLAN_INVALID_SUBJECT'
    # Tolerate a Unicode span that includes surrounding whitespace: the
    # subject is the stripped verbatim span, still owner-bound.
    subject = _bound_subject(text, start, end)
    if (not subject or not subject.isprintable()
            or len(subject.encode()) > 200
            or not any(char.isalnum() for char in subject)
            or _ZENODO_SCOPE.search(_mask_quoted(subject, zenodo=True))
            or _PROTECTED_TAIL.search(linguistic(_mask_quoted(subject, zenodo=True)))):
        if diagnostics is not None:
            diagnostics['subject_reason'] = 'UNBOUND_SPAN' if not subject else 'SUBJECT_NOT_ADMISSIBLE'
        return None, 'PLAN_INVALID_SUBJECT'
    if not parsed_steps or parsed_steps[0][0] not in ('zenodo_search', 'web_search'):
        return None, 'PLAN_INVALID_TOOL'
    if read and not any(tool == 'web_fetch' for tool, _ in parsed_steps):
        return None, 'PLAN_INVALID_TOOL'
    return GeneralPlan(decision, subject, read, tuple(metadata), tuple(parsed_steps),
                       merged, tuple(requirements), language,
                       result_limit=owner_result_limit(owner_text)), None

def plan_invalid_reply(language, reason):
    """Invalid plan is not a clarification question; say so, with the code."""
    if language == 'pl':
        return (f'Plan wyszukiwania był wadliwy ({reason}), więc nic nie '
                'wykonałem i nie odczytałem żadnych źródeł. Spróbuj jeszcze '
                'raz albo doprecyzuj temat jednym hasłem.')
    return (f'The search plan was invalid ({reason}), so I executed nothing '
            'and read no sources. Please retry or give one search term.')


def clarification_reply(language):
    """Clarification is a normal conversation message, in the owner's language."""
    if language == 'pl':
        return ('Doprecyzuj proszę temat wyszukiwania na Zenodo — jeden tytuł albo '
                'hasło. Resztę polecenia mam zapisaną i dokończę je po twojej odpowiedzi.')
    return ('Please specify one title or search term for Zenodo. I kept the rest of '
            'your request and will finish it after your answer.')
