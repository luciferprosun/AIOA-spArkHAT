"""Source-only Linux adapter for the existing AIOA Core."""


class PlatformHeld(ValueError):
    """A closed platform boundary with a safe reason code."""


_NEEDED = (
    'PROTECTED_SUPERVISOR_AND_ENROLLMENT',
    'ISOLATED_PHYSICAL_CONSOLE_AND_FRESH_AUTH_SELF',
    'QUALIFIED_GUARDIAN_STARTUP_AND_PRODUCER_BINDING',
    'QUALIFIED_OPENROUTER_WORKSPACE_AND_BILLING',
)


def status() -> dict:
    return {'host_authority': 'BLOCKED_AUTH', 'effect_authority': False, 'missing': _NEEDED}


def open_protected_endpoint(*args, **kwargs):
    """Open a fixed role using the host's protected launch and inherited descriptors."""
    if (kwargs or len(args) != 1 or type(args[0]) is not str or args[0] not in ('broker', 'core', 'console')):
        raise PlatformHeld('HOST_AUTHORITY_BLOCKED_AUTH')
    from .supervisor import _SupervisorEndpoint

    return _SupervisorEndpoint._open(args[0])
