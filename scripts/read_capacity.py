"""Offline accounting diagnostic. Never start, create, authorize or repair READ.

Run from the checked-out project with its existing Python environment. Only
the READ journal may be inspected. This is not a provider balance enquiry
or a substitute for the live governor, policy, account or network checks.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import stat
from decimal import Decimal, localcontext

from scripts import private_owner_acceptance as evidence


def _directory(path):
    if not os.path.lexists(path):
        raise evidence.Held('READ_STATE_MISSING')
    info = path.lstat()
    evidence.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                     and stat.S_IMODE(info.st_mode) == 0o700 and path.resolve(strict=True) == path,
                     'PRIVATE_DIRECTORY')
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _regular(path):
    info = path.lstat()
    evidence.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                     and stat.S_IMODE(info.st_mode) == 0o600, 'PRIVATE_FILE')
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def _snapshot(root, *, session=False):
    journal = root / 'modular-chat'
    directories = (root, journal, root / 'decisions', root / 'decisions' / 'private-v1')
    stops = evidence.STOP | {'OPR-PRIVATE-001.STOP', 'OPR-PRIVATE-001.REVOKE', 'REVOKED'}
    if session:
        from runtime.mission.owner_session_ledger import stop_present
    if session and os.path.lexists(root / 'decisions' / 'session-v2'):
        directories += (root / 'decisions' / 'session-v2',)
    pins = {}
    for folder in directories:
        pins[folder] = _directory(folder)
        names = os.listdir(folder)
        evidence.require(stops.isdisjoint(names) and not (session and stop_present(names)), 'STOP_OR_REVOKE')
    # Metadata only. Never open operator.env, a provider configuration or the live database.
    for path in (root / 'read-host.env', root / 'operator.env', root / 'modular-read.sqlite3',
                 journal / 'writer.lock'):
        pins[path] = _regular(path)
    evidence.require(pins[root / 'modular-read.sqlite3'][-1] > 0, 'READ_STATE_INCOMPLETE')
    marker = evidence.digest([evidence.PROFILE, 'finalizing'])[:32]
    evidence.require(not os.path.lexists(journal / f'connect-{marker}.json'), 'UNKNOWN_HELD')
    for name in os.listdir(journal):
        if name.startswith(('connect-', 'turn-')) and name.endswith('.json'):
            if name.startswith('connect-'):
                evidence.require(re.fullmatch(r'connect-[a-f0-9]{32}\.json', name), 'RECORD_NAME')
            path = journal / name
            pins[path] = _regular(path)
            evidence.require(0 < pins[path][-1] <= 512 * 1024, 'RECORD_SIZE')
    return pins


def _amounts(journal):
    # Reuse the host's shared profile reconciliation and month boundary.
    # No model client, host, reserve_model, transaction runner or epoch.
    from runtime.mission import owner_search_live as live
    from runtime.mission.modular_agent_usage import AgentUsage, _month
    from providers.exact import ExactCallError

    def forbid_write():
        raise evidence.Held('WRITE_DENIED')

    try:
        live._require_reconciled(journal)
        usage = AgentUsage(journal, forbid_write)
        with localcontext() as ctx:
            ctx.prec = 192
            usage._read_usage()
            evidence.require(usage.month == _month(), 'PERIOD_CHANGED')
            required = live.CAP
            available = usage.month_cap - usage.prior_cost
            return dict(month=usage.month, cost_ceiling_usd=str(required),
                        current_month_charged_usd=str(usage.prior_cost),
                        turn_limit_covers_question=usage.turn_cap >= required,
                        month_limit_covers_question=available >= required)
    except ExactCallError as exc:
        # Never pass file contents, user text or exception details to the console.
        code = str(exc)
        if code in ('OWNER_READ_RECONCILIATION_REQUIRED', 'MOD_AGENT_BUDGET_PERIOD_ENDED',
                    'MOD_AGENT_BUDGET_CONFIGURATION', 'MOD_AGENT_BUDGET_UNAVAILABLE'):
            raise evidence.Held(code) from None
        raise evidence.Held('READ_ACCOUNTING_UNVERIFIED') from None


def inspect(root, *, session=False):
    report = dict(authority='NONE', recurring_read='HELD', policy='OPR-PRIVATE-001',
                  policy_scope='RECURRING_SESSION' if session else 'ONE_ATTEMPT_ONLY', provider_balance='NOT_QUERIED',
                  session_started=False, automatic_retry=False)
    try:
        evidence.require(os.getuid() == os.geteuid() != 0 and root.is_absolute(), 'LOCAL_OPERATOR_REQUIRED')
        evidence.require(os.path.lexists(root), 'NO_REGISTER')
        journal = root / 'modular-chat'
        initial = _snapshot(root, session=session)
        lock = journal / 'writer.lock'
        with evidence.private_file(lock) as writer:
            fcntl.flock(writer, fcntl.LOCK_SH | fcntl.LOCK_NB)
            evidence.require(initial == _snapshot(root, session=session) and os.path.samestat(os.fstat(writer.fileno()), lock.lstat()),
                             'STATE_CHANGED')
            once = evidence.decision_id({'profile': evidence.PRIVATE})
            started = evidence.digest(['owner-private-search-start', once])[:32]
            # Do not infer first use from the absence of a local marker.
            marker = any((journal / f'connect-{key}.json') in initial for key in (once, started))
            amounts = _amounts(journal)
            if session:
                from runtime.mission.owner_session_ledger import inventory
                # Compares the non-secret model and risk policy to the original V1
                # marker. No token, provider keys, SQL transaction or grant.
                pins = inventory(journal)
                amounts.update(history_sha256=evidence.digest(pins), entries=len(pins),
                               core='REQUIRES_ADMITTED_HOST', external_checkpoint_verified=False)
            evidence.require(initial == _snapshot(root, session=session), 'STATE_CHANGED')
        report.update(accounting='LOCAL_LIMITS_ONLY', private_v1_marker_present=marker, **amounts)
    except evidence.Held as exc:
        report.update(accounting=str(exc))
    except BlockingIOError:
        report.update(accounting='WRITER_BUSY')
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, AttributeError, ArithmeticError, ImportError):
        report.update(accounting='READ_ACCOUNTING_UNVERIFIED')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--read-root', type=Path, required=True)
    parser.add_argument('--session', action='store_true', help='Read V1 and V2 journal hashes only. No authorization.')
    args = parser.parse_args()
    print(json.dumps(inspect(args.read_root, session=args.session), sort_keys=True))
