"""Cross the two tracefs barriers without an unobserved fork window.

All kernel objects here must already be provisioned by the protected supervisor.
The operator has no means of supplying a PID list, trace contents or group paths.
"""
import os
import re
import stat

from runtime.host_authority_platform.linux import _check_pidfd
from runtime.host_authority_platform.supervisor import _root_directory
from runtime.host_authority_platform.wire import digest

from ._h2_barrier import ROLES, pin_pair
from ._h2_host import _require
from ._h2_kernel import _CGROUPS, _TRACE_INSTANCES, _TaskTree, _TraceTree, _fs, _read_at


class _Forks(_TaskTree):
    def __init__(self, operator):
        super().__init__((operator,), ("/usr/bin/bwrap",))
        self.operator = operator
        self.executed = set()

    def accept(self, task, event, details):
        if event == "sched_process_exec":
            _require(self.parents.get(task) == self.operator and task not in self.executed,
                     "H2_BOOTSTRAP_UNEXPECTED_EXEC")
            self.executed.add(task)
        super().accept(task, event, details)

    def verify(self, rows):
        parents = {}
        for row in rows:
            parents[row.launcher] = self.operator
            parents[row.leader] = row.launcher
        _require(len(parents) == 2 * len(rows) and self.operator not in parents
                 and self.parents == parents and self.seen == set(parents) | {self.operator}
                 and self.live == {pid: self.operator for pid in self.seen}
                 and self.executed == {r.launcher for r in rows}, "H2_BOOTSTRAP_TREE_CHANGED")


class _BootstrapTrace(_TraceTree):
    """Separate operator fork stream, overlapping the two leader streams at ARM."""
    def __init__(self, stack, attempt, link, enrollment):
        pid, uid, gid = link.peer
        _require(type(attempt) is str and re.fullmatch("[a-f0-9]{32}", attempt)
                 and attempt != "0" * 32 and 1 < pid != os.getpid()
                 and (uid, gid) == (enrollment["operator_uid"], enrollment["operator_gid"])
                 and uid != os.geteuid() == enrollment["observer_uid"], "H2_BOOTSTRAP_PEER_CHANGED")
        _check_pidfd(link.pidfd, pid)
        self.link, self.rows = link, ()
        name = "aioa-h2-" + attempt
        self._trace = _root_directory(_TRACE_INSTANCES / (name + "-boot"))
        stack.callback(os.close, self._trace)
        _fs(self._trace, "tracefs")
        self.empty_groups = []
        for role in ROLES:
            directory = _CGROUPS / name / role
            fd = _root_directory(directory)
            stack.callback(os.close, fd)
            _fs(fd, "cgroup2")
            self.empty_groups.append((directory, fd))
        _require(not os.path.samestat(*(os.fstat(fd) for _, fd in self.empty_groups)),
                 "H2_BOOTSTRAP_GROUP_ALIAS")
        self._tasks = _Forks(pid)
        self._open_streams(stack, attempt + "-boot", {str(pid)})

    def _reconcile(self, *, stopped):
        _require(not stopped, "H2_BOOTSTRAP_TERMINAL")
        _check_pidfd(self.link.pidfd, self._tasks.operator)
        self._tasks.verify(self.rows)
        _require(set(_read_at(self._trace, "set_event_pid").split()) == {str(p) for p in self._tasks.live},
                 "H2_BOOTSTRAP_ROOT_CHANGED")
        for i, (_, fd) in enumerate(self.empty_groups):
            expected = [str(self.rows[i].leader)] if self.rows else []
            events = dict(line.split() for line in _read_at(fd, "cgroup.events").splitlines())
            _require(events.get("populated") == str(int(bool(expected)))
                     and _read_at(fd, "cgroup.threads").split() == expected
                     and all(not stat.S_ISDIR(os.stat(n, dir_fd=fd, follow_symlinks=False).st_mode)
                             for n in os.listdir(fd)), "H2_BOOTSTRAP_GROUP_CHANGED")

    def handoff(self, witness, rows, rights, pair, until):
        _require(not self.rows and self._number == 1 and pin_pair(rows, rights) == pair
                 and len(witness._trace._groups) == 2
                 and not os.path.samestat(os.fstat(self._trace), os.fstat(witness._trace._trace)),
                 "H2_BOOTSTRAP_HANDOFF_CHANGED")
        for i, ((path, fd), (group, current)) in enumerate(zip(
                self.empty_groups, witness._trace._groups, strict=True)):
            row = rows[i]
            _require((row.uid, row.gid) == self.link.peer[1:] and path == group.directory
                     and os.path.samestat(os.fstat(fd), os.fstat(current))
                     and row.leader == group.leader and rights[2*i+1] == group.leader_pidfd
                     and group.net_namespace == f"net:[{row.net}]"
                     and group.mount_namespace == f"mnt:[{row.mount}]", "H2_BOOTSTRAP_HANDOFF_CHANGED")
        self.rows = tuple(rows)
        # Drain the first stream *after* the live sensor has sampled both
        # groups and the independent packet capture, with both pipes blocked.
        event = witness.arm()
        overlap = self.read(until)
        _require(pin_pair(rows, rights) == pair, "H2_BOOTSTRAP_HANDOFF_CHANGED")
        witness._grant.remaining(until)
        self._terminal = True
        return event, digest([pair, overlap, witness.groups_sha256()])
