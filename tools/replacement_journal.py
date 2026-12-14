"""One offline, non-resumable action in a private, durable reservation slot.

The owner provides a stable private directory, exclusive across all processes
and retries for the action. It must never issue another slot while any earlier
action could be unresolved. An absent or restored directory after storage
loss cannot establish freshness. Reconciliation and identity holds remain
the owner's responsibility. No live transport or release entry point.

A partial file, lost acknowledgment, pre-existing slot or failed transfer
never authorizes another write, cleanup or dispatch. Signed transfers are
for private audit only. They cannot resume a process or reconstruct a permit.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import astuple, dataclass, replace
from hashlib import sha256
import json
import os
import re
import stat
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools import release_possession as gate
from tools import replacement_drain as drain
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


DOMAIN = b"replacement-action-journal-v1\0"
PROTECTED_DOMAIN = b"replacement-protected-action-journal-v1\0"
_DECISION_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_MAX_GENERATION = gate.check.MAX_SAFE_INT
_LIMIT = 2 * 1024 * 1024


def _nonzero_hex64(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value)) and any(c != "0" for c in value)


def _need(condition):
    if not condition:
        raise proof.Refused("action journal unavailable")


def _line(event):
    return json.dumps(event, allow_nan=False, separators=(",", ":")).encode() + b"\n"


@dataclass(frozen=True, repr=False)
class Action:
    run: int
    attempt: int
    source: str
    reservation_sha256: str
    ordinal: int
    name: str
    targets: tuple[tuple[str, str, str, bool], ...]
    plan_sha256: str

    @classmethod
    def bind(cls, run, attempt, source, reservation_sha256, ordinal, name, before, keep, replacing):
        _need(all(type(i) is int and 0 < i < 1 << 63 for i in (run, attempt, ordinal)))
        _need(isinstance(source, str) and re.fullmatch("[0-9a-f]{40}", source))
        _need(isinstance(reservation_sha256, str) and re.fullmatch("[0-9a-f]{64}", reservation_sha256))
        replacing = frozenset(replacing)
        selected = proof.outgoing(name, before, keep, replacing)
        _need(0 < len(selected) <= gate.MAX_INSTANCES)
        targets = []
        for key in sorted(selected):
            m = selected[key]
            vm = m.vm
            _need(re.fullmatch(re.escape(m.region) + "-[a-z]", vm.zone)
                  and isinstance(vm.name, str) and len(vm.name) <= 63
                  and re.fullmatch(r"quill-enclave-mig-[a-z0-9-]*[a-z0-9]", vm.name)
                  and metadata._numeric(vm.instance_id))
            targets.append((vm.zone, vm.name, vm.instance_id, m.drain is not None))
        _need(len({t[:2] for t in targets}) == len(targets))
        plan = (sorted(keep.items()), sorted(replacing), sorted(before.targets.items()),
                [(key, selected[key].template) for key in sorted(selected)])
        return cls(run, attempt, source, reservation_sha256, ordinal, name, tuple(targets),
                   sha256(_line(plan)).hexdigest())

    def header(self, *, protected=False):
        tag = "begin-protected-v1" if protected else "begin-v1"
        return _line([tag, astuple(self)])


class _History:
    """Same event grammar for local appends and the signed audit."""
    def __init__(self, scope, *, protected=False):
        self.targets = scope.targets
        self.protected = bool(protected)
        self.last = {}
        self.requests = set()
        self.phase = "awaiting_hold" if self.protected else "preparing"
        self.digest = ""
        self.hold_receipt_sha256 = ""
        self.hold_event = None
        self.rechecked = None

    def accept(self, event):
        kind = event[0]
        if self.protected:
            if kind == "hold":
                _need(self.phase == "awaiting_hold" and len(event) == 6)
                _, receipt_sha, decision_id, generation, floor_sha, authority_sha = event
                _need(
                    _nonzero_hex64(receipt_sha)
                    and isinstance(decision_id, str) and bool(_DECISION_ID.fullmatch(decision_id))
                    and type(generation) is int and 1 <= generation <= _MAX_GENERATION
                    and _nonzero_hex64(floor_sha)
                    and _nonzero_hex64(authority_sha)
                )
                self.hold_receipt_sha256 = receipt_sha
                self.hold_event = (receipt_sha, decision_id, generation, floor_sha, authority_sha)
                self.phase = "held"
                return
            if kind == "proved":
                _need(self.phase == "held" and len(event) == 2 and _nonzero_hex64(event[1]))
                self.digest = event[1]
                self.phase = "proved"
                return
            if kind == "rechecked":
                _need(
                    self.phase == "proved" and len(event) == 4
                    and _nonzero_hex64(event[1])
                    and _nonzero_hex64(event[2])
                    and _nonzero_hex64(event[3])
                )
                self.rechecked = (event[1], event[2], event[3])
                self.phase = "rechecked"
                return
            if kind == "submitted":
                _need(self.phase == "rechecked" and len(event) == 2 and self.digest == event[1])
                self.phase = "submitted"
                return
            raise proof.Refused("unknown action event")
        if kind in ("proved", "submitted"):
            _need(len(event) == 2 and re.fullmatch("[0-9a-f]{64}", event[1]))
            if kind == "proved":
                _need(self.phase == "preparing" and len(self.last) == len(self.targets)
                      and all(v[0] in ("seen", "kept") for v in self.last.values()))
                self.digest = event[1]
            else:
                _need(self.phase == "proved" and self.digest == event[1])
            self.phase = kind
            return
        _need(self.phase == "preparing" and len(event) == 5)
        _, i, request, operation, number = event
        _need(type(i) is int and 0 <= i < len(self.targets))
        old = self.last.get(i, ["new"])
        if kind in ("seen", "kept"):
            _need(event[2:] == ["", "", ""])
            _need(old[0] == "applied" if kind == "seen" else old[0] in ("new", "conflict"))
        elif kind == "pending":
            _need(old[0] in ("new", "conflict") and not self.targets[i][3])
            _need(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", request)
                  and request not in self.requests and operation == number == "")
            self.requests.add(request)
        elif kind == "conflict":
            _need(old == ["pending", *event[1:]])
        elif kind == "tracking":
            _need(old == ["pending", i, request, "", ""] and metadata._numeric(number)
                  and re.fullmatch(r"[a-z][a-z0-9-]{0,127}", operation))
        elif kind == "applied":
            _need(old == ["tracking", *event[1:]])
        else:
            raise proof.Refused("unknown action event")
        self.last[i] = event


def verify_audit(
    scope,
    raw,
    signature,
    signer,
    expected_sha256,
    *,
    protected=False,
    expected_hold=None,
    expected_recheck_sha256=None,
):
    """Check a complete signed audit against a separately pinned receipt.

    The caller owns the expected scope, signer and receipt. Nothing in the
    transferred bytes selects these values. No journal is opened for writing.
    """
    try:
        _need(type(protected) is bool)
        if protected is True:
            _need(type(expected_hold) is tuple and len(expected_hold) == 5)
            exp_receipt, exp_decision, exp_gen, exp_floor, exp_auth = expected_hold
            _need(
                _nonzero_hex64(exp_receipt)
                and isinstance(exp_decision, str) and bool(_DECISION_ID.fullmatch(exp_decision))
                and type(exp_gen) is int and 1 <= exp_gen <= _MAX_GENERATION
                and _nonzero_hex64(exp_floor)
                and _nonzero_hex64(exp_auth)
                and _nonzero_hex64(expected_recheck_sha256)
            )
        else:
            _need(expected_hold is None and expected_recheck_sha256 is None)
        _need(type(scope) is Action and type(raw) is bytes and 0 < len(raw) <= _LIMIT)
        _need(type(signature) is bytes and isinstance(signer, Ed25519PublicKey))
        _need(sha256(raw).hexdigest() == expected_sha256)
        domain = PROTECTED_DOMAIN if protected is True else DOMAIN
        signer.verify(signature, domain + raw)
        header = scope.header(protected=protected)
        _need(raw.startswith(header) and raw.endswith(b"\n"))
        history = _History(scope, protected=protected)
        prefix = sha256(header)
        for line in raw[len(header):-1].split(b"\n"):
            event = json.loads(line)
            _need(type(event) is list and _line(event) == line + b"\n")
            if event[0] == "submitted":
                _need(len(event) == 3 and event.pop() == prefix.hexdigest())
            history.accept(event)
            prefix.update(line + b"\n")
        if protected is True:
            _need(
                history.hold_event is not None
                and history.rechecked is not None
                and type(history.hold_event[2]) is int
                and history.hold_event == expected_hold
                and history.rechecked[2] == expected_recheck_sha256
            )
        return history.phase == "submitted"
    except Exception:
        return False


def _left(deadline):
    left = deadline - time.monotonic()
    _need(0 < left <= gate.GATE_SECONDS)
    return left


class _Journal:
    """Serialize only journal I/O. No worker can call a setter or dispatch."""
    def __init__(self, directory, scope, started, *, protected=False):
        _need(type(started) in (int, float) and started <= time.monotonic() < started + gate.GATE_SECONDS)
        self.scope = scope
        self.deadline = started + gate.GATE_SECONDS
        self.directory = directory
        self._protected = bool(protected)
        self._history = _History(scope, protected=self._protected)
        self._copy = bytearray()
        self._failed = threading.Event()
        self._worker = ThreadPoolExecutor(max_workers=1)
        try:
            self._send(None, self.deadline)
        except BaseException:
            self.close()
            raise

    def close(self):
        self._failed.set()
        self._worker.shutdown(wait=False, cancel_futures=True)

    def _persist(self, event):
        """The slot survives a torn file and is never reused or removed."""
        _need(not self._failed.is_set())
        create = not self._copy
        parent = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(parent)
            _need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
            if create:
                os.mkdir("action", 0o700, dir_fd=parent)
                os.fsync(parent)
            slot = os.open("action", os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            flags = os.O_NOFOLLOW | os.O_APPEND | os.O_RDWR | os.O_NONBLOCK
            if create:
                flags |= os.O_EXCL | os.O_CREAT
            fd = os.open("events", flags, 0o600, dir_fd=slot)
            try:
                info = os.fstat(fd)
                _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                      and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
                identity = (info.st_dev, info.st_ino)
                if create:
                    self._identity = identity
                _need(identity == self._identity and info.st_size == len(self._copy))
                if not create:
                    _need(os.read(fd, len(self._copy) + 1) == self._copy)
                    if event is None:
                        return sha256(self._copy).hexdigest()
                if create:
                    data = self.scope.header(protected=self._protected)
                else:
                    if not self._protected and event[0] == "observe":
                        prior = self._history.last.get(event[1], ["new"])
                        event[0] = "seen" if prior[0] == "applied" else "kept"
                    self._history.accept(event)
                    if event[0] == "submitted":
                        event.append(sha256(self._copy).hexdigest())
                    data = _line(event)
                _need(len(self._copy) + len(data) <= _LIMIT and not self._failed.is_set())
                _need(os.write(fd, data) == len(data))
                os.fsync(fd)
                if create:
                    os.fsync(slot)
                self._copy.extend(data)
                return True
            finally:
                os.close(fd)
        finally:
            os.close(slot)

    def _send(self, event, deadline):
        try:
            deadline = min(deadline, self.deadline)
            _left(deadline)
            _need(not self._failed.is_set())
            result = self._worker.submit(self._persist, event).result(timeout=_left(deadline))
            _left(deadline)
            _need(not self._failed.is_set())
            return result
        except Exception:
            self._failed.set()
            raise proof.Refused("action journal unavailable") from None

    def _position(self, zone, name, identity):
        for i, target in enumerate(self.scope.targets):
            if target[:3] == (zone, name, identity):
                return i
        raise proof.Refused("different action target")

    def record(self, attempt, seconds):
        try:
            _need(not self._protected)
            _need(type(seconds) in (int, float) and 0 < seconds <= gate.READ_SECONDS)
            deadline = time.monotonic() + seconds
            _need(type(attempt) is metadata.Attempt and attempt.owner == f"release:{self.scope.run}")
            _need(attempt.state in ("pending", "tracking", "conflict", "applied"))
            i = self._position(attempt.zone, attempt.name, attempt.instance_id)
            return self._send([attempt.state, i, attempt.request_id, attempt.operation, attempt.operation_id],
                              deadline)
        except Exception:
            self._failed.set()
            raise proof.Refused("action record refused") from None

    def observe(self, member, deadline):
        _need(not self._protected)
        vm = member.vm
        i = self._position(vm.zone, vm.name, vm.instance_id)
        self._send(["observe", i, "", "", ""], deadline)

    def record_hold(self, receipt_sha256, decision_id, generation, floor_sha256, authority_key_sha256, deadline):
        _need(self._protected)
        self._send(["hold", receipt_sha256, decision_id, generation, floor_sha256, authority_key_sha256], deadline)

    def record_rechecked(self, recheck_nonce_sha256, live_receipt_sha256, recheck_sha256, deadline):
        _need(self._protected)
        self._send(["rechecked", recheck_nonce_sha256, live_receipt_sha256, recheck_sha256], deadline)


def rehearse(directory, scope, before, keep, replacing, started, *, request, fenced, still_reserved, dispatch):
    """Exercise one action with offline callbacks. No fallback on restart.

    dispatch must check the local reservation, abort state and deadline again
    at its setter. True acknowledges submission only. A missing receipt after
    submission requires reconciliation. No clearing or repeat is permitted.
    """
    keep, replacing = dict(keep), frozenset(replacing)
    _need(type(scope) is Action and scope == Action.bind(
        scope.run, scope.attempt, scope.source, scope.reservation_sha256, scope.ordinal,
        scope.name, before, keep, replacing))
    owner = f"release:{scope.run}"
    journal = _Journal(directory, scope, started)
    try:
        adapter = metadata.ConditionalMetadata(scope.name, before, keep, replacing, owner, started,
                                               request=request, fenced=fenced, record=journal.record)

        observed = {}
        lock = threading.Lock()

        def read(member, seconds):
            deadline = min(journal.deadline, time.monotonic() + seconds)
            row = adapter.read(member, seconds)
            _, _, marker = drain._read(member, lambda *_: row, deadline)
            if marker is not None:
                journal.observe(member, deadline)
                with lock:
                    observed[member.key] = replace(member, drain=marker)
            return row

        def sealed(evidence, others, deadline):
            _need(not adapter.unresolved and others == replacing and evidence.action == scope.name)
            _need(evidence.outgoing == tuple(z + "/" + i for z, _, i, _ in scope.targets))
            journal._send(["proved", sha256(_line(astuple(evidence))).hexdigest()], deadline)
            journal._send(None, deadline)
            return still_reserved(evidence, others, deadline)

        def submit(evidence):
            journal._send(None, journal.deadline)
            # The journal read can take time. Recheck the prepared fleet
            # once more before the in-process setter.
            proof._unchanged(replace(before, members={**before.members, **observed}), journal.deadline)
            _need(dispatch(evidence) is True)
            journal._send(["submitted", sha256(_line(astuple(evidence))).hexdigest()], journal.deadline)
            return journal._send(None, journal.deadline)

        return drain.prepare_and_prove(scope.name, before, keep, replacing, owner, started,
                                       read, adapter.update, sealed, submit)
    finally:
        journal.close()
