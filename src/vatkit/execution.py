"""Durable local journal and recorder signer for observed executions.

Every call passes through three persisted states: ``prepared`` (arguments frozen as
canonical bytes before the function runs), ``running`` (the function may have started) and
``completed`` (exactly one signed terminal node exists). A call found ``running`` with no
stored observation was interrupted; it is reported, never silently re-executed.
"""
from __future__ import annotations

import base64
import binascii
import copy
import fcntl
import os
import platform
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from ._model import Record, record, spec
from .canon import canonical_bytes, parse_json, sha256_hex
from .capture import AdaptedResult, CaptureContext, adapter_identity
from .node import (AdapterIdentity, Artifact, Environment, ExecutionStatement, FunctionIdentity,
                   NodeError, NodeStatus, SafeException, VatLimits, VatNode, decode_document,
                   encode_document, safe_artifact_name, verify_node)
from .result import VatResult
from .roles import DIGEST, LocalSigner, Role, TrustBundle, signer_for


class VatStateError(NodeError):
    """Durable lifecycle error; never authorizes implicit re-execution."""


class VatObservationPending(VatStateError):
    """A started execution has no safely observed terminal outcome."""

    def __init__(self, code: str, message: str, execution_id: str | None = None):
        super().__init__(code, message)
        self.execution_id = execution_id


@record
class _RequestSnapshot(Record):
    function: FunctionIdentity
    result_adapter: AdapterIdentity | None = None
    dispatched_at: datetime
    inputs: list[Artifact]
    blobs: dict[str, str]
    call_sha256: str = spec(pattern=DIGEST)

    def raw_blobs(self) -> dict[str, bytes]:
        try:
            return {digest: base64.b64decode(value, validate=True) for digest, value in self.blobs.items()}
        except (ValueError, binascii.Error) as exc:
            raise VatStateError("JOURNAL_CORRUPT", "Stored request blobs are invalid.") from exc


class VatRecorder:
    """Single-owner durable journal and recorder signer."""

    def __init__(self, root: str | Path, signer: LocalSigner, *, limits: VatLimits | None = None):
        self.signer = signer_for(signer, Role.RECORDER)
        self.limits = limits or VatLimits()
        supplied = Path(root)
        if supplied.is_symlink():
            raise VatStateError("UNSAFE_PATH", "Recorder root cannot be a symlink.")
        self.root = supplied.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        lock_path = self.root / "owner.lock"
        if lock_path.is_symlink():
            raise VatStateError("UNSAFE_PATH", "Recorder owner lock cannot be a symlink.")
        self.lock = lock_path.open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self.lock.close()
            raise VatStateError("STORE_BUSY", "Another recorder owns this directory.") from exc
        os.chmod(lock_path, 0o600)
        database = self.root / "state.sqlite"
        if database.is_symlink():
            self.lock.close()
            raise VatStateError("UNSAFE_PATH", "Recorder database cannot be a symlink.")
        self.db = sqlite3.connect(database)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS executions (
                id TEXT PRIMARY KEY, request BLOB NOT NULL, state TEXT NOT NULL,
                cancel_requested INTEGER NOT NULL DEFAULT 0
            )
        """)
        self.db.execute("CREATE TABLE IF NOT EXISTS observations (id TEXT PRIMARY KEY, data BLOB NOT NULL)")
        self.db.commit()
        os.chmod(database, 0o600)
        self.collection_locks = {}
        self.trust = TrustBundle.of(self.signer)

    def __enter__(self) -> "VatRecorder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def close(self) -> None:
        """Release the journal and its exclusive owner lock."""
        if getattr(self, "db", None) is not None:
            self.db.close()
            self.db = None
        if getattr(self, "lock", None) is not None:
            self.lock.close()
            self.lock = None

    def prepare(self, identity: FunctionIdentity, args: tuple, kwargs: dict, *,
                execution_id: str | None = None,
                result_adapter: AdapterIdentity | None = None) -> str:
        """Persist the canonical call before the function can run."""
        document = encode_document({"args": list(args), "kwargs": kwargs}, "call.json", limits=self.limits)
        execution_id = str(UUID(execution_id)) if execution_id else str(uuid4())
        snapshot = _RequestSnapshot(
            function=identity, result_adapter=result_adapter, dispatched_at=datetime.now(timezone.utc),
            inputs=[document.artifact, *document.byte_artifacts],
            blobs={digest: base64.b64encode(raw).decode("ascii") for digest, raw in document.blobs.items()},
            call_sha256=document.artifact.sha256,
        )
        prior = self.db.execute("SELECT 1 FROM executions WHERE id=?", (execution_id,)).fetchone()
        if prior:
            existing = self.request(execution_id)[0]
            if existing.replace(dispatched_at=snapshot.dispatched_at) != snapshot:
                raise VatStateError("REQUEST_CONFLICT", "Execution identity has another prepared call")
            return execution_id
        with self.db:
            self.db.execute("INSERT INTO executions(id,request,state) VALUES (?,?,?)",
                            (execution_id, canonical_bytes(snapshot.to_json()), "prepared"))
        return execution_id

    def start(self, execution_id: str) -> None:
        """Mark a prepared call as possibly running; after this it is never run again."""
        self.request(execution_id)
        with self.db:
            changed = self.db.execute("UPDATE executions SET state='running' WHERE id=? AND state='prepared'",
                                      (str(UUID(execution_id)),)).rowcount
        if changed != 1:
            raise VatStateError("STATE_CONFLICT", "Only a prepared execution can start.")

    def request(self, execution_id: str) -> tuple[_RequestSnapshot, str, bool]:
        execution_id = str(UUID(execution_id))
        row = self.db.execute(
            "SELECT request,state,cancel_requested FROM executions WHERE id=?", (execution_id,)
        ).fetchone()
        if row is None:
            raise VatStateError("EXECUTION_NOT_FOUND", "Execution is not in this recorder.")
        try:
            if len(row[0]) > self.limits.max_node_bytes:
                raise ValueError("oversized request")
            snapshot = _RequestSnapshot.from_json(parse_json(row[0]))
            if canonical_bytes(snapshot.to_json()) != row[0]:
                raise ValueError("noncanonical request")
        except ValueError as exc:
            raise VatStateError("JOURNAL_CORRUPT", "Stored execution request is invalid.") from exc
        return snapshot, row[1], bool(row[2])

    def request_cancel(self, execution_id: str) -> None:
        with self.db:
            cursor = self.db.execute("UPDATE executions SET cancel_requested=1 WHERE id=?",
                                     (str(UUID(execution_id)),))
        if cursor.rowcount != 1:
            raise VatStateError("EXECUTION_NOT_FOUND", "Execution is not in this recorder.")

    def executions(self) -> list[dict]:
        """List durable execution identities without exposing input bytes."""
        return [dict(execution_id=id, state=state, cancel_requested=bool(cancel))
                for id, state, cancel in self.db.execute(
                    "SELECT id,state,cancel_requested FROM executions ORDER BY rowid")]

    def _node_path(self, execution_id: str, *, create: bool) -> Path:
        directory = self.root / str(UUID(execution_id))
        if directory.is_symlink():
            raise VatStateError("UNSAFE_PATH", "Execution directory cannot be a symlink.")
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
        elif not directory.is_dir():
            raise VatStateError("JOURNAL_CORRUPT", "Completed execution directory is missing.")
        path = directory / "node.json"
        if path.is_symlink():
            raise VatStateError("UNSAFE_PATH", "Stored node cannot be a symlink.")
        return path

    def _matches(self, execution_id: str, node: VatNode, request: _RequestSnapshot) -> bool:
        statement = node.statement()
        return (verify_node(node, self.trust, limits=self.limits).passed
                and str(statement.execution_id) == str(UUID(execution_id))
                and statement.function == request.function and statement.inputs == request.inputs
                and statement.result_adapter == request.result_adapter
                and statement.dispatched_at == request.dispatched_at)

    def complete(self, execution_id: str, node: VatNode) -> None:
        """Persist exactly one verified terminal node and its completed state."""
        execution_id = str(UUID(execution_id))
        request, state, _cancel = self.request(execution_id)
        if state not in {"running", "completed"}:
            raise VatStateError("STATE_CONFLICT", "Execution has not started.")
        if not self._matches(execution_id, node, request):
            raise VatStateError("INVALID_NODE", "Recorder refused an invalid or mismatched node.")
        path = self._node_path(execution_id, create=True)
        if path.exists():
            existing = VatNode.load(path, limits=self.limits)
            if existing.canonical_bytes() != node.canonical_bytes():
                raise VatStateError("REQUEST_CONFLICT", "Execution already has a different terminal node.")
        else:
            node.save(path, limits=self.limits)
        with self.db:
            self.db.execute("UPDATE executions SET state='completed' WHERE id=?", (execution_id,))

    def completed(self, execution_id: str) -> VatNode | None:
        request, state, _cancel = self.request(execution_id)
        path = self.root / str(UUID(execution_id)) / "node.json"
        if state != "completed" and not path.exists():
            return None
        path = self._node_path(execution_id, create=False)
        if not path.is_file():
            raise VatStateError("JOURNAL_CORRUPT", "Completed execution has no node.")
        try:
            node = VatNode.load(path, limits=self.limits)
            valid = self._matches(execution_id, node, request)
        except ValueError as exc:
            raise VatStateError("JOURNAL_CORRUPT", "Stored terminal node is invalid.") from exc
        if not valid:
            raise VatStateError("JOURNAL_CORRUPT", "Stored terminal node failed verification.")
        if state != "completed":
            if state != "running":
                raise VatStateError("JOURNAL_CORRUPT", "Unexpected terminal node for journal state.")
            with self.db:
                self.db.execute("UPDATE executions SET state='completed' WHERE id=?",
                                (str(UUID(execution_id)),))
        return node

    def observe(self, execution_id: str, value: dict) -> dict:
        """Persist the first terminal observation before adaptation or signing."""
        existing = self.observation(execution_id)
        if existing is not None:
            # A competing observation must never silently replace the committed one.
            fields = ("status", "value", "error")
            first = encode_document({key: existing[key] for key in fields}, "observation.json", limits=self.limits)
            second = encode_document({key: value[key] for key in fields}, "observation.json", limits=self.limits)
            if first.artifact.sha256 != second.artifact.sha256:
                raise VatStateError("OBSERVATION_CONFLICT", "Execution has a different terminal observation.")
            return existing
        document = encode_document(value, "observation.json", limits=self.limits)
        data = canonical_bytes({
            "artifact": document.artifact.to_json(),
            "byte_artifacts": [a.to_json() for a in document.byte_artifacts],
            "blobs": {k: base64.b64encode(v).decode("ascii") for k, v in document.blobs.items()},
        })
        with self.db:
            self.db.execute("INSERT INTO observations VALUES (?,?)", (str(UUID(execution_id)), data))
        return value

    def observation(self, execution_id: str) -> dict | None:
        row = self.db.execute("SELECT data FROM observations WHERE id=?", (str(UUID(execution_id)),)).fetchone()
        if row is None:
            return None
        try:
            if len(row[0]) > self.limits.max_node_bytes:
                raise ValueError("oversized observation")
            data = parse_json(row[0])
            if canonical_bytes(data) != row[0]:
                raise ValueError("noncanonical observation")
            blobs = {k: base64.b64decode(v, validate=True) for k, v in data["blobs"].items()}
            return decode_document(Artifact.from_json(data["artifact"]),
                                   [Artifact.from_json(a) for a in data["byte_artifacts"]],
                                   blobs, limits=self.limits)
        except (ValueError, KeyError, TypeError) as exc:
            raise VatStateError("JOURNAL_CORRUPT", "Stored observation failed validation.") from exc

    def finish(self, execution_id: str, observation: dict, result_adapter=None) -> VatResult:
        """Sign the persisted observation as this execution's single terminal node."""
        existing = self.completed(execution_id)
        observation = self.observe(execution_id, observation)
        if existing:
            return VatResult(existing, self.trust, self.limits)
        request, _, _ = self.request(execution_id)
        if adapter_identity(result_adapter) != request.result_adapter:
            raise VatStateError("EVIDENCE_FAILED", "Result adapter changed after preparation; observation is retained.")
        blobs = request.raw_blobs()
        results, intermediates = [], []
        adapted = AdaptedResult()
        if observation["status"] == NodeStatus.SUCCEEDED.value:
            document = encode_document(observation["value"], "return.json", limits=self.limits)
            results = [document.artifact, *document.byte_artifacts]
            blobs.update(document.blobs)
            if result_adapter is not None:
                call = decode_document(request.inputs[0], request.inputs[1:], request.raw_blobs(),
                                       limits=self.limits)
                context = CaptureContext(execution_id, request.function, tuple(call["args"]), call["kwargs"])
                try:
                    adapted = result_adapter(copy.deepcopy(observation["value"]), context)
                except Exception as exc:
                    # Plugin boundary: keep the observation and never re-execute on adapter failure.
                    raise VatStateError("EVIDENCE_FAILED", "Result adapter failed; stored observation is retained.") from exc
            names = {a.name for a in request.inputs + results}
            for item in adapted.artifacts:
                if (not safe_artifact_name(item.name) or item.name in names
                        or item.name.startswith(("call-bytes-", "return-bytes-"))
                        or type(item.data) is not bytes
                        or item.classification not in {"output", "intermediate"}):
                    raise VatStateError("EVIDENCE_FAILED", "Invalid explicit artifact.")
                names.add(item.name)
                try:
                    artifact = Artifact(name=item.name, kind=item.kind, sha256=sha256_hex(item.data),
                                        bytes_len=len(item.data))
                except ValueError as exc:
                    raise VatStateError("EVIDENCE_FAILED", "Invalid explicit artifact.") from exc
                (results if item.classification == "output" else intermediates).append(artifact)
                blobs[artifact.sha256] = item.data
        statement = ExecutionStatement(
            execution_id=UUID(execution_id), status=NodeStatus(observation["status"]),
            function=request.function, dispatched_at=request.dispatched_at,
            recorded_at=datetime.fromisoformat(observation["observed_at"]),
            inputs=request.inputs, results=results, intermediates=intermediates,
            domain_outcome=adapted.domain_outcome, result_adapter=request.result_adapter,
            exception=SafeException.from_json(observation["error"]) if observation.get("error") else None,
            environment=Environment(python=platform.python_version(), platform=platform.platform()[:256]),
        )
        node = VatNode.sign(statement, blobs, self.signer, limits=self.limits)
        self.complete(execution_id, node)
        return VatResult(node, self.trust, self.limits)
