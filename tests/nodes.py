"""Shared builders for signed nodes and journal-recorded computations."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from vatkit.canon import canonical_bytes
from vatkit.node import (ASSURANCE_PROFILE, EncodedDocument, Environment, ExecutionStatement,
                         FunctionIdentity, NodeSignature, NodeStatus, SafeException, VatNode,
                         encode_document, pae)
from vatkit.result import VatResult
from vatkit.roles import LocalSigner, TrustBundle

NOW = datetime(2026, 9, 16, 12, 0, tzinfo=timezone.utc)


def merge(*documents: EncodedDocument) -> tuple[list, dict[str, bytes]]:
    artifacts, blobs = [], {}
    for document in documents:
        artifacts.extend([document.artifact, *document.byte_artifacts])
        blobs.update(document.blobs)
    return artifacts, blobs


def statement_and_blobs(*, status=NodeStatus.SUCCEEDED, result=None):
    call = encode_document({"args": [12, b"input"], "kwargs": {"mode": "safe"}}, "call.json")
    inputs, blobs = merge(call)
    results = []
    exception = None
    if status is NodeStatus.SUCCEEDED:
        returned = encode_document({"answer": 144, "raw": result or b"output"}, "return.json")
        results, result_blobs = merge(returned)
        blobs.update(result_blobs)
    else:
        exception = SafeException(code="FUNCTION_ERROR", module="builtins", type="ValueError", message="safe failure")
    statement = ExecutionStatement(
        assurance_profile=ASSURANCE_PROFILE, execution_id=uuid4(), status=status,
        function=FunctionIdentity(function_name="square", module="example",
                                  qualname="square", source_sha256="ab" * 32),
        dispatched_at=NOW, recorded_at=NOW + timedelta(seconds=3),
        inputs=inputs, results=results, exception=exception,
        environment=Environment(python="3.11", platform="test"),
    )
    return statement, blobs


def signed_node(signer: LocalSigner | None = None, *, status=NodeStatus.SUCCEEDED):
    signer = signer or LocalSigner.generate()
    statement, blobs = statement_and_blobs(status=status)
    return signer, VatNode.sign(statement, blobs, signer)


def trust(signer: LocalSigner) -> TrustBundle:
    return TrustBundle.of(signer)


def resign(node: VatNode, raw: bytes, signer: LocalSigner) -> VatNode:
    """Replace the payload with ``raw`` and give it a genuine recorder signature."""
    return node.replace(payload=base64.b64encode(raw).decode(),
                        signatures=[NodeSignature(keyid=signer.keyid,
                                                  sig=signer.sign(pae(node.payload_type, raw)))])


def record_computation(recorder, function, *args, **kwargs) -> VatResult:
    """Drive the journal directly: prepare, start, observe, then sign the terminal node."""
    identity = FunctionIdentity(function_name=function.__name__)
    id = recorder.prepare(identity, args, kwargs)
    recorder.start(id)
    value = function(*args, **kwargs)
    return recorder.finish(id, {"status": "succeeded", "value": value, "error": None,
                                "observed_at": datetime.now(timezone.utc).isoformat()})


__all__ = ["NOW", "canonical_bytes", "merge", "record_computation", "resign", "signed_node",
           "statement_and_blobs", "trust"]
