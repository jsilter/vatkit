"""Durable journal contracts: actual computation, storage and cryptography."""
import base64
import hashlib
import json
import random
import subprocess
import sys
import zlib
from uuid import uuid4

import pytest

from nodes import record_computation, resign, signed_node, trust
from vatkit.canon import canonical_bytes, sha256_hex
from vatkit.execution import VatRecorder, VatStateError
from vatkit.node import (FunctionIdentity, NodeError, NodeOutcome, VatLimits, VatNode,
                         decode_document, encode_document, verify_node)
from vatkit.result import VatResult
from vatkit.roles import LocalSigner


def compress_bytes(raw):
    return {"compressed": zlib.compress(raw), "sha256": hashlib.sha256(raw).hexdigest(), "length": len(raw)}


def prepared(recorder):
    return recorder.prepare(FunctionIdentity(function_name="sum"), ([1, 2],), {})


@pytest.mark.parametrize("corruption", [b"not json", b"{}", "noncanonical", "oversized"])
def test_corrupted_dispatch_request_is_rejected_before_use(tmp_path, corruption):
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        id = prepared(recorder)
        if corruption == "noncanonical":
            raw = recorder.db.execute("SELECT request FROM executions WHERE id=?", (id,)).fetchone()[0]
            corruption = json.dumps(json.loads(raw), indent=2).encode()
        elif corruption == "oversized":
            corruption = b" " * (recorder.limits.max_node_bytes + 1)
        with recorder.db:
            recorder.db.execute("UPDATE executions SET request=? WHERE id=?", (corruption, id))
        with pytest.raises(VatStateError) as error:
            recorder.request(id)
        assert error.value.code == "JOURNAL_CORRUPT"


def test_missing_execution_cannot_be_read_cancelled_or_started(tmp_path):
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        id = str(uuid4())
        for operation in (lambda: recorder.request(id), lambda: recorder.request_cancel(id),
                          lambda: recorder.start(id)):
            with pytest.raises(VatStateError) as error:
                operation()
            assert error.value.code == "EXECUTION_NOT_FOUND"
        assert recorder.executions() == []


def matrix_product(left, right):
    return [[sum(a * b for a, b in zip(row, column)) for column in zip(*right)] for row in left]


@pytest.mark.parametrize("function,args,expected", [
    (sum, ([3, -2, 11],), 12),
    (sorted, ([9, 1, 8, -4],), [-4, 1, 8, 9]),
    (matrix_product, ([[1, 2], [3, 4]], [[5, 6], [7, 8]]), [[19, 22], [43, 50]]),
    (str.casefold, ("Straße",), "strasse"),
])
def test_general_computation_survives_restart_and_independent_verification(tmp_path, function, args, expected):
    signer = LocalSigner.generate()
    with VatRecorder(tmp_path / "journal", signer) as recorder:
        result = record_computation(recorder, function, *args)
        assert result.value == expected
        raw = result.node.canonical_bytes()
        id = result.execution_id
    with VatRecorder(tmp_path / "journal", signer) as restarted:
        loaded = VatResult(restarted.completed(id), restarted.trust)
        assert loaded.node.canonical_bytes() == raw
        assert loaded.value == expected
    assert verify_node(VatNode.from_bytes(raw), trust(signer)).passed


def test_binary_computation_preserves_exact_input_and_output_bytes(tmp_path):
    raw = bytes(range(256)) * 3 + b"\x00\xff\r\n"
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        result = record_computation(recorder, compress_bytes, raw)
        assert zlib.decompress(result.value["compressed"]) == raw
        assert result.value["sha256"] == hashlib.sha256(raw).hexdigest()
        statement, blobs = result.node.statement(), result.node.raw_blobs()
        inputs = decode_document(statement.inputs[0], statement.inputs[1:], blobs)
        assert inputs == {"args": [raw], "kwargs": {}}
        assert next(a for a in result.artifacts if a.name.startswith("return-bytes-")).read_bytes() == result.value["compressed"]


def test_core_records_with_every_former_dependency_blocked(tmp_path):
    code = f'''
import sys
for name in ("modal", "pydantic", "pydantic_core", "rfc8785", "pymerkle", "sigstore", "google"):
    sys.modules[name] = None
from vatkit import LocalSigner, VatRecorder, vat
@vat
def total(values, raw):
    return {{"answer": sum(values), "bytes": raw}}
with VatRecorder({str(tmp_path)!r}, LocalSigner.generate()) as recorder:
    result = total.with_recorder(recorder).call(list(range(11)), b"\\x00\\xff")
    assert result.value == {{"answer": 55, "bytes": b"\\x00\\xff"}}
    assert result.verify(recorder.trust).passed
'''
    completed = subprocess.run([sys.executable, "-c", code], text=True, capture_output=True)
    assert completed.returncode == 0, completed.stderr


def test_seeded_nested_codec_values_preserve_types_bytes_and_order_independence():
    rng = random.Random(601)
    atoms = [None, True, False, 0, -(2**53 - 1), 2**53 - 1, 1.5, "é", "é", "\x00", b"", b"\x00\xff"]
    def value(depth):
        if depth == 0 or rng.randrange(3) == 0:
            return rng.choice(atoms)
        if rng.randrange(2):
            return [value(depth - 1) for _ in range(rng.randrange(4))]
        return {f"key-{i}": value(depth - 1) for i in range(rng.randrange(4))}
    for _ in range(200):
        original = value(5)
        document = encode_document(original, "return.json")
        actual = decode_document(document.artifact, list(document.byte_artifacts), document.blobs)
        assert actual == original and type(actual) is type(original)
        assert encode_document(actual, "return.json").blobs == document.blobs
        if isinstance(original, dict):
            reordered = dict(reversed(list(original.items())))
            assert encode_document(reordered, "return.json").artifact.sha256 == document.artifact.sha256


@pytest.mark.parametrize("mutation", ["missing_blob", "extra_blob", "unsafe_name", "duplicate_name",
                                      "backward_time", "unknown_field"])
def test_even_recorder_signed_invalid_statements_are_rejected(mutation):
    signer, node = signed_node()
    payload = node.statement().to_json()
    blobs = dict(node.blobs)
    if mutation == "missing_blob":
        blobs.pop(next(iter(blobs)))
    elif mutation == "extra_blob":
        blobs[sha256_hex(b"undeclared")] = base64.b64encode(b"undeclared").decode()
    elif mutation == "unsafe_name":
        payload["results"][-1]["name"] = "../outside"
    elif mutation == "duplicate_name":
        payload["results"][-1]["name"] = "return.json"
    elif mutation == "backward_time":
        # Canonical timestamp form, so only the ordering rule can reject it.
        payload["recorded_at"] = "2000-01-01T00:00:00.000000Z"
    else:
        payload["input_bindings"] = [{"node_id": "0" * 64}]
    node = resign(node.replace(blobs=blobs), canonical_bytes(payload), signer)
    assert verify_node(node, trust(signer)).outcome is NodeOutcome.TAMPERED
    with pytest.raises(NodeError):
        VatResult(node, trust(signer))


@pytest.mark.parametrize("source", ["prepared", "running", "completed"])
def test_only_prepared_work_can_start(tmp_path, source):
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        if source == "completed":
            id = record_computation(recorder, sum, [1, 2]).execution_id
        else:
            id = prepared(recorder)
            if source == "running":
                recorder.start(id)
        if source == "prepared":
            recorder.start(id)
            assert recorder.request(id)[1] == "running"
        else:
            with pytest.raises(VatStateError) as error:
                recorder.start(id)
            assert error.value.code == "STATE_CONFLICT"
            assert recorder.request(id)[1] == source


def test_corrupt_persisted_observation_is_not_returned_after_restart(tmp_path):
    signer = LocalSigner.generate()
    with VatRecorder(tmp_path, signer) as recorder:
        id = record_computation(recorder, sum, [1, 2]).execution_id
        original = recorder.db.execute("SELECT data FROM observations WHERE id=?", (id,)).fetchone()[0]
        data = json.loads(original)
        digest = data["artifact"]["sha256"]
        data["blobs"][digest] = base64.b64encode(b"changed").decode()
        with recorder.db:
            recorder.db.execute("UPDATE observations SET data=? WHERE id=?", (canonical_bytes(data), id))
    with VatRecorder(tmp_path, signer) as recorder:
        with pytest.raises(VatStateError, match="validation"):
            recorder.observation(id)


def test_atomic_export_failure_keeps_previous_verified_file(tmp_path, monkeypatch):
    import vatkit.node as node_module
    signer, node = signed_node()
    path = tmp_path / "node.json"
    node.save(path)
    original = path.read_bytes()
    def unavailable(*_args):
        raise OSError("simulated failed rename")
    monkeypatch.setattr(node_module.os, "replace", unavailable)
    with pytest.raises(OSError):
        node.save(path)
    assert path.read_bytes() == original
    assert verify_node(VatNode.load(path), trust(signer)).passed
    assert sorted(p.name for p in tmp_path.iterdir()) == ["node.json"]


@pytest.mark.parametrize("limits", [VatLimits(max_blob_bytes=2), VatLimits(max_total_blob_bytes=2),
                                    VatLimits(max_artifacts=1)])
def test_decoder_enforces_caller_blob_and_artifact_budgets(limits):
    document = encode_document([b"abc", b"def"], "return.json")
    with pytest.raises(NodeError) as error:
        decode_document(document.artifact, list(document.byte_artifacts), document.blobs, limits=limits)
    assert error.value.code == "LIMIT_EXCEEDED"


def test_decoder_accepts_exact_budgets_and_deduplicates_repeated_bytes():
    value = [b"x" * 1024, b"x" * 1024, b"y" * 1024]
    document = encode_document(value, "return.json")
    total = sum(map(len, document.blobs.values()))
    limits = VatLimits(max_blob_bytes=1024, max_total_blob_bytes=total, max_artifacts=3)
    assert decode_document(document.artifact, list(document.byte_artifacts), document.blobs, limits=limits) == value
    for smaller in (VatLimits(max_blob_bytes=1023), VatLimits(max_total_blob_bytes=total - 1), VatLimits(max_artifacts=2)):
        with pytest.raises(NodeError) as error:
            decode_document(document.artifact, list(document.byte_artifacts), document.blobs, limits=smaller)
        assert error.value.code == "LIMIT_EXCEEDED"


@pytest.mark.parametrize("mutate", ["invalid_tag_version", "boolean_length", "negative_length", "wrong_digest", "undeclared_digest"])
def test_tagged_byte_references_cannot_bypass_integrity_validation(mutate):
    document = encode_document(b"binary", "return.json")
    tag = json.loads(document.blobs[document.artifact.sha256])
    if mutate == "invalid_tag_version":
        tag["$vat"] = "bytes/2"
    elif mutate == "boolean_length":
        tag["bytes_len"] = True
    elif mutate == "negative_length":
        tag["bytes_len"] = -1
    else:
        tag["sha256"] = "0" * 64
    raw = canonical_bytes(tag)
    main = document.artifact.replace(sha256=sha256_hex(raw), bytes_len=len(raw))
    blobs = {**document.blobs, main.sha256: raw}
    if mutate == "undeclared_digest":
        blobs[tag["sha256"]] = b"binary"
    with pytest.raises(NodeError):
        decode_document(main, list(document.byte_artifacts), blobs)


@pytest.mark.parametrize("target", ["database", "execution_directory", "node_file"])
def test_recorder_rejects_symlinked_storage_without_modifying_target(tmp_path, target):
    root = tmp_path / "journal"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_bytes(b"untouched")
    signer = LocalSigner.generate()
    if target == "database":
        (root / "state.sqlite").symlink_to(sentinel)
        with pytest.raises(VatStateError, match="symlink"):
            VatRecorder(root, signer)
    else:
        with VatRecorder(root, signer) as recorder:
            result = record_computation(recorder, sum, [1, 2])
            path = root / result.execution_id
            if target == "execution_directory":
                path.rename(root / "original-execution")
                path.symlink_to(outside, target_is_directory=True)
            else:
                (path / "node.json").rename(path / "original-node.json")
                (path / "node.json").symlink_to(sentinel)
            with pytest.raises(VatStateError, match="symlink"):
                recorder.completed(result.execution_id)
    assert sentinel.read_bytes() == b"untouched"
