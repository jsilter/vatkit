"""Standalone node cryptography and the canonical value codec."""

from __future__ import annotations

import base64
import json

import pytest

from nodes import resign, signed_node, statement_and_blobs, trust
from vatkit.canon import canonical_bytes, sha256_hex
from vatkit.node import (NODE_PAYLOAD_TYPE, NodeError, NodeOutcome, NodeSignature, NodeStatus,
                         VatLimits, VatNode, decode_document, encode_document, node_result_value,
                         pae, verify_node)
from vatkit.roles import LocalSigner


def test_real_signature_and_blob_verification_round_trip(tmp_path):
    signer, node = signed_node()
    report = verify_node(node, trust(signer))
    assert report.outcome is NodeOutcome.OK
    assert report.node_id == sha256_hex(node.canonical_bytes()) == node.node_id
    assert node_result_value(node) == {"answer": 144, "raw": b"output"}
    signature = base64.b64decode(node.signatures[0].sig, validate=True)
    payload = base64.b64decode(node.payload, validate=True)
    signer.key.public_key().verify(signature, pae(NODE_PAYLOAD_TYPE, payload))
    path = tmp_path / "node.json"
    node.save(path)
    assert path.stat().st_mode & 0o077 == 0
    loaded = VatNode.load(path)
    assert loaded.canonical_bytes() == node.canonical_bytes()
    assert verify_node(loaded, trust(signer)).passed


def test_wrong_key_and_signature_mutation_are_bad_signatures():
    signer, node = signed_node()
    assert verify_node(node, trust(LocalSigner.generate())).outcome is NodeOutcome.BAD_SIGNATURE
    signature = bytearray(base64.b64decode(node.signatures[0].sig))
    signature[0] ^= 1
    changed = node.replace(signatures=[NodeSignature(keyid=signer.keyid,
                                                     sig=base64.b64encode(signature).decode())])
    assert verify_node(changed, trust(signer)).outcome is NodeOutcome.BAD_SIGNATURE


@pytest.mark.parametrize("mutation", ["blob", "extra_blob", "length", "noncanonical_payload"])
def test_signed_node_rejects_content_and_manifest_tampering(mutation):
    signer, node = signed_node()
    if mutation == "blob":
        digest = next(iter(node.blobs))
        changed = node.replace(blobs={**node.blobs, digest: base64.b64encode(b"changed").decode()})
    elif mutation == "extra_blob":
        changed = node.replace(blobs={**node.blobs, "00" * 32: base64.b64encode(b"extra").decode()})
    elif mutation == "length":
        statement = node.statement().to_json()
        statement["inputs"][0]["bytes_len"] += 1
        changed = resign(node, canonical_bytes(statement), signer)
    else:
        statement = node.statement().to_json()
        changed = resign(node, json.dumps(statement, indent=2).encode(), signer)
    assert verify_node(changed, trust(signer)).outcome is NodeOutcome.TAMPERED


def test_value_codec_round_trips_supported_values_and_extracts_bytes():
    value = {"none": None, "bool": True, "int": 2**53 - 1, "float": 1.25,
             "text": "β", "array": (1, b"bytes")}
    document = encode_document(value, "call.json")
    decoded = decode_document(document.artifact, list(document.byte_artifacts), document.blobs)
    assert decoded == {**value, "array": [1, b"bytes"]}
    assert canonical_bytes(document.encoded) == document.blobs[document.artifact.sha256]


def test_value_codec_deduplicates_identical_byte_values():
    document = encode_document([b"same", b"same"], "call.json")
    assert len(document.byte_artifacts) == 1
    assert decode_document(document.artifact, list(document.byte_artifacts), document.blobs) == [b"same", b"same"]


@pytest.mark.parametrize("factory", [
    lambda: float("nan"), lambda: float("inf"), lambda: 2**53, lambda: {1: "value"},
    lambda: {"$vat-forged": "x"}, lambda: {1, 2}, lambda: object(),
])
def test_value_codec_rejects_unsafe_or_noncanonical_types(factory):
    with pytest.raises(NodeError):
        encode_document(factory(), "call.json")


def test_value_codec_rejects_cycles_depth_count_and_size():
    cycle = []
    cycle.append(cycle)
    with pytest.raises(NodeError, match="Cyclic"):
        encode_document(cycle, "call.json")
    with pytest.raises(NodeError, match="depth or item"):
        encode_document([[[1]]], "call.json", limits=VatLimits(max_depth=1))
    with pytest.raises(NodeError, match="depth or item"):
        encode_document([1, 2], "call.json", limits=VatLimits(max_items=2))
    with pytest.raises(NodeError, match="per-blob"):
        encode_document(b"123", "call.json", limits=VatLimits(max_blob_bytes=2))
    with pytest.raises(NodeError, match="exceed"):
        encode_document("long", "call.json", limits=VatLimits(max_value_bytes=2))


def test_signing_enforces_portable_node_size_limit():
    statement, blobs = statement_and_blobs()
    with pytest.raises(NodeError, match="Canonical node"):
        VatNode.sign(statement, blobs, LocalSigner.generate(), limits=VatLimits(max_node_bytes=10))


def test_decoder_rejects_tag_smuggling_and_unreferenced_byte_artifacts():
    document = encode_document(b"value", "call.json")
    forged = {"$vat": "bytes/1", "sha256": document.byte_artifacts[0].sha256,
              "bytes_len": 5, "extra": True}
    raw = canonical_bytes(forged)
    main = document.artifact.replace(sha256=sha256_hex(raw), bytes_len=len(raw))
    blobs = {**document.blobs, main.sha256: raw}
    blobs.pop(document.artifact.sha256)
    with pytest.raises(NodeError, match="Malformed"):
        decode_document(main, list(document.byte_artifacts), blobs)
    plain = encode_document("no bytes", "call.json")
    with pytest.raises(NodeError, match="unreferenced"):
        decode_document(plain.artifact, list(document.byte_artifacts),
                        {**plain.blobs, **{a.sha256: document.blobs[a.sha256] for a in document.byte_artifacts}})


def test_node_loader_rejects_noncanonical_duplicate_and_symlink_files(tmp_path):
    _, node = signed_node()
    noncanonical = tmp_path / "pretty.json"
    noncanonical.write_text(json.dumps(node.to_json(), indent=2))
    with pytest.raises(NodeError, match="canonical"):
        VatNode.load(noncanonical)
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"node_format":"vatkit-node/1","node_format":"vatkit-node/1"}')
    with pytest.raises(ValueError, match="duplicate"):
        VatNode.load(duplicate)
    link = tmp_path / "link.json"
    link.symlink_to(noncanonical)
    with pytest.raises(NodeError, match="unsafe"):
        VatNode.load(link)


def test_failed_node_has_no_return_value_but_remains_verifiable():
    signer, node = signed_node(status=NodeStatus.FUNCTION_ERROR)
    assert verify_node(node, trust(signer)).passed
    with pytest.raises(NodeError, match="do not have"):
        node_result_value(node)
