"""Strict record parsing: the only path from untrusted JSON into protocol objects."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nodes import NOW
from vatkit._model import ValidationError, format_time
from vatkit.node import Artifact, ExecutionStatement, FunctionIdentity, NodeStatus
from vatkit.roles import LocalSigner, TrustBundle, TrustEntry

ARTIFACT = {"kind": "log", "name": "call.json", "sha256": "ab" * 32, "bytes_len": 3}


def test_round_trip_is_byte_stable():
    artifact = Artifact.from_json(ARTIFACT)
    assert artifact.to_json() == ARTIFACT
    assert Artifact.from_json(artifact.to_json()) == artifact


@pytest.mark.parametrize("change", [
    {"extra": 1}, {"bytes_len": True}, {"bytes_len": "3"}, {"bytes_len": 3.0}, {"bytes_len": -1},
    {"kind": "vat_node"}, {"sha256": "AB" * 32}, {"name": ""}, {"name": None},
])
def test_untrusted_json_is_never_coerced(change):
    with pytest.raises(ValidationError):
        Artifact.from_json({**ARTIFACT, **change})


def test_missing_required_field_is_rejected():
    with pytest.raises(ValidationError, match="missing"):
        Artifact.from_json({key: value for key, value in ARTIFACT.items() if key != "sha256"})


def statement(**changes):
    fields = dict(execution_id=str(uuid4()), status="succeeded",
                  function={"function_name": "f", "capture_version": "caller-observation/1",
                            "codec_version": "vat-json/1", "module": None, "qualname": None,
                            "source_sha256": None},
                  dispatched_at=format_time(NOW), recorded_at=format_time(NOW),
                  environment={"python": "3.11", "platform": "test"})
    return {**fields, **changes}


@pytest.mark.parametrize("stamp", ["2026-09-16T12:00:00Z", "2026-09-16T12:00:00.000000+00:00",
                                   "2026-09-16 12:00:00.000000Z", "2026-09-16T12:00:00.0000000Z"])
def test_timestamps_have_exactly_one_wire_form(stamp):
    with pytest.raises(ValidationError):
        ExecutionStatement.from_json(statement(recorded_at=stamp))


def test_uuid_must_be_canonical_lowercase():
    identifier = str(uuid4())
    ExecutionStatement.from_json(statement(execution_id=identifier))
    with pytest.raises(ValidationError):
        ExecutionStatement.from_json(statement(execution_id=identifier.upper()))


def test_in_memory_construction_requires_utc_and_exact_types():
    base = dict(execution_id=uuid4(), status=NodeStatus.SUCCEEDED,
                function=FunctionIdentity(function_name="f"), dispatched_at=NOW, recorded_at=NOW,
                environment={"python": "3.11", "platform": "test"})
    with pytest.raises(ValidationError):
        ExecutionStatement(**base)  # nested records are not built from dicts implicitly
    from vatkit.node import Environment
    base["environment"] = Environment(python="3.11", platform="test")
    ExecutionStatement(**base)
    for stamp in (NOW.replace(tzinfo=None), NOW.astimezone(timezone(timedelta(hours=2)))):
        with pytest.raises(ValidationError, match="UTC"):
            ExecutionStatement(**{**base, "recorded_at": stamp})
    with pytest.raises(ValidationError):
        ExecutionStatement(**{**base, "status": "succeeded"})


def test_records_are_immutable():
    artifact = Artifact.from_json(ARTIFACT)
    with pytest.raises(AttributeError):
        artifact.bytes_len = 4


def test_trust_entry_key_id_must_match_its_key():
    signer, other = LocalSigner.generate(), LocalSigner.generate()
    entry = TrustEntry.from_signer(signer)
    with pytest.raises(ValidationError, match="does not match"):
        entry.replace(keyid=other.keyid)
    with pytest.raises(ValidationError):
        TrustBundle(entries=[])
    loaded = TrustBundle.from_json(TrustBundle.of(signer).to_json())
    assert loaded.resolve(signer.keyid, entry.role)
