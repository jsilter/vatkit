"""Verify the recorder's ML-DSA-87 output using independently loaded public evidence."""

import base64

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PublicKey

from vatkit import LocalSigner, Role, TrustBundle, VatRecorder, VatResult, vat
from vatkit._model import ValidationError
from vatkit.keys import load_private, save_private
from vatkit.node import pae


def test_saved_record_verifies_with_an_independent_mldsa87_verifier(tmp_path):
    @vat
    def square(value):
        return value * value

    signer = LocalSigner.generate()
    trust_path = tmp_path / "trust.json"
    result_path = tmp_path / "result.json"
    TrustBundle.of(signer).save(trust_path)
    with VatRecorder(tmp_path / "journal", signer) as recorder:
        square.with_recorder(recorder).call(3).save(result_path)

    trust = TrustBundle.load(trust_path)
    result = VatResult.load(result_path, trust=trust)
    assert result.value == 9
    entry, = trust.entries
    assert entry.algorithm == "ML-DSA-87"
    verifier = MLDSA87PublicKey.from_public_bytes(base64.b64decode(entry.public_key, validate=True))
    signature = base64.b64decode(result.node.signatures[0].sig, validate=True)
    payload = base64.b64decode(result.node.payload, validate=True)
    verifier.verify(signature, pae(result.node.payload_type, payload))
    with pytest.raises(InvalidSignature):
        verifier.verify(signature, pae(result.node.payload_type, payload + b" "))
    with pytest.raises(InvalidSignature):
        verifier.verify(signature, pae("application/json", payload))


def test_other_parameter_sets_are_rejected(tmp_path):
    other = MLDSA65PrivateKey.generate()
    with pytest.raises(TypeError, match="ML-DSA-87"):
        LocalSigner(Role.RECORDER, other)
    path = tmp_path / "other.key"
    with pytest.raises(TypeError, match="ML-DSA-87"):
        save_private(other, path)
    assert not path.exists()
    path.write_bytes(other.private_bytes(serialization.Encoding.DER,
                                         serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    with pytest.raises(ValueError, match="ML-DSA-87"):
        load_private(path)

    entry, = TrustBundle.of(LocalSigner.generate()).entries
    with pytest.raises(ValidationError):
        entry.replace(algorithm="ML-DSA-65")
    with pytest.raises(ValidationError, match="ML-DSA-87"):
        entry.replace(public_key=base64.b64encode(other.public_key().public_bytes_raw()).decode())
