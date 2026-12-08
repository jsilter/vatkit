import stat

import pytest

from vatkit.keys import generate_key, load_private, save_private


def test_saved_private_key_is_owner_only_and_preserves_signing_identity(tmp_path):
    path = tmp_path / "recorder.key"
    key = generate_key()
    save_private(key, path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    message = b"recorder identity check"
    key.public_key().verify(load_private(path).sign(message), message)


def test_saving_another_private_key_preserves_existing_file(tmp_path):
    path = tmp_path / "recorder.key"
    save_private(generate_key(), path)
    original = path.read_bytes()

    with pytest.raises(FileExistsError):
        save_private(generate_key(), path)
    assert path.read_bytes() == original


def test_truncated_private_key_is_rejected(tmp_path):
    path = tmp_path / "recorder.key"
    save_private(generate_key(), path)
    path.write_bytes(path.read_bytes()[:-1])

    with pytest.raises(ValueError):
        load_private(path)
