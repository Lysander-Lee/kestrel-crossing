import sys
from contextlib import contextmanager

import pytest

from pvm.adapters.secrets import (
    SecretConflict,
    SecretRef,
    SecretUnavailable,
    WindowsDpapiSecretStore,
    _KeychainRecords,
    _NativeSecretStore,
    _address,
    open_macos_keychain_store,
    open_windows_dpapi_store,
)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_dpapi_store_keeps_pending_and_revoked_versions_across_reopens(tmp_path):
    directory = tmp_path / "private"
    secret = b"synthetic\x00windows\xfffixture"
    ref = SecretRef("../synthetic-with-slashes/fixture", 2, "api_token")
    previous = SecretRef(ref.logical_key_id, 1, "api_token")
    store = WindowsDpapiSecretStore(directory)
    store.create(previous, size=16)
    store.create(previous, size=16)
    store.put_pending(ref, secret)
    store.put_pending(ref, secret)
    with pytest.raises(SecretConflict):
        store.put_pending(ref, b"synthetic-but-different")

    store = WindowsDpapiSecretStore(directory)
    assert store.enumerate_refs() == (previous, ref)
    assert store.status(ref) == "pending"
    with pytest.raises(SecretUnavailable):
        store.get(ref)
    store.commit(ref)
    store.commit(ref)

    store = WindowsDpapiSecretStore(directory)
    assert store.get(ref) == secret
    for path in directory.glob("*.dpapi"):
        assert secret not in path.read_bytes()
    record_path = directory / (_address(ref) + ".dpapi")
    blob = record_path.read_bytes()
    prior_ciphertext = blob[4 + int.from_bytes(blob[:4], "little"):]
    assert prior_ciphertext
    store.revoke_local(ref)
    store.revoke_local(ref)
    blob = record_path.read_bytes()
    assert prior_ciphertext not in blob
    assert 4 + int.from_bytes(blob[:4], "little") == len(blob)

    store = WindowsDpapiSecretStore(directory)
    assert store.status(ref) == "revoked"
    assert store.enumerate_refs() == (previous, ref)
    with pytest.raises(SecretUnavailable):
        store.get(ref)
    with pytest.raises(SecretConflict):
        store.commit(ref)
    with pytest.raises(SecretConflict):
        store.put_pending(ref, secret)
    with pytest.raises(SecretConflict):
        store.create(ref)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_dpapi_store_refuses_public_directory_and_moved_records(tmp_path):
    open_directory = tmp_path / "open"
    open_directory.mkdir(mode=0o777)
    with pytest.raises(SecretUnavailable, match="private ACL"):
        open_windows_dpapi_store(open_directory)

    directory = tmp_path / "private"
    store = WindowsDpapiSecretStore(directory)
    store.put_pending(SecretRef("fixture", 1, "api_token"), b"synthetic")
    (path,) = directory.glob("*.dpapi")
    path.rename(directory / ("0" * 64 + ".dpapi"))
    with pytest.raises(SecretUnavailable, match="could not be verified"):
        store.enumerate_refs()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_dpapi_store_retry_preserves_old_state_after_failed_replace(tmp_path, monkeypatch):
    def fail_replace(_source, _destination):
        raise OSError("synthetic replacement failure")

    directory = tmp_path / "private"
    store = WindowsDpapiSecretStore(directory)
    ref = SecretRef("synthetic-retry", 1, "api_token")
    store.put_pending(ref, b"synthetic")
    with monkeypatch.context() as patch:
        patch.setattr("pvm.adapters.secrets.os.replace", fail_replace)
        with pytest.raises(SecretUnavailable):
            store.commit(ref)
    assert WindowsDpapiSecretStore(directory).status(ref) == "pending"
    store.commit(ref)
    assert store.get(ref) == b"synthetic"


class _FixtureKeychain:
    def __init__(self):
        self.items = {}
        self.value_reads = 0
        self.accessible = True

    @contextmanager
    def session(self):
        if not self.accessible:
            raise SecretUnavailable("fixture Keychain is locked")
        yield 1

    def attributes(self, keychain, account):
        assert keychain == 1
        return [
            (key, metadata) for key, (metadata, value) in self.items.items()
            if account is None or key == account
        ]

    def value(self, keychain, account):
        assert keychain == 1
        self.value_reads += 1
        return self.items[account][1]

    def save(self, keychain, account, metadata, value, *, create):
        assert keychain == 1
        assert create == (account not in self.items)
        if value is None:
            value = self.items[account][1]
        self.items[account] = metadata, value


@pytest.mark.skipif(sys.platform == "darwin", reason="non-Darwin platform guard")
def test_macos_store_factory_fails_closed_off_platform():
    with pytest.raises(SecretUnavailable, match="unavailable on this platform"):
        open_macos_keychain_store()


def test_keychain_lifecycle_uses_metadata_only_for_enumeration_and_replaces_revoked_value(tmp_path):
    class FixtureRecords(_KeychainRecords):
        @contextmanager
        def locked(self):
            with self._api.session() as keychain:
                self._keychain = keychain
                try:
                    yield
                finally:
                    self._keychain = None

    keychain = _FixtureKeychain()
    store = _NativeSecretStore(FixtureRecords(keychain, tmp_path))
    ref = SecretRef("synthetic-macos", 1, "api_token")
    fixture = b"\x00synthetic-macos\xff"
    store.put_pending(ref, fixture)
    assert store.enumerate_refs() == (ref,)
    with pytest.raises(SecretUnavailable):
        store.get(ref)
    assert keychain.value_reads == 0

    store.commit(ref)
    assert store.get(ref) == fixture
    keychain.accessible = False
    with pytest.raises(SecretUnavailable, match="locked"):
        store.revoke_local(ref)
    keychain.accessible = True
    assert store.get(ref) == fixture

    store.revoke_local(ref)
    assert store.status(ref) == "revoked"
    assert all(value != fixture for _, value in keychain.items.values())
    assert store.enumerate_refs() == (ref,)
    with pytest.raises(SecretConflict):
        store.commit(ref)
