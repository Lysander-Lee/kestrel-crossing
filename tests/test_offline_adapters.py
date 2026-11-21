import base64
import sys

import pytest

from pvm.adapters.offline import ManualProvider, wireguard_config_summary
from pvm.adapters.secrets import FakeSecretStore, SecretRef, SecretUnavailable, WindowsDpapiProtector
from pvm.domain import ObservationUnavailable, ensure_fresh


def test_manual_provider_keeps_external_actions_manual(tmp_path):
    provider = ManualProvider(tmp_path, ttl=10)
    assert provider.capabilities()["managed_delete"] is False
    assert provider.plan("destroy", "old")["status"] == "manual_action_required"
    provider.register(
        "old", {"instance_id": "fixture-a"}, "192.0.2.1", "SHA256:synthetic",
        observed_at=20, operation_id="manual-fixture",
    )
    ensure_fresh(provider.inspect("old", now=29), now=29)
    with pytest.raises(ObservationUnavailable, match="expired"):
        ensure_fresh(provider.inspect("old", now=30), now=30)


def test_wireguard_summary_redacts_key_and_rejects_overlapping_routes():
    key = base64.b64encode(bytes(range(32))).decode("ascii")
    summary = wireguard_config_summary(
        endpoint="vpn.example.invalid:51820", node_public_key=key, peers={"phone": ["192.0.2.1/32"]},
    )
    assert key not in str(summary)
    assert summary["node_fingerprint"].startswith("sha256:")
    with pytest.raises(ValueError, match="overlapping"):
        wireguard_config_summary(
            endpoint="vpn.example.invalid:51820", node_public_key=key,
            peers={"phone": ["192.0.2.0/24"], "desktop": ["192.0.2.1/32"]},
        )


def test_secret_fixture_refuses_pending_and_revoked_material():
    store = FakeSecretStore()
    key = SecretRef("synthetic-ref", 1, "api_token")
    store.put_pending(key, b"synthetic-placeholder")
    with pytest.raises(SecretUnavailable):
        store.get(key)
    store.commit(key)
    assert store.get(key) == b"synthetic-placeholder"
    store.revoke_local(key)
    with pytest.raises(SecretUnavailable):
        store.get(key)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")
def test_dpapi_round_trips_synthetic_bytes_only():
    protector = WindowsDpapiProtector()
    marker = b"pvm-fixture-bytes"
    ciphertext = protector.protect(marker)
    assert ciphertext != marker and marker not in ciphertext
    assert protector.unprotect(ciphertext) == marker
