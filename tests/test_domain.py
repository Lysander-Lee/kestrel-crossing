import pytest

from pvm.domain import ObservationUnavailable, PlanValidationError, build_plan, digest, verify_plan


def test_deterministic_diff_binds_preview_and_accepts_equivalent_samples():
    desired = {"enabled": True, "peers": ["z", "a"], "endpoint": "new.invalid:51820", "identity": "pub"}
    actual = {
        "resource": "node", "status": "known", "identity": "pub", "observed_at": 90, "expires_at": 290,
        "data": {**desired, "endpoint": "old.invalid:51820", "peers": ["z"]},
    }
    args = {"plan_id": "fixture", "epoch": 1, "resource": "node", "revision": 2, "now": 100}
    plan = build_plan(**args, desired=desired, actual=actual)
    same = build_plan(**args, desired={**desired, "peers": ["a", "z"]}, actual={**actual, "observed_at": 99})
    assert same == plan
    assert plan["risk"] == "R2"
    assert plan["changes"] == [
        {"field": "endpoint", "before": "old.invalid:51820", "after": "new.invalid:51820"},
        {"field": "peers", "before": ["z"], "after": ["a", "z"]},
    ]
    verify_plan(plan)
    tampered = {**plan, "changes": [plan["changes"][1]]}
    with pytest.raises(PlanValidationError, match="plan_digest_mismatch"):
        verify_plan(tampered)
    with pytest.raises(ObservationUnavailable, match="expired"):
        build_plan(**args, desired=desired, actual={**actual, "expires_at": 100})

    previous_fields = {key: value for key, value in plan.items() if key not in {"schema_version", "changes", "digest"}}
    verify_plan({**previous_fields, "digest": digest(previous_fields)})
