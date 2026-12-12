from app.gate import gate_decision, authorize_owner_only


def test_gate_blocks_on_unknown():
    assert gate_decision(["PASS", "UNKNOWN"]) ["decision"] == "BLOCK"


def test_gate_blocks_on_fail():
    assert gate_decision(["PASS", "FAIL"]) ["decision"] == "BLOCK"


def test_gate_passes_when_all_pass():
    assert gate_decision(["PASS", "PASS"]) ["decision"] == "PASS"


def test_authz_owner_allows_owner():
    allowed, _ = authorize_owner_only("u1", "u1", True)
    assert allowed is True


def test_authz_owner_blocks_bola():
    allowed, reason = authorize_owner_only("u1", "u2", True)
    assert allowed is False
    assert "BOLA" in reason


def test_authz_fail_closed_missing_policy():
    allowed, reason = authorize_owner_only("u1", "u1", False)
    assert allowed is False
    assert "fail-closed" in reason
