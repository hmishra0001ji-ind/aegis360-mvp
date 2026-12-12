from fastapi.testclient import TestClient
from app.main import app


client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_gate_endpoint_blocks_unknown():
    r = client.post("/gate", json={"statuses": ["PASS", "UNKNOWN"]})
    assert r.status_code == 200
    assert r.json()["decision"] == "BLOCK"


def test_authz_endpoint_blocks_bola():
    r = client.post("/checks/authz-owner", json={"actor_user_id": "u1", "owner_user_id": "u2", "policy_exists": True})
    assert r.status_code == 200
    body = r.json()
    assert body["allowed"] is False
    assert body["status"] == "FAIL"
