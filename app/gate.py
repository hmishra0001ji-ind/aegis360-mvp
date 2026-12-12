from typing import Iterable, Literal

Status = Literal["PASS", "FAIL", "UNKNOWN"]


def gate_decision(statuses: Iterable[Status]) -> dict:
    statuses = list(statuses)
    if not statuses:
        return {"decision": "BLOCK", "reason": "no evidence/statuses provided"}
    for s in statuses:
        if s == "FAIL":
            return {"decision": "BLOCK", "reason": "FAIL present"}
        if s == "UNKNOWN":
            return {"decision": "BLOCK", "reason": "UNKNOWN present (no silent pass)"}
    return {"decision": "PASS", "reason": "all statuses are PASS"}


def authorize_owner_only(actor_user_id: str, owner_user_id: str, policy_exists: bool) -> tuple[bool, str]:
    # Fail-closed: missing policy denies
    if not policy_exists:
        return False, "DENY: missing policy (fail-closed)"
    if actor_user_id != owner_user_id:
        return False, "DENY: not owner (BOLA blocked)"
    return True, "ALLOW: owner"
