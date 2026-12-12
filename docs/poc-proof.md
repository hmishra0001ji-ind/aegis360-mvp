# PoC Proof (Local)

## What was tested
A small local proof script validated core Aegis-360 controls:

1. Owner can read own invoice
2. Member cannot read other user's invoice (BOLA blocked)
3. Missing policy is denied (fail-closed)
4. Only one redemption succeeds under concurrent attempts
5. Balance is not multiplied
6. Release passes when all statuses are PASS
7. Release blocks when any status is UNKNOWN
8. Release blocks when any status is FAIL
9. Authenticated response gets `no-store, private`
10. Personal-data response gets `no-store, private`
11. Public static response can be cacheable

## Result
**11/11 PASS**

## Command used
```powershell
python proof.py
```

## Meaning
This is a **PoC proof of key mechanisms**, not a full production proof. Full proof requires pilot deployment, real-flow evidence, before/after metrics, and authorized red-team retest.