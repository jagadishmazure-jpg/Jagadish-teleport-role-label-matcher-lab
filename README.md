# Teleport Role Label Matcher Lab

By Aventure Cloud.

> **Fictional, offline simulation.** Every user, host, credential, and
> resource here is invented. This lab simulates one idea inspired by
> identity-based infrastructure access (the problem space Teleport works
> in). It is **not** Teleport, does not use Teleport code or APIs, does not
> connect to any real system, and is **not production software**. Nothing
> is deployed.

## Recruiter summary

Access follows labels, not hand-maintained host lists: a role says which node labels and logins it may reach, and every label must match. This lab simulates that matcher fail-closed, including deny labels that override allows and a default-deny when a role has no label rules at all.

Proof from a real local run: **20 tests pass**, the demo exits 0, and the
evaluation gate prints `EVALUATION GATE: PASS`. These are regression
checks on synthetic scenarios, not real-world performance or security
claims.

## How it works

1. A fictional `Role` carries allowed logins, required node-label patterns (glob), and deny-label patterns.
2. `match` checks login first, then deny labels, then requires every allow pattern to match a present label.
3. `match_any` allows only if at least one role fully matches; an empty role list denies.

## Security gates tested (bypass / reject / absent)

- Label value mismatch denied; missing label denied (absent is not a match).
- Deny label overrides an otherwise matching allow rule.
- Role with no label rules denies by default instead of matching everything.
- Login not listed on the role denied even when labels match.
- Absent role, absent resource, and empty role list all denied.
- Wildcard patterns match only within their label, never across missing labels.

Every gate is tested three ways where it applies: the allowed path, a
rejected path, an absent/missing input path, and a bypass attempt (for
example tampering, casing tricks, self-approval, or a claimed approval
flag that the code deliberately ignores).

## How to run

Offline, Python standard library only, no network, no deployment:

```bash
python3 -m pytest -q                 # 20 tests
python3 scripts/demo.py              # end-to-end fictional scenario
python3 scripts/evaluation_gate.py   # prints EVALUATION GATE: PASS
```

Requires Python 3.11+ and pytest for the tests. The lab code itself has
zero third-party dependencies.

## Honest limits

- Simulation, not production: in-memory state only, no persistence, no
  network, no real cryptography, no real identity provider.
- Glob matching is a simplification of real label-expression languages; no regex, no label inheritance, no cluster trust.
- A green test suite here proves the simulated rules behave as written;
  it does not prove any real deployment is secure.

## Built vs planned

| Item | Status |
| --- | --- |
| Simulated core logic with fail-closed gates | Built |
| 20 tests (allowed / reject / absent / bypass) | Built |
| Demo script and evaluation gate script | Built |
| Real Teleport / IdP / cloud integration | Planned, not built |
| Persistence, networking, production hardening | Planned, not built |
