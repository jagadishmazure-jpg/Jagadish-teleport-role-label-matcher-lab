"""Role-to-label matching simulation. By Aventure Cloud.

Fictional, offline, stdlib only. Default is deny: every required label
must be present and match, and deny labels override allows.
"""
import fnmatch
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Role:
    name: str
    logins: tuple = ()
    node_labels: dict = field(default_factory=dict)
    deny_labels: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Resource:
    name: str
    labels: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    matched_role: str | None = None


def match(role, resource, login) -> Decision:
    if role is None:
        return Decision(False, "absent_role")
    if resource is None:
        return Decision(False, "absent_resource")
    if not login or not str(login).strip():
        return Decision(False, "absent_login")
    if login not in role.logins:
        return Decision(False, "login_not_allowed")
    labels = resource.labels or {}
    for key, pattern in (role.deny_labels or {}).items():
        value = labels.get(key)
        if value is not None and fnmatch.fnmatchcase(str(value), str(pattern)):
            return Decision(False, f"denied_label:{key}")
    if not role.node_labels:
        return Decision(False, "no_label_rules_default_deny")
    for key, pattern in role.node_labels.items():
        if key not in labels:
            return Decision(False, f"missing_label:{key}")
        if not fnmatch.fnmatchcase(str(labels[key]), str(pattern)):
            return Decision(False, f"label_mismatch:{key}")
    return Decision(True, "allowed", matched_role=role.name)


def match_any(roles, resource, login) -> Decision:
    role_list = list(roles or [])
    if not role_list:
        return Decision(False, "no_roles_default_deny")
    reasons = []
    for role in role_list:
        verdict = match(role, resource, login)
        if verdict.allowed:
            return verdict
        reasons.append(verdict.reason)
    return Decision(False, "no_role_matched:" + ",".join(reasons))


def _sample():
    role = Role(
        name="staging-dev",
        logins=("priya", "sam"),
        node_labels={"env": "staging", "team": "payments"},
        deny_labels={"sensitivity": "restricted"},
    )
    good = Resource("node-1", {"env": "staging", "team": "payments"})
    prod = Resource("node-2", {"env": "prod", "team": "payments"})
    return role, good, prod


def run_demo() -> dict:
    role, good, prod = _sample()
    return {
        "role": role.name,
        "staging_node": match(role, good, "priya").reason,
        "prod_node": match(role, prod, "priya").reason,
        "unknown_login": match(role, good, "mallory").reason,
        "absent_role": match(None, good, "priya").reason,
    }


def run_evaluation() -> list:
    role, good, prod = _sample()
    restricted = Resource("node-3", {"env": "staging", "team": "payments",
                                     "sensitivity": "restricted"})
    empty_role = Role(name="empty", logins=("priya",), node_labels={})
    return [
        ("matching labels and login allowed", match(role, good, "priya").allowed),
        ("label mismatch denied", not match(role, prod, "priya").allowed),
        ("deny label overrides allow", not match(role, restricted, "priya").allowed),
        ("empty label rules default deny", not match(empty_role, good, "priya").allowed),
        ("absent role denied", not match(None, good, "priya").allowed),
        ("empty role list denied", not match_any([], good, "priya").allowed),
    ]
