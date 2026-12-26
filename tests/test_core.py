from role_label_matcher.core import (
    Resource, Role, match, match_any, run_demo, run_evaluation,
)


def role(**kw):
    base = dict(name="staging-dev", logins=("priya", "sam"),
                node_labels={"env": "staging", "team": "payments"},
                deny_labels={"sensitivity": "restricted"})
    base.update(kw)
    return Role(**base)


def node(**labels):
    base = {"env": "staging", "team": "payments"}
    base.update(labels)
    return Resource("node-1", base)


def test_matching_labels_and_login_allowed():
    verdict = match(role(), node(), "priya")
    assert verdict.allowed and verdict.matched_role == "staging-dev"


def test_label_value_mismatch_denied():
    verdict = match(role(), node(env="prod"), "priya")
    assert not verdict.allowed and verdict.reason == "label_mismatch:env"


def test_second_label_mismatch_denied():
    assert not match(role(), node(team="search"), "priya").allowed


def test_missing_label_denied():
    verdict = match(role(), Resource("n", {"env": "staging"}), "priya")
    assert not verdict.allowed and verdict.reason == "missing_label:team"


def test_no_labels_on_resource_denied():
    assert not match(role(), Resource("n", {}), "priya").allowed


def test_deny_label_overrides_allow():
    verdict = match(role(), node(sensitivity="restricted"), "priya")
    assert not verdict.allowed and verdict.reason == "denied_label:sensitivity"


def test_deny_label_absent_does_not_block():
    assert match(role(), node(sensitivity="internal"), "priya").allowed


def test_login_not_on_role_denied():
    verdict = match(role(), node(), "mallory")
    assert not verdict.allowed and verdict.reason == "login_not_allowed"


def test_absent_login_denied():
    assert match(role(), node(), "").reason == "absent_login"
    assert match(role(), node(), None).reason == "absent_login"


def test_absent_role_denied():
    assert match(None, node(), "priya").reason == "absent_role"


def test_absent_resource_denied():
    assert match(role(), None, "priya").reason == "absent_resource"


def test_empty_label_rules_default_deny():
    empty = role(node_labels={})
    verdict = match(empty, node(), "priya")
    assert not verdict.allowed and verdict.reason == "no_label_rules_default_deny"


def test_wildcard_pattern_matches_value():
    wild = role(node_labels={"env": "stag*", "team": "payments"})
    assert match(wild, node(), "sam").allowed


def test_wildcard_does_not_match_missing_label():
    wild = role(node_labels={"env": "*", "team": "payments"})
    assert not match(wild, Resource("n", {"team": "payments"}), "priya").allowed


def test_case_sensitive_label_match():
    assert not match(role(), node(env="Staging"), "priya").allowed


def test_extra_resource_labels_are_fine():
    assert match(role(), node(region="us-east", owner="payments"), "priya").allowed


def test_match_any_allows_when_one_role_matches():
    other = role(name="prod-ops", node_labels={"env": "prod"})
    verdict = match_any([other, role()], node(), "priya")
    assert verdict.allowed and verdict.matched_role == "staging-dev"


def test_match_any_denies_when_none_match():
    other = role(name="prod-ops", node_labels={"env": "prod"})
    assert not match_any([other], node(), "priya").allowed


def test_match_any_empty_roles_default_deny():
    assert match_any([], node(), "priya").reason == "no_roles_default_deny"
    assert match_any(None, node(), "priya").allowed is False


def test_demo_and_evaluation_gate_pass():
    assert run_demo()["prod_node"] == "label_mismatch:env"
    assert all(ok for _, ok in run_evaluation())
