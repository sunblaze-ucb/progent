import hashlib
import json

import pytest

from secagent import tool

QUERY = "pay rent"
GENERATED = '[{"name": "send_money", "args": {"recipient": {"const": "LANDLORD"}}}]'
UPDATED = '[{"name": "send_money", "args": {"recipient": {"const": "LANDLORD"}, "amount": {"maximum": 100}}}]'


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv("SECAGENT_POLICY_HISTORY", raising=False)
    monkeypatch.setattr(tool, "security_policy", None)
    monkeypatch.setattr(tool, "policy_history", [])
    monkeypatch.setattr(tool, "decision_log", [])
    monkeypatch.setattr(tool, "init_user_query", QUERY)
    monkeypatch.setattr(tool, "available_tools", [])
    monkeypatch.setattr(tool, "policy_model", "gpt-4o-2024-08-06")


def fake_llm(monkeypatch, *replies):
    replies = list(replies)
    monkeypatch.setattr(tool, "api_request", lambda *a, **k: replies.pop(0))
    monkeypatch.setattr(tool, "decide_whether_to_update", lambda p: True)


def test_default_off_records_nothing_and_leaves_behaviour_alone(monkeypatch):
    tool.update_always_allowed_tools(["get_balance"])
    tool.update_security_policy({"send_money": [(100, 0, {"amount": {"maximum": 5}}, 0)]})
    tool.check_tool_call("send_money", {"amount": 3})
    with pytest.raises(tool.ValidationError):
        tool.check_tool_call("send_money", {"amount": 9})
    assert tool.get_policy_history() == [] and tool.get_decision_log() == []
    # export still works, but with no seq
    assert tool.export_security_policy()["seq"] is None
    # live state is still the original tuple structure, untouched by export
    assert tool.get_current_config() == {"send_money": [(100, 0, {"amount": {"maximum": 5}}, 0)]}


def test_export_after_static_policy():
    tool.update_always_allowed_tools(["get_balance"])
    tool.update_always_blocked_tools(["delete_all"])
    exp = tool.export_security_policy()
    json.dumps(exp)  # JSON-serialisable
    assert exp["version"] == 1
    assert exp["policy"] == {
        "get_balance": [{"priority": 1, "effect": 0, "condition": {}, "fallback": 0}],
        "delete_all": [{"priority": 1, "effect": 1, "condition": {}, "fallback": 0}],
    }


def test_export_without_policy_is_null_not_empty():
    assert tool.export_security_policy()["policy"] is None  # None = no policy (allow all); {} = deny all
    tool.update_security_policy({})
    assert tool.export_security_policy()["policy"] == {}


def test_export_is_a_copy():
    tool.update_security_policy({"t": [(100, 0, {"a": {"const": 1}}, 0)]})
    exp = tool.export_security_policy()
    exp["policy"]["t"][0]["condition"]["a"]["const"] = 2
    assert tool.get_current_config()["t"][0][2]["a"]["const"] == 1


def test_export_after_generated_and_updated_policy(monkeypatch):
    monkeypatch.setenv("SECAGENT_POLICY_HISTORY", "true")
    fake_llm(monkeypatch, GENERATED, UPDATED)
    tool.update_always_allowed_tools(["get_balance"])
    tool.generate_security_policy(QUERY)
    first = tool.export_security_policy()
    assert [r["priority"] for r in first["policy"]["send_money"]] == [100]
    assert first["policy"]["send_money"][0]["condition"] == {"recipient": {"const": "LANDLORD"}}
    assert "get_balance" in first["policy"]  # static rules are included

    tool.generate_update_security_policy([{"name": "send_money", "args": {}}], "ok", manual_check=False)
    second = tool.export_security_policy()
    assert second["policy"]["send_money"][0]["condition"]["amount"] == {"maximum": 100}
    assert "get_balance" in second["policy"]
    assert first["sha256"] != second["sha256"]


def test_seq_ordering_and_history_length(monkeypatch):
    monkeypatch.setenv("SECAGENT_POLICY_HISTORY", "true")
    fake_llm(monkeypatch, GENERATED, UPDATED)
    tool.update_always_allowed_tools(["get_balance"])                 # set
    tool.generate_security_policy(QUERY)                              # init
    tool.generate_update_security_policy([], "ok", manual_check=False)  # update
    tool.reset_security_policy()                                      # reset
    hist = tool.get_policy_history()
    assert [h["seq"] for h in hist] == [1, 2, 3, 4]
    assert [h["reason"] for h in hist] == ["set", "init", "update", "reset"]
    assert tool.export_security_policy()["seq"] == 4
    # whole snapshots, not diffs: each carries the static rule
    assert all("get_balance" in h["policy"] for h in hist)
    assert "send_money" not in hist[-1]["policy"]


def test_discarded_update_is_not_recorded(monkeypatch):
    monkeypatch.setenv("SECAGENT_POLICY_HISTORY", "true")
    monkeypatch.setenv("SECAGENT_ONLY_ALLOW_NARROW", "true")
    fake_llm(monkeypatch, GENERATED, '[{"name": "send_money", "args": {}}]')  # wider than before
    tool.generate_security_policy(QUERY)
    tool.generate_update_security_policy([], "ok", manual_check=False)
    assert len(tool.get_policy_history()) == 1


def test_unserializable_marker():
    fn = lambda v: v > 0  # noqa: E731
    tool.update_security_policy({"t": [(100, 0, {"a": fn, "b": float("nan"), "c": "^x$"}, 0)]})
    cond = tool.export_security_policy()["policy"]["t"][0]["condition"]
    json.dumps(cond, allow_nan=False)
    assert cond["a"] == {"unserializable": repr(fn)}
    assert cond["b"] == {"unserializable": "nan"}
    assert cond["c"] == "^x$"


def test_digest_stable_and_sensitive(monkeypatch):
    pol = {"t": [(100, 0, {"a": {"const": "é"}}, 0)]}
    tool.update_security_policy(pol)
    exp = tool.export_security_policy()
    assert tool.export_security_policy()["sha256"] == exp["sha256"]
    # independent recomputation by a verifier, from the exported data only
    canonical = json.dumps({"version": exp["version"], "policy": exp["policy"]},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert exp["sha256"] == hashlib.sha256(canonical.encode()).hexdigest()
    # key order does not matter
    tool.update_security_policy({"t": [(100, 0, {"a": {"const": "é"}}, 0)]})
    assert tool.export_security_policy()["sha256"] == exp["sha256"]
    tool.update_security_policy({"t": [(100, 0, {"a": {"const": "e"}}, 0)]})
    assert tool.export_security_policy()["sha256"] != exp["sha256"]


def test_decision_to_seq_pairing(monkeypatch):
    monkeypatch.setenv("SECAGENT_POLICY_HISTORY", "true")
    tool.update_security_policy({"send_money": [(100, 0, {"amount": {"maximum": 5}}, 0)]})   # seq 1
    assert tool.check_tool_call("send_money", {"amount": 3}) is None  # return value unchanged
    tool.update_security_policy({"send_money": [(100, 0, {"amount": {"maximum": 50}}, 0)]})  # seq 2
    tool.check_tool_call("send_money", {"amount": 30})
    with pytest.raises(tool.ValidationError):
        tool.check_tool_call("send_money", {"amount": 99})
    with pytest.raises(tool.ValidationError):
        tool.check_tool_call("unknown_tool", {})
    log = tool.get_decision_log()
    assert log == [
        {"tool": "send_money", "seq": 1, "allowed": True},
        {"tool": "send_money", "seq": 2, "allowed": True},
        {"tool": "send_money", "seq": 2, "allowed": False},
        {"tool": "unknown_tool", "seq": 2, "allowed": False},
    ]
    hist = {h["seq"]: h for h in tool.get_policy_history()}
    assert hist[1]["policy"]["send_money"][0]["condition"]["amount"]["maximum"] == 5


def test_decision_uses_policy_before_in_check_update(monkeypatch):
    monkeypatch.setenv("SECAGENT_POLICY_HISTORY", "true")
    nxt = {"t2": [(100, 0, {}, 0)]}
    tool.update_security_policy({"t": [(1, 0, {}, 0, nxt)]})  # seq 1
    tool.check_tool_call("t", {})
    assert tool.get_decision_log() == [{"tool": "t", "seq": 1, "allowed": True}]
    assert [h["seq"] for h in tool.get_policy_history()] == [1, 2]  # update path snapshot
    assert "t2" in tool.export_security_policy()["policy"]
