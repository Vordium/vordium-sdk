"""A revoked agent is never registered again: the network switches a revoked agent back on when it is registered again,
so ``registration()`` needs the agent's record read right before signing and refuses one that was ever revoked.
A live agent may be registered again (renew / extend); the network's ``found: false`` is a new agent. Offline."""

import pytest

from vordium import AgentWasRevoked, agent_ops, read_agent_record, registration, rollb, was_revoked

G = "2c1c0679fa6ab8358f1d3e8d294a8d1c73ac2e2caf9079f1216abedc3d9fdf4f"
BOUND = rollb.SigningPhase(kind="genesis-bound", H=6_000_000, head=6_000_001, genesis=G)
OWNER = "0x" + "1" * 40
AGENT = "0x" + "a" * 40
LIVE = {"found": True, "agent": AGENT, "status": "active", "expires_ms": 9_000_000_000_000,
        "revoked_at_ms": None, "revoked_height": None}


def reg(record):
    return registration(OWNER, AGENT, "strategy: grid", 9_000_000_000_000, 7, BOUND, name="Grid bot", record=record)


@pytest.mark.parametrize("record", [
    dict(LIVE, status="revoked", revoked_at_ms=1_764_000_000_000, revoked_height=300_000_000),
    dict(LIVE, revoked_at_ms=1_764_000_000_000),            # the time alone is enough, whatever the status says
    dict(LIVE, revoked_height=12),
    dict(LIVE, revoked=True),
    dict(LIVE, status="Revoked"),
])
def test_a_revoked_agent_is_refused(record):
    assert was_revoked(record)
    with pytest.raises(AgentWasRevoked) as e:
        reg(record)
    assert "make a new key" in str(e.value) and "Nothing was signed" in str(e.value) and e.value.agent == AGENT


@pytest.mark.parametrize("record", [LIVE, {"found": False, "agent": AGENT}, dict(LIVE, status="expired", expires_ms=1),
                                    dict(LIVE, revoked_at_ms=0), dict(LIVE, revoked_at_ms=""), {"found": False, "revoked_height": 5}])
def test_a_live_new_or_ended_agent_may_be_registered(record):
    assert not was_revoked(record)
    op, value = reg(record)
    assert op == "RegisterAgentV2" and value["agent"] == AGENT


def test_the_record_is_required_and_must_be_read():
    with pytest.raises(ValueError, match="needs the agent's record"):
        registration(OWNER, AGENT, "m", 1, 7, BOUND, name="Grid bot")
    for bad in (None, "x", 5, []):
        with pytest.raises(ValueError, match="could not be read"):
            reg(bad)


def test_the_refusal_comes_before_the_format_check():
    # even in a window where nothing may be signed, a revoked agent is named as such
    paused = rollb.SigningPhase(kind="unknown", reason="x")
    with pytest.raises(AgentWasRevoked):
        registration(OWNER, AGENT, "m", 1, 7, paused, name="Grid bot", record=dict(LIVE, revoked=True))


def test_read_agent_record_reads_or_refuses(monkeypatch):
    seen = []
    monkeypatch.setattr(rollb, "_get_json", lambda url, timeout: seen.append(url) or dict(LIVE))
    assert read_agent_record(OWNER, AGENT, rest="https://rpc.example/") == LIVE
    assert seen == [f"https://rpc.example/agents/{OWNER}/{AGENT}"]

    def boom(url, timeout):
        raise OSError("down")
    monkeypatch.setattr(rollb, "_get_json", boom)
    with pytest.raises(ValueError, match="could not be read"):
        read_agent_record(OWNER, AGENT, rest="https://rpc.example")
    monkeypatch.setattr(rollb, "_get_json", lambda url, timeout: ["not", "a", "record"])
    with pytest.raises(ValueError, match="not a record"):
        read_agent_record(OWNER, AGENT, rest="https://rpc.example")


def test_exports():
    assert agent_ops.AgentWasRevoked is AgentWasRevoked and issubclass(AgentWasRevoked, ValueError)
