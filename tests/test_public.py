"""Public acceptance tests for MQTT bridge admission."""

from __future__ import annotations

import pytest

from mqttbridge import (
    STAGES,
    check_client,
    compile_bridge,
    open_session,
    profile,
    route_message,
    run_bridge,
    select_topic,
    settle_qos,
)

HUB = "bridge.example"
CLIENT = "client_abc"


def doc(**over):
    raw = {
        "hub": HUB,
        "rules": [
            {
                "principal": CLIENT,
                "publish": ["a/+", "b/#"],
                "subscribe": ["a/#", "c/+"],
            }
        ],
        "max_qos": 1,
        "session_expiry": 600,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {"mode": "publish", "topic": "a/b", "qos": 1, "clean_start": True, "last_seen": None}
    raw.update(over)
    return raw


def cliented(**over):
    return check_client(compile_bridge(doc(**over)), CLIENT)


def topiced(**over):
    return select_topic(cliented(), req(**over))


def qosed(**over):
    return settle_qos(topiced(**over), req(**over))


def sessioned(**over):
    return open_session(qosed(**over), req(**over), 1000)


def test_bridge_table_and_rule_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["qos"] == [0, 2] and front["session"] == [0, 86400]
    assert compile_bridge(doc())["state"] == "configured"

    many = [doc()["rules"][0], dict(doc()["rules"][0], principal="client_abd")] + [
        dict(doc()["rules"][0], principal="client_abe"),
        dict(doc()["rules"][0], principal="client_abf"),
    ]
    with pytest.raises(ValueError):
        compile_bridge(doc(rules=many))
    with pytest.raises(ValueError):
        compile_bridge(doc(rules=[doc()["rules"][0], doc()["rules"][0]]))


def test_filter_grammar_keeps_hash_last():
    with pytest.raises(ValueError):
        compile_bridge(doc(rules=[{"principal": CLIENT, "publish": ["a/#/b"], "subscribe": ["a/#"]}]))
    good = compile_bridge(doc(rules=[{"principal": CLIENT, "publish": ["a/#"], "subscribe": ["c/+"]}]))
    assert good["state"] == "configured"


def test_publish_uses_a_concrete_topic_and_wildcard_acls():
    with pytest.raises(ValueError):
        topiced(topic="a/+")

    matched = topiced(topic="a/b")
    assert matched["state"] == "topiced" and matched["topic"] == "a/b"
    assert matched["stages"] == list(STAGES[:3])

    deep = topiced(topic="a/b/c")
    assert deep["state"] == "skipped" and deep["reason"] == "publish"


def test_subscription_may_narrow_but_not_widen():
    narrow = topiced(mode="subscribe", topic="a/b/c")
    assert narrow["state"] == "topiced"
    assert narrow["topic"] == "a/b/c"

    wider = topiced(mode="subscribe", topic="#")
    assert wider["state"] == "skipped" and wider["reason"] == "subscribe"


def test_qos_is_downgraded_and_the_session_expires():
    state = qosed(qos=2)
    assert state["state"] == "qosed" and state["granted"] == 1
    assert state["requested"] == 2

    live = open_session(state, req(clean_start=True), 1000)
    assert live["expires_at"] == 1600 and live["resumed"] is False

    routed = route_message(live, 1000)
    assert routed["state"] == "routed" and routed["stages"] == list(STAGES)
    assert routed["handle"].startswith("mqtt_") and len(routed["digest"]) == 20
    whole = run_bridge(doc(), CLIENT, req(qos=2), 1000)
    assert whole["state"] == "routed" and whole["granted"] == 1