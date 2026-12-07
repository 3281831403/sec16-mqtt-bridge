"""MQTT 5 bridge admission.

Six ordered stages: config, client, topic, qos, session, route. Topic filters
use the wildcard grammar, publishing needs a concrete topic, and subscriptions
may narrow an allowed filter but never widen it.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid bridge request"
STAGES = ("config", "client", "topic", "qos", "session", "route")
HUB = re.compile(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$")
PRINCIPAL = re.compile(r"^client_[a-z0-9]{3,16}$")
LEVEL = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
GROUP = re.compile(r"^[a-z0-9]{1,16}$")
MAX_RULES = 3
MAX_FILTERS = 3
MAX_LEVELS = 8
MAX_QOS = 2
MAX_SESSION = 86400
MAX_DEPTH = 10 ** 9


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _filter(value):
    text = _text(value, 96)
    levels = text.split("/")
    if len(levels) > MAX_LEVELS:
        _fail()
    for index, level in enumerate(levels):
        if level == "":
            _fail()
        if level == "#" and index != len(levels) - 1:
            _fail()
        if "+" in level and level != "+":
            _fail()
        if "#" in level and level != "#":
            _fail()
        if level not in ("+", "#") and LEVEL.match(level) is None:
            _fail()
    return text


def _match(filt, topic):
    levels = filt.split("/")
    pieces = topic.split("/")
    if levels[-1] == "#":
        if len(pieces) < len(levels) - 1:
            return False
        levels = levels[:-1]
    elif len(levels) != len(pieces):
        return False
    for left, right in zip(levels, pieces):
        if left == "+":
            continue
        if left != right:
            return False
    return True


def _covers(allowed, requested):
    left = allowed.split("/")
    right = requested.split("/")
    index = 0
    while index < len(left):
        if left[index] == "#":
            return True
        if index >= len(right):
            return False
        if left[index] == "+":
            index += 1
            continue
        if right[index] != left[index]:
            return False
        index += 1
    return len(right) == len(left)


def _shared(topic):
    if not topic.startswith("$share/"):
        return None, topic
    parts = topic.split("/")
    if len(parts) < 4:
        _fail()
    group = parts[1]
    if GROUP.match(group) is None:
        _fail()
    return group, "/".join(parts[2:])


def profile():
    """Report the stage order, wildcard grammar and numeric bounds."""
    return {
        "stages": list(STAGES),
        "wildcards": ["+", "#"],
        "qos": [0, MAX_QOS],
        "session": [0, MAX_SESSION],
        "levels": [1, MAX_LEVELS],
    }


def compile_bridge(document):
    """Validate one bridge document and freeze its ACL."""
    raw = _exact(document, ("hub", "rules", "max_qos", "session_expiry"))
    hub = _text(raw["hub"], 128)
    if HUB.match(hub) is None or hub != hub.lower():
        _fail()
    rules = []
    for item in _items(raw["rules"], 1, MAX_RULES):
        entry = _exact(item, ("principal", "publish", "subscribe"))
        principal = _text(entry["principal"], 32)
        if PRINCIPAL.match(principal) is None:
            _fail()
        if any(seen["principal"] == principal for seen in rules):
            _fail()
        publish = []
        for value in _items(entry["publish"], 1, MAX_FILTERS):
            publish.append(_filter(value))
        subscribe = []
        for value in _items(entry["subscribe"], 1, MAX_FILTERS):
            subscribe.append(_filter(value))
        rules.append({"principal": principal, "publish": publish, "subscribe": subscribe})
    qos = _int(raw["max_qos"], 0, MAX_QOS)
    expiry = _int(raw["session_expiry"], 0, MAX_SESSION)
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "hub": hub,
        "rules": rules,
        "max_qos": qos,
        "session_expiry": expiry,
    }


def check_client(configured, client):
    """Find the ACL entry of the connecting principal."""
    if configured.get("state") != "configured":
        return configured
    principal = _text(client, 32)
    if PRINCIPAL.match(principal) is None:
        _fail()
    known = None
    for item in configured["rules"]:
        if item["principal"] == principal:
            known = item
    if known is None:
        return _skip("client", "unknown")
    state = dict(configured)
    state.update(
        {
            "state": "cliented",
            "stage": "client",
            "stages": list(STAGES[:2]),
            "principal": principal,
            "rule": known,
        }
    )
    return state


def select_topic(cliented, request):
    """Authorize a publish topic or a subscribe filter."""
    if cliented.get("state") != "cliented":
        return cliented
    body = _exact(request, ("mode", "topic", "qos", "clean_start", "last_seen"))
    mode = body["mode"]
    if mode not in ("publish", "subscribe"):
        _fail()
    text = _text(body["topic"], 96)
    rule = cliented["rule"]
    if mode == "publish":
        if "+" in text or "#" in text:
            _fail()
        if not any(_match(item, text) for item in rule["publish"]):
            return _skip("topic", "publish")
        group, topic = _shared(text)
    else:
        group, topic = _shared(text)
        _filter(topic)
        if not any(_covers(item, topic) for item in rule["subscribe"]):
            return _skip("topic", "subscribe")
    state = dict(cliented)
    state.update(
        {
            "state": "topiced",
            "stage": "topic",
            "stages": list(STAGES[:3]),
            "mode": mode,
            "topic": topic,
            "group": group,
        }
    )
    return state


def settle_qos(topiced, request):
    """Downgrade the requested QoS to the bridge ceiling."""
    if topiced.get("state") != "topiced":
        return topiced
    body = _exact(request, ("mode", "topic", "qos", "clean_start", "last_seen"))
    requested = _int(body["qos"], 0, MAX_QOS)
    granted = min(requested, topiced["max_qos"])
    state = dict(topiced)
    state.update(
        {
            "state": "qosed",
            "stage": "qos",
            "stages": list(STAGES[:4]),
            "requested": requested,
            "granted": granted,
        }
    )
    return state


def open_session(qosed, request, now):
    """Check the previous session age and derive the new expiry."""
    if qosed.get("state") != "qosed":
        return qosed
    body = _exact(request, ("mode", "topic", "qos", "clean_start", "last_seen"))
    if not isinstance(body["clean_start"], bool):
        _fail()
    stamp = _int(now, 0, MAX_DEPTH)
    previous = body["last_seen"]
    if body["clean_start"]:
        resumed = False
    else:
        if previous is None:
            return _skip("session", "missing")
        seen = _int(previous, 0, MAX_DEPTH)
        if stamp - seen > qosed["session_expiry"]:
            return _skip("session", "expired")
        resumed = True
    state = dict(qosed)
    state.update(
        {
            "state": "sessioned",
            "stage": "session",
            "stages": list(STAGES[:5]),
            "resumed": resumed,
            "expires_at": stamp + qosed["session_expiry"],
        }
    )
    return state


def route_message(sessioned, now):
    """Derive the bridge digest and the sticky shared-subscription target."""
    if sessioned.get("state") != "sessioned":
        return sessioned
    stamp = _int(now, 0, MAX_DEPTH)
    material = "|".join(
        [
            sessioned["hub"],
            sessioned["principal"],
            sessioned["topic"],
            str(sessioned["granted"]),
            sessioned["group"] or "-",
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    return {
        "state": "routed",
        "stage": "route",
        "stages": list(STAGES),
        "allowed": True,
        "handle": "mqtt_" + digest,
        "digest": digest,
        "hub": sessioned["hub"],
        "principal": sessioned["principal"],
        "mode": sessioned["mode"],
        "topic": sessioned["topic"],
        "group": sessioned["group"],
        "granted": sessioned["granted"],
        "resumed": sessioned["resumed"],
        "expires_at": sessioned["expires_at"],
        "sticky": hashlib.sha256(
            (sessioned["principal"] + sessioned["topic"]).encode("ascii")
        ).hexdigest()[:8],
        "routed_at": stamp,
    }


def run_bridge(document, client, request, now):
    """Drive config, client, topic, qos, session and route."""
    try:
        configured = compile_bridge(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_bridge")
    try:
        cliented = check_client(configured, client)
    except (ValueError, TypeError, KeyError):
        return _rejected("client", "malformed_client")
    if cliented["state"] != "cliented":
        return cliented
    try:
        topiced = select_topic(cliented, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("topic", "malformed_topic")
    if topiced["state"] != "topiced":
        return topiced
    try:
        qosed = settle_qos(topiced, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("qos", "malformed_qos")
    if qosed["state"] != "qosed":
        return qosed
    try:
        sessioned = open_session(qosed, request, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("session", "malformed_session")
    if sessioned["state"] != "sessioned":
        return sessioned
    try:
        return route_message(sessioned, now)
    except (ValueError, TypeError):
        return _rejected("route", "malformed_clock")