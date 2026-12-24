#!/usr/bin/env python3
"""
WICK Settings Gateway 2.0
=========================
One governed doorway between your AI agents (WICK, JEET WICK, the Council
minds, CODER, ANALYST, any spawned sub-agent) and your Android phone settings.

What it does
------------
* Capability tokens (macaroons): every agent holds an HMAC-chained token. Any
  holder can narrow it for a sub-agent (offline, no server call), nobody can
  widen it. Expiry, read-only, target patterns, action lists and a hard
  delegation-depth cap are all enforced cryptographically.
* Per-agent profiles + schema-validated settings (type, range, enum).
* MASTER STOP: one file freezes every call. Only a human can resume.
* Rate limiting: a token bucket per root agent, shared by all its descendants,
  so a swarm cannot multiply its budget by spawning children.
* Flap detection: rapid back-and-forth changes quarantine the agent.
* Lockout guard: refuses changes that would sever the link (Wi-Fi off over
  wireless ADB, Wi-Fi and mobile data both off).
* Human-in-the-loop approvals, executed on approval, approvable from the
  CLI or the HTTP API (so your phone UI can do it).
* Confirm-or-revert: risky agent changes auto-revert unless the agent confirms
  it is still alive and in control.
* Undo journal for every change, with before/after values.
* Tamper-evident audit log: HMAC hash chain in SQLite, `verify` detects edits.
* HTTP API (stdlib, localhost by default, bearer tokens) for web front ends.
* Pluggable policy hooks, optional policy.json overrides, simulated device
  backend for development and tests.

Quick start
-----------
    python wick_settings.py status --agent WICK
    python wick_settings.py put system screen_brightness 120 --agent WICK
    python wick_settings.py mint JEET --ttl 3600           # prints a token
    python wick_settings.py serve --port 8787                # HTTP API
    python wick_settings.py stop "testing"                   # freeze everything
    python wick_settings.py resume                           # human only
    python wick_settings.py audit --tail 20 ; python wick_settings.py verify

Environment
-----------
    WICK_HOME            data dir (default ~/.wick)
    WICK_BACKEND         adb (default) | mock
    WICK_ADB_SERIAL      adb device serial (optional)
    WICK_TOKEN           agent token for CLI calls
    WICK_ADMIN_TOKEN     admin token for human-only CLI commands (or use a TTY)
    WICK_REVERT_WINDOW   seconds for confirm-or-revert (default 90)

Isolation note: with `--agent NAME` on the CLI, the trust boundary is your own
shell. For real separation run `serve` as a different OS user and give agents
only their bearer tokens; they then never touch the keys or the database.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import hmac
import inspect
import json
import math
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

VERSION = "2.0.0"
SAFE_ID = re.compile(r"^[A-Za-z0-9_.\-]{1,80}$")
SAFE_LABEL = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")
SENSITIVE_RE = re.compile(
    r"(password|passwd|secret|token|credential|android_id|imei|serial|(^|_)pin(_|$)|bluetooth_address|mac_address)",
    re.I,
)
NAMESPACES = ("system", "global", "secure")
FLAP_LIMIT = 6          # changes to one target inside FLAP_WINDOW trip quarantine
FLAP_WINDOW = 60.0
QUARANTINE_SECS = 300.0
APPROVAL_TTL = 900.0
# status costs 1 on purpose: it probes the device (adb battery), so polling must not be free.
ACTION_COST = {"get": 1, "snapshot": 4, "put": 5, "toggle": 10, "volume": 5, "spawn": 1, "confirm": 0, "status": 1}
WRITE_ACTIONS = {"put", "toggle", "volume"}
TARGETED_ACTIONS = {"get", "put", "toggle", "volume"}
AGENT_ACTIONS = ("get", "put", "toggle", "volume", "snapshot", "spawn", "confirm", "status")


def now() -> float:
    return time.time()


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
class GatewayError(Exception):
    code = "error"
    http = 400
    exit_code = 1

    def __init__(self, message: str = "", **extra: Any):
        super().__init__(message)
        self.extra = extra


class InvalidRequest(GatewayError):
    code, http, exit_code = "invalid", 400, 1


class AuthError(GatewayError):
    code, http, exit_code = "auth", 401, 2


class PermissionDenied(GatewayError):
    code, http, exit_code = "denied", 403, 2


class MasterStopped(GatewayError):
    code, http, exit_code = "master_stop", 423, 4


class Quarantined(GatewayError):
    code, http, exit_code = "quarantined", 423, 4


class RateLimited(GatewayError):
    code, http, exit_code = "rate_limited", 429, 5


class DeviceError(GatewayError):
    code, http, exit_code = "device", 502, 6


class ApprovalRequired(GatewayError):
    code, http, exit_code = "approval_required", 202, 3

    def __init__(self, approval_id: str, summary: str):
        super().__init__(summary, approval_id=approval_id)
        self.approval_id = approval_id


# --------------------------------------------------------------------------
# Settings schema
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Spec:
    kind: str                      # int | float | enum
    lo: float = 0.0
    hi: float = 0.0
    choices: Tuple[str, ...] = ()

    def normalize(self, raw: Any) -> str:
        s = str(raw).strip()
        if self.kind == "enum":
            if s not in self.choices:
                raise InvalidRequest(f"value must be one of: {', '.join(self.choices)}")
            return s
        pat = r"-?\d{1,9}" if self.kind == "int" else r"-?\d{1,4}(\.\d{1,4})?"
        if not re.fullmatch(pat, s):
            raise InvalidRequest(f"value must be a {self.kind}")
        v = int(s) if self.kind == "int" else float(s)
        if not (self.lo <= v <= self.hi):
            raise InvalidRequest(f"value must be between {self.lo:g} and {self.hi:g}")
        return str(v) if self.kind == "int" else f"{v:g}"

    def same(self, a: Any, b: Any) -> bool:
        try:
            return float(a) == float(b)
        except (TypeError, ValueError):
            return str(a) == str(b)


SETTINGS: Dict[str, Spec] = {
    "system:screen_brightness": Spec("int", 0, 255),
    "system:screen_brightness_mode": Spec("enum", choices=("0", "1")),
    "system:screen_off_timeout": Spec("int", 15000, 1800000),
    "system:font_scale": Spec("float", 0.85, 1.5),
    "system:accelerometer_rotation": Spec("enum", choices=("0", "1")),
    "system:haptic_feedback_enabled": Spec("enum", choices=("0", "1")),
    "system:sound_effects_enabled": Spec("enum", choices=("0", "1")),
    "global:stay_on_while_plugged_in": Spec("int", 0, 7),
    "global:animator_duration_scale": Spec("float", 0, 10),
    "global:transition_animation_scale": Spec("float", 0, 10),
    "global:window_animation_scale": Spec("float", 0, 10),
}

# Never writable by any agent, whatever a profile or policy.json says.
HARD_DENY = {
    "secure:lock_screen_lock_after_timeout", "secure:lockscreen.disabled",
    "secure:enabled_accessibility_services", "secure:accessibility_enabled",
    "secure:enabled_notification_listeners", "secure:default_input_method",
    "secure:install_non_market_apps", "secure:adb_enabled", "global:adb_enabled",
    "global:development_settings_enabled", "global:verifier_verify_adb_installs",
    "global:package_verifier_enable", "global:device_provisioned",
    "global:user_setup_complete", "secure:user_setup_complete",
    "global:auto_time", "global:auto_time_zone",
}

STREAMS = {"voice": 0, "system": 1, "ring": 2, "music": 3, "alarm": 4, "notification": 5}
TOGGLES = ("wifi", "bluetooth", "data", "nfc", "dnd", "airplane", "location")

# name -> (namespace, key, value when off). Probing: "on" iff value != off value.
TOGGLE_STATE = {
    "wifi": ("global", "wifi_on", "0"),
    "bluetooth": ("global", "bluetooth_on", "0"),
    "data": ("global", "mobile_data", "0"),
    "airplane": ("global", "airplane_mode_on", "0"),
    "dnd": ("global", "zen_mode", "0"),
    "location": ("secure", "location_mode", "0"),
}
TOGGLE_ON_VALUE = {"wifi": "1", "bluetooth": "1", "data": "1", "airplane": "1", "dnd": "1", "location": "3"}

TOGGLE_CMDS: Dict[str, Dict[str, List[List[str]]]] = {
    "wifi": {"on": [["svc", "wifi", "enable"]], "off": [["svc", "wifi", "disable"]]},
    "bluetooth": {
        "on": [["svc", "bluetooth", "enable"], ["cmd", "bluetooth_manager", "enable"]],
        "off": [["svc", "bluetooth", "disable"], ["cmd", "bluetooth_manager", "disable"]],
    },
    "data": {"on": [["svc", "data", "enable"]], "off": [["svc", "data", "disable"]]},
    "nfc": {"on": [["svc", "nfc", "enable"]], "off": [["svc", "nfc", "disable"]]},
    "dnd": {"on": [["cmd", "notification", "set_dnd", "priority"]], "off": [["cmd", "notification", "set_dnd", "off"]]},
    "airplane": {
        "on": [["cmd", "connectivity", "airplane-mode", "enable"]],
        "off": [["cmd", "connectivity", "airplane-mode", "disable"]],
    },
    "location": {
        "on": [["cmd", "location", "set-location-enabled", "true"]],
        "off": [["cmd", "location", "set-location-enabled", "false"]],
    },
}

SNAPSHOT_KEYS = [
    ("system", "screen_brightness"), ("system", "screen_brightness_mode"),
    ("system", "screen_off_timeout"), ("system", "font_scale"),
    ("system", "accelerometer_rotation"), ("global", "airplane_mode_on"),
    ("global", "wifi_on"), ("global", "bluetooth_on"), ("global", "mobile_data"),
    ("global", "zen_mode"), ("global", "stay_on_while_plugged_in"),
    ("secure", "location_mode"), ("secure", "ui_night_mode"),
]


# --------------------------------------------------------------------------
# Profiles
# --------------------------------------------------------------------------
@dataclass
class Profile:
    name: str
    read: Tuple[str, ...] = ()
    write: Tuple[str, ...] = ()
    toggle: Tuple[str, ...] = ()
    volume: Tuple[str, ...] = ()
    approval: Tuple[str, ...] = ()       # target patterns that need a human yes
    rate_capacity: float = 30.0
    rate_refill: float = 0.5             # tokens per second
    max_depth: int = 0                   # how many generations of sub-agents
    match: Optional[str] = None          # regex for dynamic names, e.g. MIND-\d\d


READ_SAFE = ("system:*", "global:*", "secure:location_mode", "secure:ui_night_mode")
COMFORT_WRITE = (
    "system:screen_brightness", "system:screen_brightness_mode", "system:screen_off_timeout",
    "system:font_scale", "system:accelerometer_rotation", "system:haptic_feedback_enabled",
    "system:sound_effects_enabled", "global:stay_on_while_plugged_in",
    "global:animator_duration_scale", "global:transition_animation_scale",
    "global:window_animation_scale",
)
DEV_WRITE = (
    "global:stay_on_while_plugged_in", "global:animator_duration_scale",
    "global:transition_animation_scale", "global:window_animation_scale",
    "system:screen_off_timeout",
)
NEEDS_HUMAN = ("toggle:airplane", "toggle:location", "volume:alarm")

DEFAULT_PROFILES: List[Profile] = [
    Profile("JEET", READ_SAFE, COMFORT_WRITE, TOGGLES, tuple(STREAMS), NEEDS_HUMAN,
            rate_capacity=120, rate_refill=2.0, max_depth=3, match=r"JEET|JEET-WICK"),
    Profile("WICK", READ_SAFE, COMFORT_WRITE, ("wifi", "bluetooth", "dnd", "data", "nfc", "airplane", "location"),
            ("music", "ring", "notification", "alarm"), NEEDS_HUMAN,
            rate_capacity=60, rate_refill=1.0, max_depth=1, match=r"WICK|BABA-YAGA"),
    Profile("COUNCIL", READ_SAFE, (), (), (), (), rate_capacity=20, rate_refill=0.2,
            max_depth=1, match=r"MIND-\d{2}"),
    Profile("CODER", ("system:*", "global:*"), DEV_WRITE, (), (), (),
            rate_capacity=40, rate_refill=0.5, max_depth=0),
    Profile("ANALYST", ("system:*", "global:*"), (), (), (), (),
            rate_capacity=30, rate_refill=0.5, max_depth=0),
]


def _valid_pattern(x: Any) -> bool:
    # Bounded fnmatch patterns only: many stars / character classes can
    # turn fnmatch's regex translation into a backtracking trap.
    return isinstance(x, str) and 0 < len(x) <= 80 and x.count("*") <= 4 and "[" not in x


def _validate_profile(p: Profile) -> None:
    if not isinstance(p.name, str) or not SAFE_ID.match(p.name):
        raise InvalidRequest(f"profile name {p.name!r} is not a safe id")
    for field_name in ("read", "write", "toggle", "volume", "approval"):
        v = getattr(p, field_name)
        if not isinstance(v, (list, tuple)) or not all(_valid_pattern(x) for x in v):
            raise InvalidRequest(f"profile {p.name}: {field_name} must be a list of bounded patterns")
        setattr(p, field_name, tuple(v))
    # NaN/inf/negative rate values would silently disable rate limiting
    # (every comparison against NaN is False), so they are policy errors.
    if isinstance(p.rate_capacity, bool) or not isinstance(p.rate_capacity, (int, float)) \
            or not math.isfinite(p.rate_capacity) or not (1 <= p.rate_capacity <= 10000):
        raise InvalidRequest(f"profile {p.name}: rate_capacity must be finite, 1..10000")
    if isinstance(p.rate_refill, bool) or not isinstance(p.rate_refill, (int, float)) \
            or not math.isfinite(p.rate_refill) or not (0 <= p.rate_refill <= 1000):
        raise InvalidRequest(f"profile {p.name}: rate_refill must be finite, 0..1000")
    if type(p.max_depth) is not int or not (0 <= p.max_depth <= 8):
        raise InvalidRequest(f"profile {p.name}: max_depth must be an int, 0..8")
    if p.match is not None:
        if not isinstance(p.match, str) or len(p.match) > 200:
            raise InvalidRequest(f"profile {p.name}: match must be a short regex string")
        re.compile(p.match)  # invalid regex must fail at load, not per-request


def load_profiles(home: Path) -> List[Profile]:
    """Defaults, overridden by name from <home>/policy.json if present."""
    # Copy defaults: Profile is mutable, and sharing the module-level
    # objects would leak one Gateway's policy edits into every other.
    from dataclasses import replace as _dc_replace
    profiles = {p.name: _dc_replace(p) for p in DEFAULT_PROFILES}
    path = home / "policy.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict) or not isinstance(data.get("profiles", []), list):
                raise InvalidRequest("top level must be an object with a profiles list")
            for raw in data.get("profiles", []):
                if not isinstance(raw, dict):
                    raise InvalidRequest("each profile must be an object")
                fields = {k: v for k, v in raw.items() if k in Profile.__dataclass_fields__}
                p = Profile(**fields)
                if isinstance(p.name, str):
                    p.name = p.name.upper()
                _validate_profile(p)
                profiles[p.name] = p
        except InvalidRequest:
            raise
        except Exception as e:  # fail loudly: a broken policy must not silently fall back
            raise InvalidRequest(f"policy.json is invalid: {e}")
    return list(profiles.values())


# --------------------------------------------------------------------------
# Macaroon-style capability tokens
# --------------------------------------------------------------------------
def _canon(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _valid_caveat(cv: Any) -> bool:
    if not isinstance(cv, dict):
        return False
    t = cv.get("t")
    if t == "expires":
        ts = cv.get("ts")
        return isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(ts)
    if t == "readonly":
        return True
    if t == "depth":
        return type(cv.get("max")) is int and 0 <= cv["max"] <= 8
    if t == "label":
        return isinstance(cv.get("v"), str) and bool(SAFE_LABEL.match(cv["v"]))
    if t in ("targets", "actions"):
        a = cv.get("allow")
        return isinstance(a, list) and len(a) <= 64 and all(_valid_pattern(x) for x in a)
    return False  # unknown caveat -> fail closed


MAX_TOKEN_LEN = 8192
MAX_CAVEATS = 64


def _split(token: str) -> Tuple[dict, bytes]:
    if not isinstance(token, str) or len(token) > MAX_TOKEN_LEN:
        raise AuthError("malformed token")
    try:
        prefix, body, sig = token.split(".")
        if prefix != "wk1":
            raise ValueError
        return json.loads(_unb64(body)), bytes.fromhex(sig)
    except Exception:
        raise AuthError("malformed token")


def _encode(body: dict, sig: bytes) -> str:
    return "wk1." + _b64(_canon(body)) + "." + sig.hex()


def attenuate(token: str, caveats: List[dict]) -> str:
    """Narrow a token. Needs no key and no server: anyone holding a token can do it.
    The result is strictly less powerful; there is no operation that widens one."""
    for cv in caveats:
        if not _valid_caveat(cv):
            raise InvalidRequest(f"invalid caveat: {cv}")
    body, sig = _split(token)
    if len(body.get("cav", [])) + len(caveats) > MAX_CAVEATS:
        raise InvalidRequest(f"token would exceed {MAX_CAVEATS} caveats")
    for cv in caveats:
        sig = hmac.new(sig, _canon(cv), hashlib.sha256).digest()
    body["cav"] = list(body.get("cav", [])) + caveats
    return _encode(body, sig)


def build_caveats(ttl: Optional[float] = None, readonly: bool = False,
                  targets: Optional[List[str]] = None, actions: Optional[List[str]] = None,
                  label: Optional[str] = None) -> List[dict]:
    cav: List[dict] = []
    if ttl is not None and (isinstance(ttl, bool) or not isinstance(ttl, (int, float))
                            or not math.isfinite(ttl) or ttl <= 0 or ttl > 10 * 365 * 86400):
        raise InvalidRequest("ttl must be a positive finite number of seconds (max 10 years)")
    for name, v in (("targets", targets), ("actions", actions)):
        if v is not None and (isinstance(v, str) or not isinstance(v, (list, tuple))
                              or not all(isinstance(x, str) for x in v)):
            raise InvalidRequest(f"{name} must be a list of strings")
    if label is not None and (not isinstance(label, str) or not SAFE_LABEL.match(label)):
        raise InvalidRequest("label must be 1-32 chars of letters, digits, _ . -")
    if label:
        cav.append({"t": "label", "v": label})
    if ttl:
        cav.append({"t": "expires", "ts": round(now() + float(ttl), 3)})
    if readonly:
        cav.append({"t": "readonly"})
    if targets:
        cav.append({"t": "targets", "allow": list(targets)})
    if actions:
        bad = [a for a in actions if a not in AGENT_ACTIONS]
        if bad:
            raise InvalidRequest(f"unknown actions: {bad}")
        cav.append({"t": "actions", "allow": list(actions)})
    return cav


class Macaroons:
    def __init__(self, key: bytes):
        self.key = key

    def mint(self, agent: str, caveats: List[dict]) -> Tuple[str, str]:
        mid = secrets.token_hex(8)
        sig = hmac.new(self.key, b"wk1|" + mid.encode() + b"|" + agent.encode(), hashlib.sha256).digest()
        for cv in caveats:
            sig = hmac.new(sig, _canon(cv), hashlib.sha256).digest()
        return mid, _encode({"v": 1, "id": mid, "agent": agent, "cav": caveats}, sig)

    def verify(self, token: str) -> dict:
        if not token:
            raise AuthError("missing token")
        body, sig = _split(token)
        try:
            assert isinstance(body, dict)
            assert isinstance(body["id"], str) and isinstance(body["agent"], str)
            assert len(body["id"]) <= 80 and len(body["agent"]) <= 80
            mid, agent, cav = body["id"], body["agent"], body["cav"]
            assert isinstance(cav, list) and len(cav) <= MAX_CAVEATS and all(_valid_caveat(c) for c in cav)
        except Exception:
            raise AuthError("malformed token")
        calc = hmac.new(self.key, b"wk1|" + mid.encode() + b"|" + agent.encode(), hashlib.sha256).digest()
        for cv in cav:
            calc = hmac.new(calc, _canon(cv), hashlib.sha256).digest()
        if not hmac.compare_digest(calc, sig):
            raise AuthError("invalid token signature")
        return {"id": mid, "agent": agent, "cav": cav}


# --------------------------------------------------------------------------
# Device backends
# --------------------------------------------------------------------------
class Device:
    transport = "unknown"

    @property
    def is_wireless(self) -> bool:
        return False

    def get(self, ns: str, key: str) -> str: raise NotImplementedError
    def put(self, ns: str, key: str, value: str) -> None: raise NotImplementedError
    def delete(self, ns: str, key: str) -> None: raise NotImplementedError
    def toggle(self, name: str, on: bool) -> None: raise NotImplementedError
    def get_volume(self, idx: int) -> int: raise NotImplementedError
    def set_volume(self, idx: int, level: int) -> None: raise NotImplementedError
    def battery(self) -> Optional[int]: return None

    def probe(self, name: str) -> Optional[bool]:
        spec = TOGGLE_STATE.get(name)
        if not spec:
            return None
        val = self.get(spec[0], spec[1])
        if val in ("null", ""):
            return None
        return val != spec[2]


class AdbDevice(Device):
    transport = "adb"

    def __init__(self, serial: Optional[str] = None):
        self.serial = serial or os.environ.get("WICK_ADB_SERIAL")
        if self.serial and (self.serial.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in self.serial)):
            raise InvalidRequest("WICK_ADB_SERIAL looks like an option or contains whitespace; refusing")
        self._wireless: Optional[bool] = None
        self._wireless_at = 0.0

    def _base(self) -> List[str]:
        return ["adb"] + (["-s", self.serial] if self.serial else [])

    def _run(self, args: List[str], timeout: int = 15) -> Tuple[int, str, str]:
        try:
            p = subprocess.run(self._base() + ["shell"] + list(args), capture_output=True, text=True, errors="replace", timeout=timeout)
        except FileNotFoundError:
            raise DeviceError("adb not found on PATH")
        except subprocess.TimeoutExpired:
            raise DeviceError("adb timed out: is the phone connected and authorized?")
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()

    def _must(self, args: List[str]) -> str:
        rc, out, err = self._run(args)
        if rc != 0:
            msg = re.sub(r"[\x00-\x1f\x7f]", " ", err or out)[:300]
            raise DeviceError(msg or f"adb failed: {' '.join(args)}")
        return out

    @property
    def is_wireless(self) -> bool:
        # Cached briefly, not forever: the phone can move USB <-> wireless
        # under a long-running server and the lockout guard must follow.
        if self._wireless is None or now() - self._wireless_at > 30:
            serials = [self.serial] if self.serial else []
            if not serials:
                try:
                    p = subprocess.run(["adb", "devices"], capture_output=True, text=True,
                                       errors="replace", timeout=10)
                    serials = [l.split()[0] for l in p.stdout.splitlines()[1:]
                               if l.strip().endswith("device") and l.split()]
                except Exception:
                    serials = []
            # Any wireless device in play -> guard on (fail safe).
            self._wireless = any(":" in x or "tls" in x for x in serials)
            self._wireless_at = now()
        return self._wireless

    def get(self, ns, key): return self._must(["settings", "get", ns, key])
    def put(self, ns, key, value): self._must(["settings", "put", ns, key, value])
    def delete(self, ns, key): self._must(["settings", "delete", ns, key])

    def toggle(self, name, on):
        last = ""
        for cmd in TOGGLE_CMDS[name]["on" if on else "off"]:
            rc, out, err = self._run(cmd)
            if rc == 0:
                return
            last = err or out
        raise DeviceError(last or f"could not toggle {name}")

    def get_volume(self, idx):
        out = self._must(["cmd", "media_session", "volume", "--stream", str(idx), "--get"])
        m = re.search(r"volume is (\d+)", out)
        if not m:
            raise DeviceError("could not read volume")
        return int(m.group(1))

    def set_volume(self, idx, level):
        self._must(["cmd", "media_session", "volume", "--stream", str(idx), "--set", str(level)])

    def battery(self):
        try:
            m = re.search(r"level:\s*(\d+)", self._must(["dumpsys", "battery"]))
            return int(m.group(1)) if m else None
        except DeviceError:
            return None


class MockDevice(Device):
    """File-backed phone simulator so everything is testable without hardware."""
    transport = "mock"

    def __init__(self, path: Path, wireless: bool = False):
        self.path, self._w = path, wireless
        self._lock = threading.RLock()
        if not path.exists():
            self._save({
                "s": {
                    "system:screen_brightness": "128", "system:screen_brightness_mode": "1",
                    "system:screen_off_timeout": "60000", "system:font_scale": "1.0",
                    "system:accelerometer_rotation": "1", "system:haptic_feedback_enabled": "1",
                    "system:sound_effects_enabled": "1", "global:wifi_on": "1", "global:bluetooth_on": "1",
                    "global:mobile_data": "1", "global:airplane_mode_on": "0", "global:zen_mode": "0",
                    "global:stay_on_while_plugged_in": "0", "global:animator_duration_scale": "1.0",
                    "global:transition_animation_scale": "1.0", "global:window_animation_scale": "1.0",
                    "secure:location_mode": "3", "secure:ui_night_mode": "0",
                },
                "vol": {"0": 5, "1": 5, "2": 5, "3": 7, "4": 5, "5": 5}, "battery": 87,
            })

    @property
    def is_wireless(self): return self._w

    def _load(self):
        try:
            d = json.loads(self.path.read_text())
            assert isinstance(d, dict) and isinstance(d["s"], dict) and isinstance(d["vol"], dict)
            return d
        except Exception:
            raise DeviceError(f"mock device file {self.path} is corrupt; delete it to reseed")

    def _save(self, d):
        # Unique tmp per writer: a shared .tmp races under threaded HTTP.
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(d))
        os.replace(tmp, self.path)

    def get(self, ns, key):
        with self._lock:
            return self._load()["s"].get(f"{ns}:{key}", "null")

    def put(self, ns, key, value):
        with self._lock:
            d = self._load(); d["s"][f"{ns}:{key}"] = value; self._save(d)

    def delete(self, ns, key):
        with self._lock:
            d = self._load(); d["s"].pop(f"{ns}:{key}", None); self._save(d)

    def toggle(self, name, on):
        spec = TOGGLE_STATE.get(name)
        if spec:
            self.put(spec[0], spec[1], TOGGLE_ON_VALUE[name] if on else spec[2])
        else:  # nfc has no settings key; keep honest mock state anyway
            self.put("mock", f"toggle_{name}", "1" if on else "0")

    def probe(self, name):
        if name not in TOGGLE_STATE:
            val = self.get("mock", f"toggle_{name}")
            return None if val in ("null", "") else val != "0"
        return super().probe(name)

    def get_volume(self, idx):
        with self._lock:
            try:
                return int(self._load()["vol"][str(idx)])
            except (KeyError, TypeError, ValueError):
                raise DeviceError(f"mock volume for stream {idx} is missing/corrupt")

    def set_volume(self, idx, level):
        with self._lock:
            d = self._load(); d["vol"][str(idx)] = max(0, min(15, int(level))); self._save(d)

    def battery(self):
        with self._lock:
            return self._load().get("battery")


def make_device(home: Path) -> Device:
    if os.environ.get("WICK_BACKEND", "adb").lower() == "mock":
        return MockDevice(home / "mock_device.json", wireless=os.environ.get("WICK_MOCK_WIRELESS") == "1")
    return AdbDevice()


# --------------------------------------------------------------------------
# Storage: SQLite, hash-chained audit log
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, agent TEXT, lineage TEXT,
  action TEXT, target TEXT, detail TEXT, result TEXT, reason TEXT, prev TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, agent TEXT, lineage TEXT,
  kind TEXT, target TEXT, before TEXT, after TEXT, undone INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, ts REAL, expires REAL, agent TEXT, lineage TEXT,
  token_id TEXT, action TEXT, target TEXT, params TEXT, summary TEXT, status TEXT, decided_by TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS buckets(agent TEXT PRIMARY KEY, tokens REAL, ts REAL);
CREATE TABLE IF NOT EXISTS quarantine(agent TEXT PRIMARY KEY, until REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS revoked(id TEXT PRIMARY KEY, ts REAL);
CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, agent TEXT, ts REAL, expires REAL);
CREATE TABLE IF NOT EXISTS reverts(journal_id INTEGER PRIMARY KEY, due REAL, state TEXT);
"""


def _secret(path: Path, n: int = 32) -> bytes:
    """Load or create a 32-byte secret. FAILS CLOSED on a short/empty file:
    an empty HMAC key is a known key — anyone could mint macaroons offline.
    (A crash between O_EXCL create and write leaves exactly that file.)"""
    for _ in range(50):
        if path.exists():
            data = path.read_bytes()
            if len(data) >= n:
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                return data
            # Possibly a concurrent creator mid-write; give it a moment.
            time.sleep(0.02)
            continue
        data = secrets.token_bytes(n)
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return data
    raise RuntimeError(
        f"{path} exists but is shorter than {n} bytes (corrupt/truncated secret). "
        "Refusing to start with a guessable key. Move it aside to regenerate "
        "(existing tokens/admin token will stop working).")


class Store:
    def __init__(self, home: Path):
        self.home = home
        home.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(home, 0o700)
        except OSError:
            pass
        self.db_path = home / "wick.db"
        self.secret = _secret(home / "secret.key")
        self.admin_token = _secret(home / "admin.key").hex()
        self.audit_key = hmac.new(self.secret, b"audit", hashlib.sha256).digest()
        self.stop_path = home / "MASTER_STOP"
        c = self._conn()
        try:
            c.executescript(SCHEMA)
        finally:
            c.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(str(self.db_path) + suffix, 0o600)
            except OSError:
                pass

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path), timeout=15, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=15000")
        c.execute("PRAGMA journal_mode=WAL")
        return c

    @contextmanager
    def tx(self):
        c = self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.execute("COMMIT")
        except BaseException:
            try:
                c.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            c.close()

    def q(self, sql: str, args: tuple = ()) -> List[sqlite3.Row]:
        c = self._conn()
        try:
            return c.execute(sql, args).fetchall()
        finally:
            c.close()

    # ---- master stop ----
    def stop_state(self) -> Optional[dict]:
        if not self.stop_path.exists():
            return None
        try:
            return json.loads(self.stop_path.read_text())
        except Exception:
            return {"by": "?", "reason": "stop file present"}  # fail closed

    # ---- audit chain ----
    def _hash(self, prev: str, row: dict) -> str:
        return hmac.new(self.audit_key, prev.encode() + _canon(row), hashlib.sha256).hexdigest()

    def audit(self, agent: str, lineage: str, action: str, target: str, detail: Any, result: str, reason: str = "") -> None:
        if not isinstance(detail, str):
            detail = json.dumps(detail, default=str)
        row = {"ts": round(now(), 3), "agent": agent, "lineage": lineage, "action": action,
               "target": str(target), "detail": detail[:500], "result": result[:200], "reason": reason[:300]}
        with self.tx() as c:
            last = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else "0" * 64
            c.execute(
                "INSERT INTO audit(ts,agent,lineage,action,target,detail,result,reason,prev,hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (row["ts"], row["agent"], row["lineage"], row["action"], row["target"], row["detail"],
                 row["result"], row["reason"], prev, self._hash(prev, row)))

    def verify_audit(self) -> dict:
        prev, n = "0" * 64, 0
        conn = self._conn()
        try:
            for r in conn.execute("SELECT * FROM audit ORDER BY seq"):  # streamed
                row = {k: r[k] for k in ("ts", "agent", "lineage", "action", "target", "detail", "result", "reason")}
                if r["prev"] != prev or r["hash"] != self._hash(prev, row):
                    return {"ok": False, "entries": n, "first_bad_seq": r["seq"]}
                prev, n = r["hash"], n + 1
        finally:
            conn.close()
        return {"ok": True, "entries": n, "head": prev[:16]}


# --------------------------------------------------------------------------
# Callers
# --------------------------------------------------------------------------
@dataclass
class Caller:
    agent: str
    profile: Profile
    lineage: str
    kind: str = "agent"                 # agent (token) | local (CLI --agent)
    token_id: Optional[str] = None
    token: Optional[str] = None
    caveats: List[dict] = field(default_factory=list)
    depth_max: int = 0
    gens: int = 0


def _clean_reason(reason: Any) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(reason or ""))[:300].strip()


# --------------------------------------------------------------------------
# Gateway
# --------------------------------------------------------------------------
class Gateway:
    def __init__(self, home: Optional[os.PathLike] = None, device: Optional[Device] = None):
        self.home = Path(home or os.environ.get("WICK_HOME") or (Path.home() / ".wick"))
        self.store = Store(self.home)
        self.dev = device or make_device(self.home)
        self.macs = Macaroons(self.store.secret)
        self.profiles = {p.name: p for p in load_profiles(self.home)}
        try:
            self.revert_window = float(os.environ.get("WICK_REVERT_WINDOW", "90"))
        except ValueError:
            raise InvalidRequest("WICK_REVERT_WINDOW must be a number of seconds")
        if not math.isfinite(self.revert_window) or not (1 <= self.revert_window <= 3600):
            # NaN here would make the revert process loop forever; <=0 reverts instantly.
            raise InvalidRequest("WICK_REVERT_WINDOW must be finite, 1..3600 seconds")
        self._write_lock = threading.RLock()  # serialize device writes in-process
        self.hooks: List[Callable[[Caller, str, str, dict], Optional[str]]] = [self._lockout_guard]
        self._handlers = {
            "get": self._h_get, "put": self._h_put, "toggle": self._h_toggle, "volume": self._h_volume,
            "snapshot": self._h_snapshot, "spawn": self._h_spawn, "confirm": self._h_confirm,
            "status": self._h_status,
        }

    # ---- identity ----
    def profile_for(self, name: str) -> Optional[Profile]:
        if not isinstance(name, str) or len(name) > 80:
            return None
        name = name.upper()
        if name in self.profiles:
            return self.profiles[name]
        for p in self.profiles.values():
            if p.match and re.fullmatch(p.match, name):
                return p
        return None

    def local_caller(self, agent: str) -> Caller:
        agent = agent.upper()
        prof = self.profile_for(agent)
        if not prof:
            raise AuthError(f"unknown agent '{agent}'. Known: {', '.join(self.profiles)}")
        return Caller(agent=agent, profile=prof, lineage=agent, kind="local", depth_max=prof.max_depth)

    def caller_from_token(self, token: str) -> Caller:
        body = self.macs.verify(token)
        prof = self.profile_for(body["agent"])
        if not prof:
            raise AuthError("token names an unknown agent profile")
        cav = body["cav"]
        depths = [c["max"] for c in cav if c["t"] == "depth"]
        dmax = min(depths) if depths else 0
        labels = [c["v"] for c in cav if c["t"] == "label"]
        if len(labels) > dmax:
            raise AuthError("delegation chain is deeper than this token allows")
        return Caller(agent=body["agent"].upper(), profile=prof, lineage="/".join([body["agent"].upper()] + labels),
                      kind="agent", token_id=body["id"], token=token, caveats=cav, depth_max=dmax, gens=len(labels))

    # ---- admin operations (human side) ----
    def mint(self, agent: str, ttl: Optional[float] = None, readonly: bool = False,
             targets: Optional[List[str]] = None, actions: Optional[List[str]] = None) -> dict:
        if not isinstance(agent, str) or not isinstance(readonly, bool):
            raise InvalidRequest("agent must be a string and readonly a boolean")
        prof = self.profile_for(agent)
        if not prof:
            raise InvalidRequest(f"unknown agent '{agent}'")
        cav = [{"t": "depth", "max": prof.max_depth}] + build_caveats(ttl, readonly, targets, actions)
        mid, token = self.macs.mint(agent.upper(), cav)
        exp = next((c["ts"] for c in cav if c["t"] == "expires"), None)
        with self.store.tx() as c:
            c.execute("INSERT INTO tokens VALUES(?,?,?,?)", (mid, agent.upper(), now(), exp))
        self.store.audit("ADMIN", "ADMIN", "mint", agent.upper(), {"id": mid, "ttl": ttl, "readonly": readonly}, "ok")
        return {"token": token, "id": mid, "agent": agent.upper(), "max_depth": prof.max_depth}

    def revoke(self, token_id: str) -> dict:
        with self.store.tx() as c:
            c.execute("INSERT OR REPLACE INTO revoked VALUES(?,?)", (token_id, now()))
        self.store.audit("ADMIN", "ADMIN", "revoke", token_id, "", "ok")
        return {"revoked": token_id}

    def stop(self, by: str = "ADMIN", reason: str = "") -> dict:
        self.store.stop_path.write_text(json.dumps({"ts": now(), "by": by, "reason": _clean_reason(reason)}))
        self.store.audit(by, by, "master_stop", "*", reason, "engaged")
        return {"master_stop": True}

    def resume(self, by: str = "ADMIN") -> dict:
        try:
            self.store.stop_path.unlink()
        except FileNotFoundError:
            pass
        self.store.audit(by, by, "master_stop", "*", "", "released")
        return {"master_stop": False}

    def release(self, agent: str) -> dict:
        with self.store.tx() as c:
            c.execute("DELETE FROM quarantine WHERE agent=?", (agent.upper(),))
            c.execute("DELETE FROM buckets WHERE agent=?", (agent.upper(),))
        self.store.audit("ADMIN", "ADMIN", "release", agent.upper(), "", "ok")
        return {"released": agent.upper()}

    def approvals(self, status: Optional[str] = None) -> List[dict]:
        # Lazily expire: a pending row past its TTL is not actionable and
        # must not be presented to the human as if it were.
        with self.store.tx() as c:
            c.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires < ?", (now(),))
        rows = self.store.q("SELECT * FROM approvals " + ("WHERE status=? " if status else "") + "ORDER BY ts DESC LIMIT 100",
                            (status,) if status else ())
        return [{**{k: r[k] for k in ("id", "agent", "lineage", "action", "target", "summary", "status", "decided_by")},
                 "age_s": round(now() - r["ts"], 1)} for r in rows]

    def deny(self, aid: str, by: str = "ADMIN") -> dict:
        with self.store.tx() as c:
            n = c.execute("UPDATE approvals SET status='denied', decided_by=? WHERE id=? AND status='pending'", (by, aid)).rowcount
        if not n:
            raise InvalidRequest("no pending approval with that id")
        self.store.audit(by, by, "approval", aid, "", "denied")
        return {"id": aid, "status": "denied"}

    def approve(self, aid: str, by: str = "ADMIN") -> dict:
        rows = self.store.q("SELECT * FROM approvals WHERE id=?", (aid,))
        if not rows:
            raise InvalidRequest("no such approval")
        r = rows[0]
        if r["status"] != "pending":
            raise InvalidRequest(f"approval is already {r['status']}")
        if now() > r["expires"]:
            with self.store.tx() as c:
                c.execute("UPDATE approvals SET status='expired' WHERE id=? AND status='pending'", (aid,))
            raise InvalidRequest("approval expired; the agent must ask again")
        if self.store.stop_state():
            raise MasterStopped("master stop is engaged; resume first")
        # --- every check that can refuse runs BEFORE the claim, so a
        # refusal leaves the row pending (decidable later) instead of
        # stuck in 'approving' forever. ---
        prof = self.profile_for(r["agent"])
        if not prof:
            raise InvalidRequest("requesting agent profile no longer exists")
        if r["action"] not in ("put", "toggle", "volume"):
            raise InvalidRequest(f"approval names unknown action {r['action']!r}")
        try:
            params = json.loads(r["params"])
            assert isinstance(params, dict)
        except Exception:
            raise InvalidRequest("approval params are corrupt")
        reason = params.pop("_reason", "")
        caveats = params.pop("_caveats", [])
        if not isinstance(caveats, list) or not all(_valid_caveat(c) for c in caveats):
            caveats = []
        if r["token_id"]:
            if self.store.q("SELECT 1 FROM revoked WHERE id=?", (r["token_id"],)):
                raise AuthError("the requesting token has been revoked")
            tok = self.store.q("SELECT expires FROM tokens WHERE id=?", (r["token_id"],))
            if tok and tok[0]["expires"] is not None and now() > tok[0]["expires"]:
                raise AuthError("the requesting token has expired")
            for cv in caveats:
                if cv["t"] == "expires" and now() > cv["ts"]:
                    raise AuthError("the requesting token has expired")
        q = self.store.q("SELECT until FROM quarantine WHERE agent=?", (r["agent"],))
        if q and q[0]["until"] > now():
            raise Quarantined(f"{r['agent']} is quarantined; release it before approving")
        caller = Caller(agent=r["agent"], profile=prof, lineage=r["lineage"], kind="agent",
                        token_id=r["token_id"], caveats=caveats)
        # Re-authorize against CURRENT policy + the token's own caveats:
        # narrowing a profile after the request must narrow the approval.
        self._authorize(caller, r["action"], r["target"])
        with self.store.tx() as c:
            n = c.execute("UPDATE approvals SET status='approving', decided_by=? WHERE id=? AND status='pending'", (by, aid)).rowcount
        if not n:
            raise InvalidRequest("approval was decided concurrently")
        try:
            denial = self._run_hooks(caller, r["action"], r["target"], params)
            if denial:
                raise PermissionDenied(denial)
            res = self._execute(caller, r["action"], params, reason, approved_by=by)
        except Exception as e:
            with self.store.tx() as c:
                c.execute("UPDATE approvals SET status='failed', result=? WHERE id=?", (str(e)[:500], aid))
            self.store.audit(by, caller.lineage, "approval", aid, str(e), "failed")
            if isinstance(e, GatewayError):
                raise
            raise DeviceError(f"approved action failed: {e}")
        with self.store.tx() as c:
            c.execute("UPDATE approvals SET status='executed', result=? WHERE id=?", (json.dumps(res), aid))
        self.store.audit(by, caller.lineage, "approval", aid, r["summary"], "approved+executed")
        return {"id": aid, "status": "executed", "result": res}

    def undo(self, n: int = 1, agent: Optional[str] = None, by: str = "ADMIN") -> List[dict]:
        if isinstance(n, bool) or not isinstance(n, int):
            raise InvalidRequest("n must be an integer")
        n = max(1, min(n, 500))  # negative LIMIT means unlimited in SQLite — never allow it
        sql = "SELECT * FROM journal WHERE undone=0 " + ("AND agent=? " if agent else "") + "ORDER BY id DESC LIMIT ?"
        rows = self.store.q(sql, ((agent.upper(), n) if agent else (n,)))
        return [self._undo_entry(r, by) for r in rows]

    def tail_audit(self, n: int = 20) -> List[dict]:
        if isinstance(n, bool) or not isinstance(n, int):
            raise InvalidRequest("n must be an integer")
        rows = self.store.q("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (max(1, min(n, 500)),))
        return [{k: r[k] for k in ("seq", "ts", "agent", "lineage", "action", "target", "detail", "result", "reason")}
                for r in reversed(rows)]

    def verify_audit(self) -> dict:
        return self.store.verify_audit()

    def add_hook(self, fn: Callable[[Caller, str, str, dict], Optional[str]]) -> None:
        """fn(caller, action, target, params) -> denial message, or None to allow."""
        self.hooks.append(fn)

    # ---- public entry point ----
    def call(self, c: Caller, action: str, **p: Any) -> dict:
        fn = self._handlers.get(action)
        if not fn:
            raise InvalidRequest(f"unknown action '{action}'")
        try:
            inspect.signature(fn).bind(c, **p)
        except TypeError as e:
            raise InvalidRequest(f"bad parameters for {action}: {e}")
        try:
            return fn(c, **p)
        except ApprovalRequired:
            raise
        except GatewayError as e:
            hint = ":".join(str(p[k])[:80] for k in ("ns", "key", "name", "stream") if k in p)
            try:
                self.store.audit(c.agent, c.lineage, action, hint or "-", str(e), "denied:" + e.code, _clean_reason(p.get("reason", "")))
            except Exception:
                pass
            raise

    # ---- gating ----
    def _gate(self, c: Caller, action: str, check_stop: bool = True) -> None:
        t = now()
        if check_stop:
            s = self.store.stop_state()
            if s:
                raise MasterStopped(f"master stop engaged by {s.get('by', '?')}: {s.get('reason', '')}".strip(": "))
        if c.token_id:
            if self.store.q("SELECT 1 FROM revoked WHERE id=?", (c.token_id,)):
                raise AuthError("token revoked")
            for cv in c.caveats:
                if cv["t"] == "expires" and t > cv["ts"]:
                    raise AuthError("token expired")
        q = self.store.q("SELECT until, reason FROM quarantine WHERE agent=?", (c.agent,))
        if q and q[0]["until"] > t:
            raise Quarantined(f"{c.agent} is quarantined for {q[0]['until'] - t:.0f}s more: {q[0]['reason']}")
        cost = ACTION_COST.get(action, 1)
        if not cost:
            return
        cap, refill = c.profile.rate_capacity, c.profile.rate_refill
        with self.store.tx() as db:
            r = db.execute("SELECT tokens, ts FROM buckets WHERE agent=?", (c.agent,)).fetchone()
            # Elapsed clamped >=0: a backwards clock step must not drain
            # (or, with a future ts, freeze) the bucket.
            tokens = cap if r is None else max(0.0, min(cap, r["tokens"] + max(0.0, t - r["ts"]) * refill))
            if tokens < cost:
                wait = (cost - tokens) / refill if refill > 0 else 3600.0
                raise RateLimited(f"rate limit reached; retry in {wait:.1f}s", retry_after=round(wait, 1))
            db.execute("INSERT OR REPLACE INTO buckets VALUES(?,?,?)", (c.agent, tokens - cost, t))

    def _authorize(self, c: Caller, action: str, target: str) -> None:
        p = c.profile
        if action == "get":
            ok = any(fnmatch.fnmatchcase(target, x) for x in p.read)
        elif action == "put":
            ok = any(fnmatch.fnmatchcase(target, x) for x in p.write)
        elif action == "toggle":
            ok = any(fnmatch.fnmatchcase(target.split(":", 1)[1], x) for x in p.toggle)
        elif action == "volume":
            ok = any(fnmatch.fnmatchcase(target.split(":", 1)[1], x) for x in p.volume)
        else:
            ok = True
        if not ok:
            raise PermissionDenied(f"{c.agent} may not {action} {target}")
        for cv in c.caveats:
            t = cv["t"]
            if t == "actions" and action not in cv["allow"]:
                raise PermissionDenied(f"this token does not allow '{action}'")
            if t == "readonly" and action in WRITE_ACTIONS:
                raise PermissionDenied("this token is read-only")
            if t == "targets" and action in TARGETED_ACTIONS and not any(fnmatch.fnmatchcase(target, x) for x in cv["allow"]):
                raise PermissionDenied(f"this token does not cover {target}")

    def _can(self, c: Caller, action: str, target: str) -> bool:
        try:
            self._authorize(c, action, target)
            return True
        except PermissionDenied:
            return False

    @staticmethod
    def _check_id(ns: str, key: str) -> str:
        if not isinstance(ns, str) or ns not in NAMESPACES:
            raise InvalidRequest(f"namespace must be one of {NAMESPACES}")
        if not isinstance(key, str) or not SAFE_ID.match(key):
            raise InvalidRequest("setting name has characters that are not allowed")
        return f"{ns}:{key}"

    @staticmethod
    def _need_reason(c: Caller, reason: str) -> str:
        reason = _clean_reason(reason)
        if c.kind == "local":
            return reason or "cli"
        if len(reason) < 3:
            raise InvalidRequest("a reason (3+ characters) is required for changes")
        return reason

    def _log(self, c: Caller, action: str, target: str, detail: Any, result: str, reason: str = "") -> None:
        self.store.audit(c.agent, c.lineage, action, target, detail, result, reason)

    def _flap_check(self, c: Caller, target: str) -> None:
        n = self.store.q(
            "SELECT COUNT(*) n FROM audit WHERE agent=? AND target=? AND action IN ('put','toggle','volume') "
            "AND result IN ('ok','unverified') AND ts>?", (c.agent, target, now() - FLAP_WINDOW))[0]["n"]
        if n >= FLAP_LIMIT:
            msg = f"{n} changes to {target} in {FLAP_WINDOW:.0f}s looks like flapping"
            with self.store.tx() as db:
                db.execute("INSERT OR REPLACE INTO quarantine VALUES(?,?,?)", (c.agent, now() + QUARANTINE_SECS, msg))
            raise Quarantined(f"{c.agent} quarantined: {msg}")

    def _lockout_guard(self, c: Caller, action: str, target: str, params: dict) -> Optional[str]:
        if action != "toggle":
            return None
        name, on = params["name"], params["on"]
        if self.dev.is_wireless and ((name == "wifi" and not on) or (name == "airplane" and on)):
            return "refused: this phone is controlled over wireless ADB and that change would cut the link"
        if not on and name == "wifi" and self.dev.probe("data") is False:
            return "refused: Wi-Fi off with mobile data off would leave the phone with no network"
        if not on and name == "data" and self.dev.probe("wifi") is False:
            return "refused: mobile data off with Wi-Fi off would leave the phone with no network"
        return None

    def _run_hooks(self, c: Caller, action: str, target: str, params: dict) -> Optional[str]:
        for h in self.hooks:
            try:
                # Copy: a hook must never mutate the already-authorized,
                # already-normalized params that _execute will apply.
                msg = h(c, action, target, dict(params))
            except GatewayError:
                raise
            except Exception:
                return "policy hook failed; refusing (fail closed)"
            if msg:
                return str(msg)[:300]
        return None

    # ---- approvals ----
    def _approval_gate(self, c: Caller, action: str, target: str, params: dict, reason: str, wait: float, summary: str):
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not math.isfinite(wait):
            raise InvalidRequest("wait must be a finite number of seconds")
        if not any(fnmatch.fnmatchcase(target, x) for x in c.profile.approval):
            return None
        if c.kind == "local" and sys.stdin is not None and sys.stdin.isatty():
            if input(f"[APPROVAL] {summary}? [y/N] ").strip().lower() == "y":
                return self._execute(c, action, params, reason, approved_by="tty")
            raise PermissionDenied("not approved")
        # 64-bit ids: 32-bit ids collide against the ever-growing history
        # table (birthday bound) and a collision used to 500 the request.
        aid = None
        for _ in range(5):
            candidate = secrets.token_hex(8)
            try:
                with self.store.tx() as db:
                    db.execute("DELETE FROM approvals WHERE status NOT IN ('pending','approving') AND ts < ?",
                               (now() - 90 * 86400,))
                    db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (candidate, now(), now() + APPROVAL_TTL, c.agent, c.lineage, c.token_id, action, target,
                                json.dumps({**params, "_reason": reason, "_caveats": c.caveats}),
                                summary, "pending", None, None))
                aid = candidate
                break
            except sqlite3.IntegrityError:
                continue
        if aid is None:
            raise DeviceError("could not allocate an approval id")
        self._log(c, "approval", target, summary, "pending:" + aid, reason)
        deadline = now() + min(max(float(wait), 0.0), 120.0)
        while now() < deadline:
            time.sleep(0.25)
            r = self.store.q("SELECT status, result FROM approvals WHERE id=?", (aid,))[0]
            if r["status"] == "executed":
                return {**json.loads(r["result"]), "approved": True}
            if r["status"] in ("denied", "failed", "expired"):
                raise PermissionDenied(f"approval {r['status']}")
        raise ApprovalRequired(aid, summary)

    # ---- handlers ----
    def _h_status(self, c: Caller) -> dict:
        self._gate(c, "status", check_stop=False)
        q = self.store.q("SELECT until FROM quarantine WHERE agent=?", (c.agent,))
        return {"version": VERSION, "agent": c.lineage, "kind": c.kind, "master_stop": self.store.stop_state(),
                "device": {"transport": self.dev.transport, "wireless": self.dev.is_wireless, "battery": self.dev.battery()},
                "delegation": {"depth_max": c.depth_max, "generation": c.gens},
                "quarantined_for_s": round(max(0.0, q[0]["until"] - now()), 1) if q else 0}

    def _h_get(self, c: Caller, ns: str, key: str, reason: str = "") -> dict:
        self._gate(c, "get")
        target = self._check_id(ns, key)
        if SENSITIVE_RE.search(key):
            raise PermissionDenied("that setting is classified as sensitive")
        self._authorize(c, "get", target)
        val = self.dev.get(ns, key)
        self._log(c, "get", target, val, "ok", _clean_reason(reason))
        return {"target": target, "value": val}

    def _h_put(self, c: Caller, ns: str, key: str, value: Any, reason: str = "", wait: float = 0) -> dict:
        self._gate(c, "put")
        target = self._check_id(ns, key)
        if target in HARD_DENY:
            raise PermissionDenied(f"{target} is locked for all agents")
        spec = SETTINGS.get(target)
        if not spec:
            raise InvalidRequest(f"{target} is not a managed setting")
        self._authorize(c, "put", target)
        value = spec.normalize(value)
        reason = self._need_reason(c, reason)
        params = {"ns": ns, "key": key, "value": value}
        denial = self._run_hooks(c, "put", target, params)
        if denial:
            raise PermissionDenied(denial)
        self._flap_check(c, target)
        r = self._approval_gate(c, "put", target, params, reason, wait, f"{c.lineage} wants {target} = {value}")
        return r if r is not None else self._execute(c, "put", params, reason)

    def _h_toggle(self, c: Caller, name: str, state: Any, reason: str = "", wait: float = 0) -> dict:
        self._gate(c, "toggle")
        if not isinstance(name, str):
            raise InvalidRequest("toggle name must be a string")
        name = name.lower()
        if name not in TOGGLES:
            raise InvalidRequest(f"unknown toggle; choose from {', '.join(TOGGLES)}")
        if isinstance(state, bool):
            on = state
        elif isinstance(state, str) and state.lower() in ("on", "off", "true", "false", "1", "0"):
            on = state.lower() in ("on", "true", "1")
        else:
            raise InvalidRequest("state must be on or off")
        target = f"toggle:{name}"
        self._authorize(c, "toggle", target)
        reason = self._need_reason(c, reason)
        params = {"name": name, "on": on}
        denial = self._run_hooks(c, "toggle", target, params)
        if denial:
            raise PermissionDenied(denial)
        self._flap_check(c, target)
        r = self._approval_gate(c, "toggle", target, params, reason, wait, f"{c.lineage} wants {name} {'on' if on else 'off'}")
        return r if r is not None else self._execute(c, "toggle", params, reason)

    def _h_volume(self, c: Caller, stream: str, level: Any, reason: str = "", wait: float = 0) -> dict:
        self._gate(c, "volume")
        if not isinstance(stream, str):
            raise InvalidRequest("stream must be a string")
        stream = stream.lower()
        if stream not in STREAMS:
            raise InvalidRequest(f"stream must be one of {', '.join(STREAMS)}")
        if isinstance(level, bool) or not re.fullmatch(r"\d{1,2}", str(level)) or int(level) > 30:
            raise InvalidRequest("level must be a whole number from 0 to 30")
        target = f"volume:{stream}"
        self._authorize(c, "volume", target)
        reason = self._need_reason(c, reason)
        params = {"stream": stream, "level": int(level)}
        denial = self._run_hooks(c, "volume", target, params)
        if denial:
            raise PermissionDenied(denial)
        self._flap_check(c, target)
        r = self._approval_gate(c, "volume", target, params, reason, wait, f"{c.lineage} wants {stream} volume = {level}")
        return r if r is not None else self._execute(c, "volume", params, reason)

    def _h_snapshot(self, c: Caller, reason: str = "") -> dict:
        self._gate(c, "snapshot")
        out: Dict[str, Any] = {}
        errors: List[str] = []
        for ns, key in SNAPSHOT_KEYS:
            t = f"{ns}:{key}"
            if self._can(c, "get", t):
                try:
                    out[t] = self.dev.get(ns, key)
                except DeviceError:
                    out[t] = None
                    errors.append(t)
        if errors:
            out["errors"] = errors
        out["device:battery_level"] = self.dev.battery()
        self._log(c, "snapshot", "-", f"{len(out)} values", "ok", _clean_reason(reason))
        return out

    def _h_spawn(self, c: Caller, label: str, ttl: Optional[float] = None, readonly: bool = False,
                 targets: Optional[List[str]] = None, actions: Optional[List[str]] = None) -> dict:
        self._gate(c, "spawn")
        if not c.token:
            raise InvalidRequest("spawn needs a token; local callers have none")
        if not isinstance(label, str) or not SAFE_LABEL.match(label):
            raise InvalidRequest("label must be 1-32 chars of letters, digits, _ . -")
        if c.gens + 1 > c.depth_max:
            raise PermissionDenied(f"{c.lineage} cannot spawn deeper (max delegation depth is {c.depth_max})")
        child = attenuate(c.token, build_caveats(ttl, readonly, targets, actions, label=label))
        self._log(c, "spawn", label, {"ttl": ttl, "readonly": readonly, "targets": targets, "actions": actions}, "ok")
        return {"token": child, "lineage": f"{c.lineage}/{label}", "depth_left": c.depth_max - c.gens - 1}

    def _h_confirm(self, c: Caller, journal_id: int) -> dict:
        self._gate(c, "confirm")
        if isinstance(journal_id, bool) or not isinstance(journal_id, int):
            raise InvalidRequest("journal_id must be an integer")
        rows = self.store.q("SELECT agent FROM journal WHERE id=?", (int(journal_id),))
        if not rows or rows[0]["agent"] != c.agent:
            raise PermissionDenied("no such change for this agent")
        with self.store.tx() as db:
            n = db.execute("UPDATE reverts SET state='confirmed' WHERE journal_id=? AND state='armed'", (int(journal_id),)).rowcount
        if not n:
            raise InvalidRequest("nothing to confirm (already confirmed, reverted, or never armed)")
        self._log(c, "confirm", str(journal_id), "", "ok")
        return {"journal_id": int(journal_id), "confirmed": True}

    # ---- execution ----
    def _execute(self, c: Caller, action: str, params: dict, reason: str, approved_by: Optional[str] = None) -> dict:
        fn = {"put": self._x_put, "toggle": self._x_toggle, "volume": self._x_volume}.get(action)
        if fn is None:
            raise InvalidRequest(f"unknown executable action {action!r}")
        # Serialize device writes: before/after journaling is only truthful
        # if two writes cannot interleave around the device calls.
        with self._write_lock:
            return self._execute_locked(c, fn, params, reason, approved_by)

    def _execute_locked(self, c, fn, params, reason, approved_by):
        # A human who explicitly approved a change has already judged it, so no auto-revert is armed.
        res = fn(c, params, reason + (f" [approved by {approved_by}]" if approved_by else ""), bool(approved_by))
        if approved_by:
            res["approved_by"] = approved_by
        return res

    def _journal(self, c: Caller, kind: str, target: str, before: Any, after: Any) -> int:
        with self.store.tx() as db:
            return db.execute("INSERT INTO journal(ts,agent,lineage,kind,target,before,after) VALUES(?,?,?,?,?,?,?)",
                              (now(), c.agent, c.lineage, kind, target, str(before), str(after))).lastrowid

    def _x_put(self, c: Caller, p: dict, reason: str, approved: bool = False) -> dict:
        ns, key, value = p["ns"], p["key"], p["value"]
        target = f"{ns}:{key}"
        spec = SETTINGS[target]
        before = self.dev.get(ns, key)
        self.dev.put(ns, key, value)
        try:
            after = self.dev.get(ns, key)
        except DeviceError:
            after = "unverified"
        ok = spec.same(after, value)
        jid = self._journal(c, "put", target, before, after)
        self._log(c, "put", target, f"{before} -> {after}", "ok" if ok else "unverified", reason)
        risky = (target == "system:screen_brightness" and int(value) <= 10) or \
                (target == "system:screen_off_timeout" and int(value) <= 15000)
        res = {"target": target, "before": before, "after": after, "verified": ok, "journal_id": jid}
        win = self._arm_revert(c, jid) if (risky and not approved) else None
        if win:
            res["confirm_within_s"] = win
        return res

    def _x_toggle(self, c: Caller, p: dict, reason: str, approved: bool = False) -> dict:
        name, on = p["name"], p["on"]
        target = f"toggle:{name}"
        before = self.dev.probe(name)
        self.dev.toggle(name, on)
        after: Optional[bool] = None
        for _ in range(12):
            try:
                after = self.dev.probe(name)
            except DeviceError:
                after = None
                break
            if after is None or after == on:
                break
            time.sleep(0.25)
        verified = None if after is None else (after == on)
        jid = self._journal(c, "toggle", target, "?" if before is None else ("on" if before else "off"),
                            "?" if after is None else ("on" if after else "off"))
        self._log(c, "toggle", target, "on" if on else "off", "ok" if verified in (True, None) else "unverified", reason)
        res = {"name": name, "state": "on" if on else "off", "verified": verified, "journal_id": jid}
        if not approved and ((name in ("wifi", "data") and not on) or (name == "airplane" and on)):
            win = self._arm_revert(c, jid)
            if win:
                res["confirm_within_s"] = win
        return res

    def _x_volume(self, c: Caller, p: dict, reason: str, approved: bool = False) -> dict:
        idx, level = STREAMS[p["stream"]], p["level"]
        target = f"volume:{p['stream']}"
        before = self.dev.get_volume(idx)
        self.dev.set_volume(idx, level)
        try:
            after: Any = self.dev.get_volume(idx)
            verified = after == level
        except DeviceError:
            after, verified = "unverified", False
        jid = self._journal(c, "volume", target, before, after)
        self._log(c, "volume", target, f"{before} -> {after}", "ok" if verified else "unverified", reason)
        return {"stream": p["stream"], "before": before, "after": after, "verified": verified, "journal_id": jid}

    # ---- confirm-or-revert and undo ----
    def _arm_revert(self, c: Caller, jid: int) -> Optional[float]:
        if c.kind != "agent":
            return None  # a human at the CLI can run `undo`
        due = now() + self.revert_window
        with self.store.tx() as db:
            db.execute("INSERT OR REPLACE INTO reverts VALUES(?,?,?)", (jid, due, "armed"))
        try:
            proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "_revert", str(jid)],
                             env=dict(os.environ, WICK_HOME=str(self.home)), start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            # The change is already applied+journaled; a spawn failure must
            # not report failure for it. Mark the revert failed + audit so
            # the gap is visible, and tell the caller no window is armed.
            with self.store.tx() as db:
                db.execute("UPDATE reverts SET state='failed' WHERE journal_id=?", (jid,))
            self.store.audit(c.agent, c.lineage, "revert", str(jid), f"could not spawn revert process: {e}", "failed")
            return None
        self._procs = [p for p in getattr(self, "_procs", []) if p.poll() is None] + [proc]
        # Reaper: hold the Popen reference until wait() reaps the child, so a
        # garbage-collected Gateway never leaks a zombie / ResourceWarning.
        threading.Thread(target=proc.wait, daemon=True, name=f"wick-revert-reaper-{jid}").start()
        return self.revert_window

    def run_revert(self, jid: int) -> None:
        """Runs in a detached process: waits for the deadline, reverts unless confirmed."""
        while True:
            r = self.store.q("SELECT due, state FROM reverts WHERE journal_id=?", (jid,))
            if not r or r[0]["state"] != "armed":
                return
            remaining = r[0]["due"] - now()
            if remaining <= 0:
                break
            time.sleep(min(0.5, remaining))
        with self.store.tx() as db:
            n = db.execute("UPDATE reverts SET state='reverting' WHERE journal_id=? AND state='armed'", (jid,)).rowcount
        if not n:
            return
        rows = self.store.q("SELECT * FROM journal WHERE id=?", (jid,))
        if not rows:
            with self.store.tx() as db:
                db.execute("UPDATE reverts SET state='failed' WHERE journal_id=?", (jid,))
            return
        entry = rows[0]
        try:
            self._undo_entry(entry, "AUTO-REVERT")
            state = "reverted"
        except GatewayError as e:
            self.store.audit("AUTO-REVERT", entry["lineage"], "revert", entry["target"], str(e), "failed")
            state = "failed"
        with self.store.tx() as db:
            db.execute("UPDATE reverts SET state=? WHERE journal_id=?", (state, jid))

    def _sweep_reverts(self, spawn: bool = True) -> List[int]:
        """Re-arm confirm-or-revert watchers after a restart/reboot.

        The detached revert process does not survive a reboot; without a
        sweep, an armed revert would simply never fire. Called by serve().
        spawn=False runs due reverts inline (tests / one-shot CLI use)."""
        rows = self.store.q("SELECT journal_id FROM reverts WHERE state='armed'")
        jids = [r["journal_id"] for r in rows]
        for jid in jids:
            if spawn:
                try:
                    proc = subprocess.Popen(
                        [sys.executable, str(Path(__file__).resolve()), "_revert", str(jid)],
                        env=dict(os.environ, WICK_HOME=str(self.home)), start_new_session=True,
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    threading.Thread(target=proc.wait, daemon=True,
                                     name=f"wick-revert-reaper-{jid}").start()
                except OSError:
                    pass  # next serve() sweeps again; row stays armed
            else:
                self.run_revert(jid)
        return jids

    def _undo_entry(self, e: sqlite3.Row, by: str) -> dict:
        kind, target, before = e["kind"], e["target"], e["before"]
        # Claim first (atomic): two concurrent undos of one entry must not
        # both restore. Released again if the device write fails.
        with self.store.tx() as db:
            claimed = db.execute(
                "UPDATE journal SET undone=1 WHERE id=? AND undone=0", (e["id"],)).rowcount
        if not claimed:
            raise InvalidRequest(f"journal entry {e['id']} was already undone")
        try:
            with self._write_lock:
                if kind == "put":
                    ns, key = target.split(":", 1)
                    if ns not in NAMESPACES or not SAFE_ID.match(key):
                        raise InvalidRequest(f"corrupt journal target {target!r}")
                    if before == "null":
                        self.dev.delete(ns, key)
                    else:
                        self.dev.put(ns, key, before)
                elif kind == "toggle":
                    name = target.split(":", 1)[1] if ":" in target else ""
                    if name not in TOGGLES:
                        raise InvalidRequest(f"corrupt journal target {target!r}")
                    if before not in ("on", "off"):
                        raise InvalidRequest(f"cannot undo {target}: the previous state was unknown")
                    self.dev.toggle(name, before == "on")
                elif kind == "volume":
                    stream = target.split(":", 1)[1] if ":" in target else ""
                    if stream not in STREAMS:
                        raise InvalidRequest(f"corrupt journal target {target!r}")
                    try:
                        level = int(before)
                    except (TypeError, ValueError):
                        raise InvalidRequest(f"corrupt journal volume value {before!r}")
                    self.dev.set_volume(STREAMS[stream], level)
                else:
                    raise InvalidRequest(f"corrupt journal kind {kind!r}")
        except BaseException:
            with self.store.tx() as db:
                db.execute("UPDATE journal SET undone=0 WHERE id=?", (e["id"],))
            raise
        with self.store.tx() as db:
            db.execute("UPDATE reverts SET state='reverted' WHERE journal_id=? AND state='armed'", (e["id"],))
        self.store.audit(by, e["lineage"], "undo", target, f"restored {before}", "ok")
        return {"journal_id": e["id"], "target": target, "restored": before}

    # ---- admin routing for the HTTP API ----
    def admin_route(self, name: str, p: dict) -> Any:
        def _id(key: str = "id") -> str:
            v = p.get(key)
            if not isinstance(v, str) or not (0 < len(v) <= 128):
                raise InvalidRequest(f"{key} must be a short string")
            return v

        def _int(key: str, default: int) -> int:
            v = p.get(key, default)
            if isinstance(v, bool):
                raise InvalidRequest(f"{key} must be an integer")
            if isinstance(v, str) and re.fullmatch(r"-?\d{1,9}", v):
                return int(v)
            if isinstance(v, int):
                return v
            raise InvalidRequest(f"{key} must be an integer")

        def _readonly() -> bool:
            v = p.get("readonly", False)
            if not isinstance(v, bool):
                # "false" the string is truthy in Python; never guess here.
                raise InvalidRequest("readonly must be a boolean")
            return v

        routes: Dict[str, Callable[[], Any]] = {
            "stop": lambda: self.stop("ADMIN-API", _clean_reason(p.get("reason", ""))),
            "resume": lambda: self.resume("ADMIN-API"),
            "approve": lambda: self.approve(_id(), "ADMIN-API"),
            "deny": lambda: self.deny(_id(), "ADMIN-API"),
            "undo": lambda: self.undo(_int("n", 1),
                                      p.get("agent") if isinstance(p.get("agent"), str) else None,
                                      "ADMIN-API"),
            "revoke": lambda: self.revoke(_id()),
            "release": lambda: self.release(_id("agent")),
            "mint": lambda: self.mint(_id("agent"), p.get("ttl"), _readonly(),
                                      p.get("targets"), p.get("actions")),
            "approvals": lambda: self.approvals(
                p.get("status") if p.get("status") in
                ("pending", "approving", "executed", "denied", "expired", "failed") else None),
            "audit": lambda: self.tail_audit(_int("n", 20)),
            "verify": self.verify_audit,
        }
        if name not in routes:
            raise InvalidRequest("unknown admin route")
        return routes[name]()

    # ---- HTTP API ----
    def serve(self, host: str = "127.0.0.1", port: int = 8787, cors_origin: Optional[str] = None, block: bool = True):
        if not isinstance(host, str) or not host:
            raise InvalidRequest("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise InvalidRequest("port must be an integer in 0..65535")
        if cors_origin == "*":
            # Wildcard CORS + bearer tokens: any website could spend a
            # leaked token from the victim's browser. Name the origin.
            raise InvalidRequest("cors_origin must be an explicit origin, not '*'")
        gw = self
        # Bounded concurrency: ThreadingHTTPServer otherwise spawns a
        # thread per connection and a slow adb call (15s) per request is
        # a thread-exhaustion lever.
        slots = threading.BoundedSemaphore(32)
        # Failed-auth throttle per source IP (bounded table, pruned).
        auth_fails: Dict[str, List[float]] = {}
        auth_lock = threading.Lock()

        def auth_throttled(ip: str) -> bool:
            t = now()
            with auth_lock:
                hits = [x for x in auth_fails.get(ip, []) if t - x < 60]
                auth_fails[ip] = hits
                return len(hits) >= 20

        def auth_failed(ip: str) -> None:
            t = now()
            with auth_lock:
                if len(auth_fails) > 1024:  # prune stale entries, hard bound
                    for k in [k for k, v in auth_fails.items() if not v or t - v[-1] >= 60]:
                        del auth_fails[k]
                auth_fails.setdefault(ip, []).append(t)

        def auth_ok(ip: str) -> None:
            with auth_lock:
                auth_fails.pop(ip, None)

        class H(BaseHTTPRequestHandler):
            server_version = "WickGateway/" + VERSION
            sys_version = ""  # do not advertise the Python version
            timeout = 10  # slow-loris guard on request reads

            def log_message(self, *a):  # silence default stderr logging
                pass

            def _send(self, code: int, obj: dict) -> None:
                body = json.dumps(obj, default=str).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    if cors_origin:
                        self.send_header("Access-Control-Allow-Origin", cors_origin)
                        self.send_header("Vary", "Origin")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass  # client vanished; nothing useful left to do

            def _handle(self, method: str) -> None:
                if not slots.acquire(blocking=False):
                    self._send(503, {"ok": False, "error": "busy", "message": "too many concurrent requests"})
                    return
                try:
                    self._dispatch(method)
                finally:
                    slots.release()

            def _dispatch(self, method: str) -> None:
                ip = self.client_address[0] if self.client_address else "?"
                try:
                    if self.headers.get("Transfer-Encoding"):
                        # BaseHTTPRequestHandler does not decode chunked
                        # bodies; accepting TE invites request smuggling
                        # behind any proxy. Content-Length only.
                        raise InvalidRequest("Transfer-Encoding is not accepted; use Content-Length")
                    url = urlparse(self.path)
                    h = self.headers.get("Authorization", "")
                    tok = h[7:].strip() if h.lower().startswith("bearer ") else ""
                    if auth_throttled(ip):
                        self._send(429, {"ok": False, "error": "rate_limited",
                                         "message": "too many failed auth attempts; wait a minute"})
                        return
                    params: dict = {}
                    if method == "POST":
                        n = int(self.headers.get("Content-Length") or 0)
                        if n < 0:
                            raise InvalidRequest("invalid Content-Length")
                        if n > 65536:
                            raise InvalidRequest("body too large")
                        params = json.loads(self.rfile.read(n) or b"{}") if n else {}
                        if not isinstance(params, dict):
                            raise InvalidRequest("JSON object expected")
                    else:
                        params = {k: v[0] for k, v in parse_qs(url.query).items()}
                    if url.path.startswith("/v1/admin/"):
                        route = url.path[len("/v1/admin/"):]
                        if method == "GET" and route not in ("approvals", "audit", "verify"):
                            self._send(405, {"ok": False, "error": "invalid",
                                             "message": "admin mutations require POST"})
                            return
                        if not tok or not hmac.compare_digest(tok, gw.store.admin_token):
                            auth_failed(ip)
                            raise AuthError("admin token required")
                        auth_ok(ip)
                        result = gw.admin_route(route, params)
                    else:
                        action = url.path[len("/v1/"):] if url.path.startswith("/v1/") else ""
                        if action not in AGENT_ACTIONS:
                            raise InvalidRequest("unknown route")
                        if method == "GET" and action not in ("get", "status", "snapshot"):
                            self._send(405, {"ok": False, "error": "invalid",
                                             "message": "state-changing actions require POST"})
                            return
                        try:
                            caller = gw.caller_from_token(tok)
                        except AuthError:
                            auth_failed(ip)
                            raise
                        auth_ok(ip)
                        result = gw.call(caller, action, **params)
                    self._send(200, {"ok": True, "result": result})
                except ApprovalRequired as e:
                    self._send(202, {"ok": False, "error": e.code, "approval_id": e.approval_id, "message": str(e)})
                except GatewayError as e:
                    self._send(e.http, {"ok": False, "error": e.code, "message": str(e), **e.extra})
                except (ValueError, json.JSONDecodeError):
                    self._send(400, {"ok": False, "error": "invalid", "message": "malformed request"})
                except Exception:
                    self._send(500, {"ok": False, "error": "internal", "message": "internal error"})

            def do_GET(self): self._handle("GET")
            def do_POST(self): self._handle("POST")

            def _method_not_allowed(self):
                self._send(405, {"ok": False, "error": "invalid", "message": "method not allowed"})

            do_PUT = _method_not_allowed
            do_DELETE = _method_not_allowed
            do_PATCH = _method_not_allowed

            def do_OPTIONS(self):
                try:
                    self.send_response(204)
                    if cors_origin:
                        self.send_header("Access-Control-Allow-Origin", cors_origin)
                        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                    self.end_headers()
                except OSError:
                    pass

        ThreadingHTTPServer.daemon_threads = True
        srv = ThreadingHTTPServer((host, port), H)
        if host not in ("127.0.0.1", "localhost", "::1"):
            print("WARNING: serving on a non-loopback address without TLS. Put it behind a TLS "
                  "reverse proxy or a private tunnel.", file=sys.stderr)
        # Restart safety: re-arm confirm-or-revert watchers that a reboot
        # or crash may have killed while their rows stayed 'armed'.
        try:
            gw._sweep_reverts(spawn=True)
        except Exception:
            pass
        if block:
            import signal as _signal
            old_term = None
            if threading.current_thread() is threading.main_thread():
                def _on_term(signum, frame):
                    threading.Thread(target=srv.shutdown, daemon=True).start()
                try:
                    old_term = _signal.signal(_signal.SIGTERM, _on_term)
                except (ValueError, OSError):
                    old_term = None
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
                if old_term is not None:
                    try:
                        _signal.signal(_signal.SIGTERM, old_term)
                    except (ValueError, OSError):
                        pass
            return srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _emit(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _require_admin(args, gw: Gateway) -> None:
    tok = args.admin_token or ""
    if tok and hmac.compare_digest(tok, gw.store.admin_token):
        return
    if sys.stdin is not None and sys.stdin.isatty():
        return
    raise AuthError("human-only command: run it from a terminal, or pass --admin-token / WICK_ADMIN_TOKEN")


def _caller(args, gw: Gateway) -> Caller:
    tok = args.token or os.environ.get("WICK_TOKEN")
    if tok:
        return gw.caller_from_token(tok)
    if args.agent:
        return gw.local_caller(args.agent)
    raise AuthError("pass --agent NAME (local) or --token / WICK_TOKEN")


def build_parser() -> argparse.ArgumentParser:
    def common(default):
        c = argparse.ArgumentParser(add_help=False)
        c.add_argument("--home", default=default)
        c.add_argument("--agent", default=default)
        c.add_argument("--token", default=default)
        c.add_argument("--admin-token", default=os.environ.get("WICK_ADMIN_TOKEN") if default is None else default)
        return c

    ap = argparse.ArgumentParser(prog="wick_settings", description="WICK Settings Gateway " + VERSION, parents=[common(None)])
    # Options work before or after the subcommand; the subparser copies must not overwrite earlier values.
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=type(
        "SubParser", (argparse.ArgumentParser,), {"__init__": lambda self, **kw: argparse.ArgumentParser.__init__(
            self, parents=[common(argparse.SUPPRESS)], **kw)}))

    def add_change(name, *pos):
        p = sub.add_parser(name)
        for a in pos:
            p.add_argument(a)
        p.add_argument("--reason", default="")
        p.add_argument("--wait", type=float, default=0, help="seconds to wait for a human approval")
        return p

    p = sub.add_parser("get"); p.add_argument("ns"); p.add_argument("key"); p.add_argument("--reason", default="")
    add_change("put", "ns", "key", "value")
    p = add_change("toggle", "name"); p.add_argument("state", choices=["on", "off"])
    add_change("volume", "stream", "level")
    sub.add_parser("snapshot"); sub.add_parser("status")
    p = sub.add_parser("confirm"); p.add_argument("journal_id", type=int)

    def add_scope(p):
        p.add_argument("--ttl", type=float); p.add_argument("--readonly", action="store_true")
        p.add_argument("--targets", nargs="*"); p.add_argument("--actions", nargs="*")

    p = sub.add_parser("spawn"); p.add_argument("label"); add_scope(p)
    p = sub.add_parser("mint"); p.add_argument("agent_name"); add_scope(p)
    p = sub.add_parser("attenuate"); p.add_argument("token_in"); p.add_argument("--label"); add_scope(p)
    p = sub.add_parser("stop"); p.add_argument("reason", nargs="?", default="")
    sub.add_parser("resume")
    p = sub.add_parser("approvals"); p.add_argument("--status")
    for n in ("approve", "deny", "revoke"):
        p = sub.add_parser(n); p.add_argument("id")
    p = sub.add_parser("undo"); p.add_argument("n", nargs="?", type=int, default=1); p.add_argument("--for", dest="for_agent")
    p = sub.add_parser("release"); p.add_argument("agent_name")
    p = sub.add_parser("audit"); p.add_argument("--tail", type=int, default=20)
    sub.add_parser("verify")
    p = sub.add_parser("serve"); p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787); p.add_argument("--cors-origin")
    p = sub.add_parser("_revert"); p.add_argument("jid", type=int)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "attenuate":  # offline: needs neither keys nor a server
            _emit({"token": attenuate(args.token_in, build_caveats(args.ttl, args.readonly, args.targets, args.actions, args.label))})
            return 0
        gw = Gateway(home=args.home)
        c = args.cmd
        if c == "_revert":
            gw.run_revert(args.jid); return 0
        if c == "stop":
            _emit(gw.stop("CLI", args.reason)); return 0  # stopping is always safe, so it is never gated
        if c == "verify":
            r = gw.verify_audit(); _emit(r); return 0 if r["ok"] else 1
        if c == "audit":
            _emit(gw.tail_audit(args.tail)); return 0
        if c == "serve":
            print(f"WICK gateway {VERSION} on http://{args.host}:{args.port}  (admin token: {gw.home / 'admin.key'}, hex)", file=sys.stderr)
            gw.serve(args.host, args.port, args.cors_origin); return 0
        if c in ("resume", "approvals", "approve", "deny", "revoke", "undo", "release", "mint"):
            _require_admin(args, gw)
            if c == "resume": _emit(gw.resume("CLI"))
            elif c == "approvals": _emit(gw.approvals(args.status))
            elif c == "approve": _emit(gw.approve(args.id, "CLI"))
            elif c == "deny": _emit(gw.deny(args.id, "CLI"))
            elif c == "revoke": _emit(gw.revoke(args.id))
            elif c == "undo": _emit(gw.undo(args.n, args.for_agent, "CLI"))
            elif c == "release": _emit(gw.release(args.agent_name))
            elif c == "mint": _emit(gw.mint(args.agent_name, args.ttl, args.readonly, args.targets, args.actions))
            return 0
        caller = _caller(args, gw)
        kw: Dict[str, Any] = {}
        if c == "get": kw = dict(ns=args.ns, key=args.key, reason=args.reason)
        elif c == "put": kw = dict(ns=args.ns, key=args.key, value=args.value, reason=args.reason, wait=args.wait)
        elif c == "toggle": kw = dict(name=args.name, state=args.state, reason=args.reason, wait=args.wait)
        elif c == "volume": kw = dict(stream=args.stream, level=args.level, reason=args.reason, wait=args.wait)
        elif c == "confirm": kw = dict(journal_id=args.journal_id)
        elif c == "spawn": kw = dict(label=args.label, ttl=args.ttl, readonly=args.readonly, targets=args.targets, actions=args.actions)
        _emit(gw.call(caller, c, **kw))
        return 0
    except ApprovalRequired as e:
        _emit({"status": "pending_approval", "approval_id": e.approval_id, "summary": str(e)})
        return e.exit_code
    except GatewayError as e:
        print(json.dumps({"error": e.code, "message": str(e), **e.extra}), file=sys.stderr)
        return e.exit_code
    except BrokenPipeError:
        return 1
    except (sqlite3.Error, OSError) as e:
        # No tracebacks (paths/internals) for ordinary operational failures.
        print(json.dumps({"error": "operational", "message": str(e)[:300]}), file=sys.stderr)
        return 6


if __name__ == "__main__":
    sys.exit(main())
