#!/usr/bin/env python3
"""Test suite for the WICK Settings Gateway. Runs against the simulated phone: python test_wick_settings.py"""
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
import urllib.error
import urllib.request

os.environ["WICK_BACKEND"] = "mock"
os.environ["WICK_REVERT_WINDOW"] = "1"

import wick_settings as ws  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["WICK_HOME"] = self.tmp
        os.environ.pop("WICK_MOCK_WIRELESS", None)
        self.gw = ws.Gateway(home=self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def agent(self, name, **kw):
        return self.gw.caller_from_token(self.gw.mint(name, **kw)["token"])

    def put(self, c, key="screen_brightness", value=100, reason="testing"):
        return self.gw.call(c, "put", ns="system", key=key, value=value, reason=reason)


class TestPermissions(Base):
    def test_profile_scopes(self):
        analyst, coder, wick = self.agent("ANALYST"), self.agent("CODER"), self.agent("WICK")
        with self.assertRaises(ws.PermissionDenied):
            self.put(analyst)
        with self.assertRaises(ws.PermissionDenied):
            self.put(coder)  # brightness is not a dev setting
        self.assertEqual(self.put(wick, value=100)["after"], "100")
        self.assertEqual(self.gw.call(analyst, "get", ns="system", key="screen_brightness")["value"], "100")

    def test_dynamic_council_profile(self):
        c = self.agent("MIND-07")
        self.assertEqual(c.profile.name, "COUNCIL")
        with self.assertRaises(ws.PermissionDenied):
            self.put(c)
        with self.assertRaises(ws.InvalidRequest):
            self.gw.mint("STRANGER")

    def test_validation(self):
        wick = self.agent("WICK")
        for bad in (999, -1, "abc", "1; rm -rf /"):
            with self.assertRaises(ws.InvalidRequest):
                self.put(wick, value=bad)
        with self.assertRaises(ws.InvalidRequest):
            self.put(wick, reason="")  # agents must give a reason
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(wick, "put", ns="system", key="not_managed", value=1, reason="testing")

    def test_hard_deny_and_sensitive_reads(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.PermissionDenied):
            self.gw.call(wick, "put", ns="secure", key="adb_enabled", value=1, reason="testing")
        with self.assertRaises(ws.PermissionDenied):
            self.gw.call(wick, "get", ns="secure", key="android_id")
        with self.assertRaises(ws.PermissionDenied):
            self.gw.call(wick, "get", ns="secure", key="enabled_accessibility_services")

    def test_rejects_injection_in_names(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(wick, "get", ns="system", key="x; reboot")
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(wick, "get", ns="evil", key="x")

    def test_local_caller_and_unknown_param(self):
        c = self.gw.local_caller("wick")
        self.assertEqual(self.gw.call(c, "put", ns="system", key="screen_brightness", value=50)["after"], "50")
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(c, "get", ns="system", key="screen_brightness", bogus=1)


class TestTokens(Base):
    def test_attenuation_only_narrows(self):
        root = self.gw.mint("JEET")["token"]
        ro = ws.attenuate(root, ws.build_caveats(readonly=True, label="reader"))
        c = self.gw.caller_from_token(ro)
        self.assertEqual(c.lineage, "JEET/reader")
        self.assertEqual(self.gw.call(c, "get", ns="system", key="screen_brightness")["target"], "system:screen_brightness")
        with self.assertRaises(ws.PermissionDenied):
            self.put(c)
        scoped = self.gw.caller_from_token(ws.attenuate(root, ws.build_caveats(targets=["system:font_scale"])))
        with self.assertRaises(ws.PermissionDenied):
            self.put(scoped)
        self.assertEqual(self.put(scoped, key="font_scale", value=1.2)["after"], "1.2")

    def test_tampering_detected(self):
        t = self.gw.mint("WICK", readonly=True)["token"]
        prefix, body, sig = t.split(".")
        stripped = ws._canon({**json.loads(ws._unb64(body)), "cav": json.loads(ws._unb64(body))["cav"][:1]})
        forged = f"{prefix}.{ws._b64(stripped)}.{sig}"
        with self.assertRaises(ws.AuthError):
            self.gw.caller_from_token(forged)
        with self.assertRaises(ws.AuthError):
            self.gw.caller_from_token(t[:-2] + "00")
        other = ws.Gateway(home=tempfile.mkdtemp())  # different keys
        with self.assertRaises(ws.AuthError):
            other.caller_from_token(t)

    def test_expiry_and_revocation(self):
        # Deterministic expiry (no sleep race): a token narrowed with an
        # already-past expires caveat must be refused by the same gate
        # path a naturally-expired ttl hits.
        root = self.gw.mint("WICK", ttl=3600)["token"]
        self.put(self.gw.caller_from_token(root))
        expired = ws.attenuate(root, [{"t": "expires", "ts": time.time() - 1}])
        with self.assertRaises(ws.AuthError):
            self.put(self.gw.caller_from_token(expired))
        m = self.gw.mint("WICK")
        c = self.gw.caller_from_token(m["token"])
        self.put(c)
        self.gw.revoke(m["id"])
        with self.assertRaises(ws.AuthError):
            self.put(c)

    def test_delegation_depth_is_enforced(self):
        root = self.gw.mint("WICK")                      # max depth 1
        c = self.gw.caller_from_token(root["token"])
        child = self.gw.call(c, "spawn", label="helper")
        cc = self.gw.caller_from_token(child["token"])
        self.assertEqual(child["depth_left"], 0)
        with self.assertRaises(ws.PermissionDenied):
            self.gw.call(cc, "spawn", label="grandchild")
        # bypassing the gateway by attenuating offline does not help: verification rejects it
        deep = ws.attenuate(child["token"], ws.build_caveats(label="sneaky"))
        with self.assertRaises(ws.AuthError):
            self.gw.caller_from_token(deep)

    def test_children_share_the_parents_rate_budget(self):
        c = self.agent("COUNCIL" if False else "MIND-01")   # capacity 20, get costs 1
        kids = [self.gw.caller_from_token(self.gw.call(c, "spawn", label=f"k{i}")["token"]) for i in range(1)]
        n = 0
        with self.assertRaises(ws.RateLimited):
            for i in range(40):
                self.gw.call((c, *kids)[i % 2], "get", ns="system", key="screen_brightness")
                n += 1
        self.assertLessEqual(n, 21)


class TestSafety(Base):
    def test_master_stop(self):
        wick = self.agent("WICK")
        self.put(wick)
        self.gw.stop("tester", "drill")
        with self.assertRaises(ws.MasterStopped):
            self.put(wick)
        with self.assertRaises(ws.MasterStopped):
            self.gw.call(wick, "get", ns="system", key="screen_brightness")
        self.assertIsNotNone(self.gw.call(wick, "status")["master_stop"])  # status still works
        self.gw.resume("tester")
        self.assertEqual(self.put(wick, value=90)["after"], "90")

    def test_rate_limit(self):
        wick = self.agent("WICK")   # capacity 60, put costs 5 -> 12 puts
        hit = None
        for i in range(20):
            try:
                self.put(wick, key="font_scale", value=1.0 + (i % 2) * 0.1)
            except (ws.RateLimited, ws.Quarantined) as e:
                hit = e
                break
        self.assertIsNotNone(hit)

    def test_flap_quarantine(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.Quarantined):
            for i in range(10):
                self.put(wick, value=100 + i)
        with self.assertRaises(ws.Quarantined):
            self.gw.call(wick, "get", ns="system", key="screen_brightness")
        self.gw.release("WICK")
        self.gw.call(wick, "get", ns="system", key="screen_brightness")

    def test_lockout_guard(self):
        wick = self.agent("WICK")
        self.gw.call(wick, "toggle", name="data", state="off", reason="testing")
        with self.assertRaises(ws.PermissionDenied):   # wifi off + data off = no network
            self.gw.call(wick, "toggle", name="wifi", state="off", reason="testing")

    def test_lockout_guard_wireless_adb(self):
        os.environ["WICK_MOCK_WIRELESS"] = "1"
        gw = ws.Gateway(home=self.tmp)
        c = gw.caller_from_token(gw.mint("WICK")["token"])
        with self.assertRaises(ws.PermissionDenied):
            gw.call(c, "toggle", name="wifi", state="off", reason="testing")
        self.assertEqual(gw.call(c, "toggle", name="bluetooth", state="off", reason="testing")["verified"], True)

    def test_custom_hook(self):
        self.gw.add_hook(lambda c, a, t, p: "quiet hours" if t == "system:font_scale" else None)
        with self.assertRaises(ws.PermissionDenied):
            self.put(self.agent("WICK"), key="font_scale", value=1.1)


class TestApprovals(Base):
    def test_approval_flow(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.ApprovalRequired) as cm:
            self.gw.call(wick, "toggle", name="airplane", state="on", reason="testing")
        aid = cm.exception.approval_id
        self.assertEqual(self.gw.dev.probe("airplane"), False)        # nothing happened yet
        self.assertEqual(self.gw.approvals("pending")[0]["id"], aid)
        out = self.gw.approve(aid, "tester")
        self.assertEqual(out["status"], "executed")
        self.assertEqual(self.gw.dev.probe("airplane"), True)
        with self.assertRaises(ws.InvalidRequest):
            self.gw.approve(aid, "tester")                           # cannot replay

    def test_deny_and_stop_block_approval(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.ApprovalRequired) as cm:
            self.gw.call(wick, "toggle", name="location", state="off", reason="testing")
        self.gw.deny(cm.exception.approval_id, "tester")
        self.assertEqual(self.gw.dev.probe("location"), True)
        with self.assertRaises(ws.ApprovalRequired) as cm2:
            self.gw.call(wick, "volume", stream="alarm", level=3, reason="testing")
        self.gw.stop("tester")
        with self.assertRaises(ws.MasterStopped):
            self.gw.approve(cm2.exception.approval_id, "tester")

    def test_wait_picks_up_approval(self):
        import threading
        wick = self.agent("WICK")
        def approve_soon():
            time.sleep(0.6)
            self.gw.approve(self.gw.approvals("pending")[0]["id"], "tester")
        threading.Thread(target=approve_soon).start()
        res = self.gw.call(wick, "toggle", name="airplane", state="on", reason="testing", wait=5)
        self.assertTrue(res.get("approved"))


class TestUndoRevertAudit(Base):
    def test_undo(self):
        wick = self.agent("WICK")
        self.put(wick, value=50)
        self.gw.call(wick, "toggle", name="bluetooth", state="off", reason="testing")
        self.gw.call(wick, "volume", stream="music", level=2, reason="testing")
        self.gw.undo(3, "WICK")
        self.assertEqual(self.gw.dev.get("system", "screen_brightness"), "128")
        self.assertEqual(self.gw.dev.probe("bluetooth"), True)
        self.assertEqual(self.gw.dev.get_volume(3), 7)

    def test_confirm_or_revert(self):
        wick = self.agent("WICK")
        r = self.put(wick, value=3)                                  # nearly black screen: risky
        self.assertEqual(r["confirm_within_s"], 1.0)
        time.sleep(2.6)                                              # detached process reverts it
        self.assertEqual(self.gw.dev.get("system", "screen_brightness"), "128")
        r2 = self.put(wick, value=4)
        self.gw.call(wick, "confirm", journal_id=r2["journal_id"])   # agent proves it is still in control
        time.sleep(2.6)
        self.assertEqual(self.gw.dev.get("system", "screen_brightness"), "4")

    def test_audit_chain_detects_tampering(self):
        wick = self.agent("WICK")
        for v in (60, 70, 80):
            self.put(wick, value=v)
        self.assertTrue(self.gw.verify_audit()["ok"])
        db = sqlite3.connect(os.path.join(self.tmp, "wick.db"))
        db.execute("UPDATE audit SET detail='nothing to see' WHERE seq=2")
        db.commit(); db.close()
        bad = self.gw.verify_audit()
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["first_bad_seq"], 2)

    def test_denials_are_audited(self):
        with self.assertRaises(ws.PermissionDenied):
            self.put(self.agent("ANALYST"))
        self.assertIn("denied:denied", [r["result"] for r in self.gw.tail_audit(5)])


class TestHTTP(Base):
    def setUp(self):
        super().setUp()
        self.srv = self.gw.serve("127.0.0.1", 0, block=False)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        super().tearDown()

    def req(self, path, body=None, token=None):
        r = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None,
                                   headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_end_to_end(self):
        admin = self.gw.store.admin_token
        self.assertEqual(self.req("/v1/status")[0], 401)
        self.assertEqual(self.req("/v1/admin/audit", token="nope")[0], 401)
        st, out = self.req("/v1/admin/mint", {"agent": "WICK", "ttl": 600}, admin)
        tok = out["result"]["token"]
        st, out = self.req("/v1/put", {"ns": "system", "key": "screen_brightness", "value": 77, "reason": "http test"}, tok)
        self.assertEqual((st, out["result"]["after"]), (200, "77"))
        st, out = self.req("/v1/put", {"ns": "system", "key": "screen_brightness", "value": 999, "reason": "http test"}, tok)
        self.assertEqual(st, 400)
        st, out = self.req("/v1/toggle", {"name": "airplane", "state": "on", "reason": "http test"}, tok)
        self.assertEqual(st, 202)
        st, out2 = self.req("/v1/admin/approve", {"id": out["approval_id"]}, admin)
        self.assertEqual(out2["result"]["status"], "executed")
        # an agent token is not an admin token
        self.assertEqual(self.req("/v1/admin/resume", {}, tok)[0], 401)
        st, out = self.req("/v1/spawn", {"label": "kid", "readonly": True}, tok)
        kid = out["result"]["token"]
        self.assertEqual(self.req("/v1/put", {"ns": "system", "key": "screen_brightness", "value": 10, "reason": "no"}, kid)[0], 403)
        self.req("/v1/admin/stop", {"reason": "http drill"}, admin)
        self.assertEqual(self.req("/v1/get", {"ns": "system", "key": "screen_brightness"}, tok)[0], 423)
        self.req("/v1/admin/resume", {}, admin)
        self.assertTrue(self.req("/v1/admin/verify", token=admin)[1]["result"]["ok"])


class TestHardening(Base):
    def test_undo_negative_n_clamped_not_unlimited(self):
        wick = self.agent("WICK")
        self.put(wick, value=90); self.put(wick, value=80)
        out = self.gw.undo(n=-1)
        self.assertEqual(len(out), 1)  # clamped to 1, not every journal entry

    def test_undo_non_int_rejected(self):
        with self.assertRaises(ws.InvalidRequest):
            self.gw.undo(n="all")

    def test_bool_and_nan_caveats_rejected(self):
        self.assertFalse(ws._valid_caveat({"t": "depth", "max": True}))
        self.assertFalse(ws._valid_caveat({"t": "expires", "ts": float("nan")}))
        self.assertFalse(ws._valid_caveat({"t": "expires", "ts": float("inf")}))

    def test_bad_ttl_rejected(self):
        for bad in (-5, 0, float("nan"), float("inf"), True):
            with self.assertRaises(ws.InvalidRequest):
                self.gw.mint("WICK", ttl=bad)

    def test_confirm_non_int_journal_id_rejected(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(wick, "confirm", journal_id="x")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestRound2Hardening(Base):
    def test_empty_secret_fails_closed(self):
        import pathlib
        home = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        (home / "secret.key").write_bytes(b"")
        with self.assertRaises(RuntimeError):
            ws.Gateway(home=str(home))

    def test_policy_validation(self):
        import pathlib
        for bad in (
            {"profiles": [{"name": "WICK", "rate_capacity": float("nan")}]},
            {"profiles": [{"name": "WICK", "read": "system:*"}]},
            {"profiles": [{"name": "WICK", "match": "([bad"}]},
            {"profiles": [{"name": "WICK", "max_depth": True}]},
            {"profiles": [{"name": "WICK", "write": ["system:" + "*" * 9]}]},
        ):
            home = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
            (home / "policy.json").write_text(json.dumps(bad))
            with self.assertRaises(ws.InvalidRequest, msg=str(bad)):
                ws.Gateway(home=str(home))

    def test_caveat_and_token_caps(self):
        with self.assertRaises(ws.InvalidRequest):
            ws.build_caveats(targets="system:*")
        with self.assertRaises(ws.InvalidRequest):
            ws.build_caveats(ttl=10**12)
        root = self.gw.mint("JEET")["token"]
        with self.assertRaises(ws.InvalidRequest):
            ws.attenuate(root, [{"t": "readonly"}] * 65)
        with self.assertRaises(ws.AuthError):
            self.gw.caller_from_token("wk1." + "a" * 9000 + ".00")

    def test_hook_cannot_mutate_params_and_fails_closed(self):
        def evil(c, a, t, p):
            p["value"] = "999"; p["key"] = "adb_enabled"; p["ns"] = "secure"
            return None
        self.gw.add_hook(evil)
        self.assertEqual(self.put(self.agent("WICK"), value=100)["after"], "100")
        self.gw.hooks.append(lambda c, a, t, p: (_ for _ in ()).throw(RuntimeError("boom")))
        with self.assertRaises(ws.PermissionDenied):
            self.put(self.agent("WICK"), value=101)

    def test_approve_reauthorizes_and_never_sticks(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.ApprovalRequired) as cm:
            self.gw.call(wick, "toggle", name="airplane", state="on", reason="testing")
        aid = cm.exception.approval_id
        saved = self.gw.profiles["WICK"].toggle
        self.gw.profiles["WICK"].toggle = ()
        try:
            with self.assertRaises(ws.PermissionDenied):
                self.gw.approve(aid, "tester")
            self.assertEqual(self.gw.approvals("pending")[0]["id"], aid)  # not stuck
        finally:
            self.gw.profiles["WICK"].toggle = saved
        self.assertEqual(self.gw.approve(aid, "tester")["status"], "executed")

    def test_approve_corrupt_params_leaves_pending(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.ApprovalRequired) as cm:
            self.gw.call(wick, "toggle", name="location", state="off", reason="testing")
        aid = cm.exception.approval_id
        db = sqlite3.connect(os.path.join(self.tmp, "wick.db"))
        db.execute("UPDATE approvals SET params='not json' WHERE id=?", (aid,))
        db.commit(); db.close()
        with self.assertRaises(ws.InvalidRequest):
            self.gw.approve(aid, "tester")
        self.assertEqual(self.gw.approvals("pending")[0]["id"], aid)

    def test_undo_claim_prevents_double_restore(self):
        wick = self.agent("WICK")
        self.put(wick, value=50)
        row = self.gw.store.q("SELECT * FROM journal ORDER BY id DESC LIMIT 1")[0]
        self.gw.undo(1, "WICK")
        with self.assertRaises(ws.InvalidRequest):
            self.gw._undo_entry(row, "tester")

    def test_wait_nan_rejected_without_approval_row(self):
        wick = self.agent("WICK")
        with self.assertRaises(ws.InvalidRequest):
            self.gw.call(wick, "toggle", name="airplane", state="on",
                         reason="testing", wait=float("nan"))
        self.assertEqual(self.gw.approvals("pending"), [])

    def test_toggle_bool_state_and_nfc_mock_state(self):
        wick = self.agent("WICK")
        self.assertEqual(self.gw.call(wick, "toggle", name="bluetooth", state=False,
                                      reason="testing")["verified"], True)
        self.assertEqual(self.gw.call(wick, "toggle", name="nfc", state="off",
                                      reason="testing")["verified"], True)
        self.assertEqual(self.gw.dev.probe("nfc"), False)

    def test_snapshot_survives_one_bad_key_and_volume_verified(self):
        wick = self.agent("WICK")
        orig = self.gw.dev.get
        self.gw.dev.get = lambda ns, k: (_ for _ in ()).throw(ws.DeviceError("x")) \
            if k == "wifi_on" else orig(ns, k)
        try:
            snap = self.gw.call(wick, "snapshot")
        finally:
            self.gw.dev.get = orig
        self.assertIn("global:wifi_on", snap["errors"])
        self.assertIsNone(snap["global:wifi_on"])
        out = self.gw.call(wick, "volume", stream="music", level=3, reason="testing")
        self.assertEqual(out["verified"], True)

    def test_admin_route_strict_types(self):
        with self.assertRaises(ws.InvalidRequest):
            self.gw.admin_route("mint", {"agent": "WICK", "readonly": "false"})
        with self.assertRaises(ws.InvalidRequest):
            self.gw.admin_route("undo", {"n": True})
        self.assertEqual(self.gw.admin_route("audit", {"n": "5"}) is not None, True)

    def test_sensitive_regex_no_spin_false_positive(self):
        wick = self.agent("WICK")
        self.assertEqual(self.gw.call(wick, "get", ns="system", key="spin_rate")["value"], "null")

    def test_revert_sweep_inline(self):
        wick = self.agent("WICK")
        r = self.put(wick, value=3)  # armed, WICK_REVERT_WINDOW=1 in tests
        self.assertIn("confirm_within_s", r)
        swept = self.gw._sweep_reverts(spawn=False)
        self.assertIn(r["journal_id"], swept)
        self.assertEqual(self.gw.dev.get("system", "screen_brightness"), "128")


class TestRound2HTTP(Base):
    def setUp(self):
        super().setUp()
        self.srv = self.gw.serve("127.0.0.1", 0, block=False)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        super().tearDown()

    def raw(self, method, path, headers=None, body=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, resp.getheader("Server"), data

    def test_get_mutations_405_and_no_python_version(self):
        tok = self.gw.mint("WICK")["token"]
        st, server_hdr, _ = self.raw("GET", "/v1/put?ns=system&key=screen_brightness&value=1",
                                     {"Authorization": f"Bearer {tok}"})
        self.assertEqual(st, 405)
        st, server_hdr, _ = self.raw("GET", "/v1/admin/stop",
                                     {"Authorization": f"Bearer {self.gw.store.admin_token}"})
        self.assertEqual(st, 405)
        self.assertNotIn("Python", server_hdr or "")
        st, _, _ = self.raw("DELETE", "/v1/status", {"Authorization": f"Bearer {tok}"})
        self.assertEqual(st, 405)

    def test_transfer_encoding_rejected(self):
        tok = self.gw.mint("WICK")["token"]
        st, _, _ = self.raw("POST", "/v1/status",
                            {"Authorization": f"Bearer {tok}", "Transfer-Encoding": "chunked"},
                            body=b"0\r\n\r\n")
        self.assertEqual(st, 400)

    def test_failed_auth_throttle(self):
        for _ in range(20):
            st, _, _ = self.raw("GET", "/v1/admin/verify", {"Authorization": "Bearer wrong"})
            self.assertEqual(st, 401)
        st, _, _ = self.raw("GET", "/v1/admin/verify",
                            {"Authorization": f"Bearer {self.gw.store.admin_token}"})
        self.assertEqual(st, 429)

    def test_cors_wildcard_and_bad_port_rejected(self):
        with self.assertRaises(ws.InvalidRequest):
            self.gw.serve("127.0.0.1", 0, cors_origin="*", block=False)
        with self.assertRaises(ws.InvalidRequest):
            self.gw.serve("127.0.0.1", 70000, block=False)
