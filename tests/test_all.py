#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WPS 签到助手（第三方）全链路离线自动化测试套件（纯 Python 3 标准库）。

运行方式：
    python3 -O -m unittest discover -s tests -v
"""

import base64
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import notifier  # noqa: E402
import server  # noqa: E402
import wps_api  # noqa: E402
import wps_auth  # noqa: E402
import wps_crypto  # noqa: E402


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _make_der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _make_der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _make_der_len(len(val)) + val


def _make_der_int(x: int) -> bytes:
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _make_der_tlv(0x02, b)


def _make_test_rsa_pems():
    # 512-bit synthetic modulus (odd composite, valid structure for DER/RSA encryption unit test)
    n = (1 << 511) | 0x123456789ABCDEF123456789ABCDEF123456789ABCDEF123456789ABCDEF1
    e = 65537
    pkcs1_der = _make_der_tlv(0x30, _make_der_int(n) + _make_der_int(e))
    pkcs1_pem = (
        "-----BEGIN RSA PUBLIC KEY-----\n"
        + base64.b64encode(pkcs1_der).decode("ascii")
        + "\n-----END RSA PUBLIC KEY-----"
    )
    alg_id = _make_der_tlv(0x30, wps_crypto._RSA_ENCRYPTION_OID_TLV + b"\x05\x00")
    bit_str = _make_der_tlv(0x03, b"\x00" + pkcs1_der)
    spki_der = _make_der_tlv(0x30, alg_id + bit_str)
    spki_pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.b64encode(spki_der).decode("ascii")
        + "\n-----END PUBLIC KEY-----"
    )
    return n, e, pkcs1_pem, spki_pem


class TestCrypto(unittest.TestCase):
    def test_parse_pkcs1_and_spki_and_encrypt(self):
        n, e, pkcs1_pem, spki_pem = _make_test_rsa_pems()
        self.assertEqual(wps_crypto.parse_rsa_pubkey(pkcs1_pem), (n, e))
        self.assertEqual(wps_crypto.parse_rsa_pubkey(spki_pem), (n, e))

        ct = wps_crypto.rsa_pub_encrypt(spki_pem, b"hello-wps-sign")
        self.assertEqual(len(ct), 64)

        tok, extra = wps_crypto.build_sign_params(spki_pem, 12345678)
        self.assertEqual(len(base64.b64decode(tok)), 64)
        self.assertEqual(len(base64.b64decode(extra)) % 16, 0)

    def test_invalid_inputs_raise_value_error_under_O(self):
        with self.assertRaises(ValueError):
            wps_crypto.parse_rsa_pubkey("")
        with self.assertRaises(ValueError):
            wps_crypto.aes256_cbc_encrypt(b"abc", b"short", b"0" * 16)
        with self.assertRaises(ValueError):
            wps_crypto.aes256_cbc_encrypt(b"abc", b"0" * 32, b"short")

    def test_gen_aes_key_timestamp_padding(self):
        with mock.patch("time.time", return_value=12345):
            k = wps_crypto.gen_aes_key(32)
            self.assertEqual(len(k), 32)
            self.assertTrue(k.endswith("0000012345"))


class TestWpsAuth(unittest.TestCase):
    def test_cookie_parsers_curl_pwsh_fetch_json(self):
        curl_bash = (
            "curl 'https://vip.wps.cn/sign/v2' \\\n"
            "  -H 'accept: application/json' \\\n"
            "  -b 'uid=10086; wps_sid=V02S_test_token_12345'"
        )
        ok, res = wps_auth.normalize_and_extract_cookie(curl_bash, auto_enrich=False)
        self.assertTrue(ok)
        self.assertEqual(res["uid"], "10086")
        self.assertEqual(res["wps_sid"], "V02S_test_token_12345")
        self.assertEqual(len(res["act_csrf_token"]), 32)

        pwsh = (
            '$session.Cookies.Add((New-Object System.Net.Cookie("uid", "20001", "/", ".wps.cn")))\n'
            '$session.Cookies.Add((New-Object System.Net.Cookie("wps_sid", "V02S_pwsh_999", "/", ".wps.cn")))'
        )
        ok2, res2 = wps_auth.normalize_and_extract_cookie(pwsh, auto_enrich=False)
        self.assertTrue(ok2)
        self.assertEqual(res2["uid"], "20001")
        self.assertEqual(res2["wps_sid"], "V02S_pwsh_999")

        fetch_js = 'fetch("https://vip.wps.cn", { "headers": { "cookie": "uid=30002; wps_sid=V02S_fetch_abc" } });'
        ok3, res3 = wps_auth.normalize_and_extract_cookie(fetch_js, auto_enrich=False)
        self.assertTrue(ok3)
        self.assertEqual(res3["uid"], "30002")

        ok_missing, err_msg = wps_auth.normalize_and_extract_cookie("uid=123; foo=bar", auto_enrich=False)
        self.assertFalse(ok_missing)
        self.assertIn("wps_sid", err_msg)

    def test_qr_url_whitelist_and_relative_proxy_path(self):
        self.assertTrue(wps_auth._validate_qr_image_url("https://qr.wps.cn/api/v3/qr?k=1")[0])
        self.assertFalse(wps_auth._validate_qr_image_url("http://qr.wps.cn/api/v3/qr")[0])
        self.assertFalse(wps_auth._validate_qr_image_url("https://127.0.0.1/evil.png")[0])
        self.assertFalse(wps_auth._validate_qr_image_url("https://evil.com/qr.wps.cn.png")[0])

        mgr = wps_auth.QrLoginManager()
        with mock.patch.object(
            mgr,
            "_init_wps_app_qr",
            return_value={
                "qr_image_url": "https://qr.wps.cn/test.png",
                "channel_id": "ch123",
            },
        ), mock.patch.object(mgr, "_poll_wps_app_loop", return_value=None):
            res = mgr.start_session(channel="wps_app")
            self.assertTrue(res["ok"])
            self.assertTrue(res["qr_image_url"].startswith("api/login/qr/image?sid="))
            self.assertFalse(res["qr_image_url"].startswith("/"))
            mgr.shutdown()


class TestNotifier(unittest.TestCase):
    def test_ssrf_and_whitelist_validation(self):
        ok, err = notifier.validate_notify_target("wecom", "https://127.0.0.1/cgi-bin/webhook/send?key=abc", resolve_dns=False)
        self.assertFalse(ok)
        ok2, err2 = notifier.validate_notify_target("bark", "https://192.168.1.10/key", resolve_dns=False)
        self.assertFalse(ok2)
        ok3, err3 = notifier.validate_notify_target("feishu", "http://open.feishu.cn/open-apis/bot/v2/hook/abc", resolve_dns=False)
        self.assertFalse(ok3)

        ok4, norm4 = notifier.validate_notify_target("wecom", "abcd1234-key-5678", resolve_dns=False)
        self.assertTrue(ok4)
        self.assertIn("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcd1234-key-5678", norm4)

        signed = notifier.build_dingtalk_signed_url(
            "https://oapi.dingtalk.com/robot/send?access_token=abc",
            "SECtestsecret123456",
            timestamp_ms=1700000000000,
        )
        self.assertIn("timestamp=1700000000000", signed)
        self.assertIn("sign=", signed)

    def test_three_state_notify_merge(self):
        cur = {
            "channel": "dingtalk",
            "enabled": True,
            "only_on_error": False,
            "target": "https://oapi.dingtalk.com/robot/send?access_token=secret_token_999",
            "dingtalk_secret": "SECsecret123456789",
        }
        # 留空保留原值
        m1 = notifier.merge_notify_config(cur, {"enabled": False})
        self.assertEqual(m1["target"], cur["target"])
        self.assertEqual(m1["dingtalk_secret"], cur["dingtalk_secret"])
        self.assertFalse(m1["enabled"])
        # 显式清空
        m2 = notifier.merge_notify_config(cur, {"clear_target": True, "clear_dingtalk_secret": True})
        self.assertEqual(m2["target"], "")
        self.assertEqual(m2["dingtalk_secret"], "")


class TestWpsApiLogic(unittest.TestCase):
    def test_streak_days_parsing_and_no_duplicate_summary(self):
        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy; act_csrf_token=0123456789abcdef0123456789abcdef", user_id=12345)
        now_ts = int(time.time())
        days = client._pick_active_cycle_days(
            [
                {"current_days": 7, "time_range": [now_ts - 86400 * 60, now_ts - 86400 * 30]},
                {"current_days": 31, "time_range": [now_ts - 86400 * 5, now_ts + 86400 * 25]},
            ]
        )
        self.assertEqual(days, 31)

        # 全关闭任务应报错而非假成功
        res = client.run_all(
            tasks_config={
                "sign_and_tasks": False,
                "task_lottery": False,
                "daily_benefits": False,
                "lingxi_checkin": False,
            }
        )
        self.assertFalse(res["ok"])


class TestServerHTTPAndFeatures(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="wpssign_test_")
        self.cfg_path = os.path.join(self.tmpdir, "wps-config.json")
        server.init_runtime(self.cfg_path)
        self.port = _find_free_port()
        self.httpd = server.ReusableThreadingHTTPServer(("127.0.0.1", self.port), server.Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)
        if server._qr_manager is not None:
            server._qr_manager.shutdown()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _req(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                raw = body.encode("utf-8")
            else:
                raw = body
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = dict(resp.getheaders())
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        conn.close()
        parsed = None
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = data.decode("utf-8", errors="replace")
        return resp.status, parsed, resp_headers, set_cookies

    def _setup_and_login(self, password: str = "init-secret-123") -> dict:
        st, d, _, sc = self._req("POST", "/api/auth/setup", body={"new_password": password})
        if st == 403:
            st, d, _, sc = self._req("POST", "/api/auth/login", body={"password": password})
        self.assertEqual(st, 200, f"auth setup/login failed: {d}")
        self.assertTrue(sc, "expected Set-Cookie header")
        return {"Cookie": sc[0].split(";", 1)[0]}

    def test_health_and_csrf_and_content_type_guards(self):
        st, body, _, _ = self._req("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(body["ok"], True)
        self.assertEqual(body["app"], "wpssign")
        self.assertEqual(body["version"], server.APP_VERSION)

        auth_hdr = self._setup_and_login()

        # 跨站 Origin 应被 403 拦截
        st_csrf, _, _, _ = self._req(
            "POST",
            "/api/settings",
            body={"auto_sign": False},
            headers={**auth_hdr, "Origin": "https://evil.example.com"},
        )
        self.assertEqual(st_csrf, 403)

        # 反代 X-Forwarded-Host 同源应放行
        st_xfh, body_xfh, _, _ = self._req(
            "POST",
            "/api/settings",
            body={"auto_sign": False},
            headers={
                **auth_hdr,
                "X-Forwarded-Host": "nas.example.com:8443",
                "Origin": "https://nas.example.com:8443",
            },
        )
        self.assertEqual(st_xfh, 200)
        self.assertTrue(body_xfh["ok"])

        # 非 JSON Content-Type 返回 415
        st_415, _, _, _ = self._req(
            "POST",
            "/api/settings",
            body="auto_sign=false",
            headers={**auth_hdr, "Content-Type": "text/plain"},
        )
        self.assertEqual(st_415, 415)

    def test_default_mandatory_auth_full_lifecycle(self):
        # 1. 全新空配置默认强制需要初始化访问口令，任何业务/管理接口均不可免鉴权访问
        st, d, _, _ = self._req("GET", "/api/auth/status")
        self.assertEqual(st, 200)
        self.assertTrue(d["auth_enabled"])
        self.assertTrue(d["setup_required"])
        self.assertFalse(d["authenticated"])

        for m, p, payload in (
            ("GET", "/api/state", None),
            ("GET", "/api/changelog", None),
            ("GET", "/api/version", None),
            ("POST", "/api/settings", {"auto_sign": False}),
            ("POST", "/api/accounts", {"cookie": "uid=1; wps_sid=x"}),
            ("POST", "/api/checkin/all", {}),
            ("POST", "/api/login/qr/start", {"channel": "wps_app"}),
        ):
            st_u, d_u, _, _ = self._req(m, p, body=payload)
            self.assertEqual(st_u, 401, f"{m} {p} 未登录必须返回 401")
            self.assertTrue(d_u.get("auth_required"))
            self.assertTrue(d_u.get("setup_required"))

        # /api/health 仍免鉴权放行且不暴露敏感数据
        st_h, d_h, _, _ = self._req("GET", "/api/health")
        self.assertEqual(st_h, 200)
        self.assertEqual(d_h["app"], "wpssign")

        # 2. 口令太短拒绝初始化
        st_short, d_short, _, _ = self._req("POST", "/api/auth/setup", body={"new_password": "123"})
        self.assertEqual(st_short, 400)
        self.assertFalse(d_short["ok"])

        # 3. 首次初始化口令成功并签发 HttpOnly Cookie；重复调用 /api/auth/setup 必须返回 403
        st_set, d_set, _, sc_list = self._req("POST", "/api/auth/setup", body={"new_password": "my-secret-pass"})
        self.assertEqual(st_set, 200)
        self.assertTrue(d_set["auth_enabled"])
        self.assertFalse(d_set["setup_required"])
        self.assertTrue(any("wpssign_session=" in s and "HttpOnly" in s for s in sc_list))
        session_cookie = sc_list[0].split(";", 1)[0]

        st_dup_setup, _, _, _ = self._req("POST", "/api/auth/setup", body={"new_password": "attacker-pass"})
        self.assertEqual(st_dup_setup, 403)

        # 4. 无 Cookie 访问业务接口依然 401，带 Cookie 访问 200
        st_unauth, d_unauth, _, _ = self._req("GET", "/api/state")
        self.assertEqual(st_unauth, 401)
        self.assertTrue(d_unauth.get("auth_required"))
        self.assertFalse(d_unauth.get("setup_required"))

        st_ok, d_ok, _, _ = self._req("GET", "/api/state", headers={"Cookie": session_cookie})
        self.assertEqual(st_ok, 200)
        self.assertTrue(d_ok["auth_enabled"])

        # 5. 禁止关闭访问口令保护
        st_dis, d_dis, _, _ = self._req(
            "POST",
            "/api/auth/password",
            body={"action": "disable", "current_password": "my-secret-pass"},
            headers={"Cookie": session_cookie},
        )
        self.assertEqual(st_dis, 400)
        self.assertFalse(d_dis["ok"])

        # 6. 修改口令（错当前口令 400，正确当前口令 200 并签发新会话）
        st_bad_chg, _, _, _ = self._req(
            "POST",
            "/api/auth/password",
            body={"action": "set", "current_password": "wrong", "new_password": "new-secret-pass"},
            headers={"Cookie": session_cookie},
        )
        self.assertEqual(st_bad_chg, 400)

        st_chg, _, _, sc_chg = self._req(
            "POST",
            "/api/auth/password",
            body={"action": "set", "current_password": "my-secret-pass", "new_password": "new-secret-pass"},
            headers={"Cookie": session_cookie},
        )
        self.assertEqual(st_chg, 200)
        cookie_new = sc_chg[0].split(";", 1)[0]
        self.assertEqual(self._req("GET", "/api/state", headers={"Cookie": session_cookie})[0], 401)
        self.assertEqual(self._req("GET", "/api/state", headers={"Cookie": cookie_new})[0], 200)

        # 7. 退出登录后 Cookie 失效
        st_out, _, _, _ = self._req("POST", "/api/auth/logout", body={}, headers={"Cookie": cookie_new})
        self.assertEqual(st_out, 200)
        self.assertEqual(self._req("GET", "/api/state", headers={"Cookie": cookie_new})[0], 401)

        # 8. 错误密码触发 401，连续 5 次后触发 429 限流，清限流后用新口令登录成功
        for _ in range(server.LOGIN_MAX_FAILURES):
            self.assertEqual(self._req("POST", "/api/auth/login", body={"password": "my-secret-pass"})[0], 401)
        self.assertEqual(self._req("POST", "/api/auth/login", body={"password": "new-secret-pass"})[0], 429)

        server._clear_login_failures("127.0.0.1")
        st_in, d_in, _, _ = self._req("POST", "/api/auth/login", body={"password": "new-secret-pass"})
        self.assertEqual(st_in, 200)
        self.assertTrue(d_in["authenticated"])

    def test_concurrent_jobs_no_race_or_overwrite(self):
        auth_hdr = self._setup_and_login()

        # 写入两个账号
        def _seed(c):
            c["accounts"] = [
                server._normalize_account({"id": "acc_1", "label": "A1", "uid": "1001", "cookie": "uid=1001; wps_sid=S1"}),
                server._normalize_account({"id": "acc_2", "label": "A2", "uid": "1002", "cookie": "uid=1002; wps_sid=S2"}),
            ]

        server.update_cfg(_seed)

        gate = threading.Event()

        def _slow_exec(acc_id, tasks_cfg):
            gate.wait(timeout=3.0)
            return {
                "id": acc_id,
                "label": acc_id,
                "status": "ok",
                "ok": True,
                "integral": 500,
                "delta": 10,
                "rewards": [],
                "summary": "ok",
            }

        with mock.patch.object(server, "_execute_account_checkin", side_effect=_slow_exec):
            # 1) 并发两次 /api/checkin/all：必须严格 1 个 200、1 个 409
            codes = []
            barrier = threading.Barrier(2)

            def _call_all():
                barrier.wait()
                st, _, _, _ = self._req("POST", "/api/checkin/all", body={}, headers=auth_hdr)
                codes.append(st)

            t1 = threading.Thread(target=_call_all)
            t2 = threading.Thread(target=_call_all)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)
            self.assertEqual(sorted(codes), [200, 409])

            gate.set()
            # 等待批量任务完成
            deadline = time.time() + 5
            while time.time() < deadline and server._get_running_job_snapshot() is not None:
                time.sleep(0.05)
            self.assertIsNone(server._get_running_job_snapshot())

            # 2) 两个不同单账号并发运行，且其中一个结束后另一个仍被 running_jobs 追踪
            gate_a = threading.Event()
            gate_b = threading.Event()

            def _split_exec(acc_id, tasks_cfg):
                if acc_id == "acc_1":
                    gate_a.wait(timeout=3.0)
                else:
                    gate_b.wait(timeout=3.0)
                return {"id": acc_id, "label": acc_id, "status": "ok", "ok": True, "rewards": [], "summary": "ok"}

            with mock.patch.object(server, "_execute_account_checkin", side_effect=_split_exec):
                st1, b1, _, _ = self._req("POST", "/api/checkin/acc_1", body={}, headers=auth_hdr)
                st2, b2, _, _ = self._req("POST", "/api/checkin/acc_2", body={}, headers=auth_hdr)
                st1_dup, _, _, _ = self._req("POST", "/api/checkin/acc_1", body={}, headers=auth_hdr)
                self.assertEqual(st1, 200)
                self.assertEqual(st2, 200)
                self.assertEqual(st1_dup, 409)
                self.assertEqual(len(server._get_running_jobs_snapshot()), 2)

                # 先放行 acc_1，acc_2 仍在运行，running_job 不得变为 None
                gate_a.set()
                deadline = time.time() + 3
                while time.time() < deadline and len(server._get_running_jobs_snapshot()) > 1:
                    time.sleep(0.03)
                rem = server._get_running_jobs_snapshot()
                self.assertEqual(len(rem), 1)
                self.assertEqual(rem[0]["job_id"], b2["job_id"])
                self.assertIsNotNone(server._get_running_job_snapshot())

                gate_b.set()
                deadline = time.time() + 3
                while time.time() < deadline and server._get_running_jobs_snapshot() is not None:
                    time.sleep(0.03)
                self.assertIsNone(server._get_running_job_snapshot())

    def test_14_day_history_migration_dedup_and_preservation(self):
        # 模拟 v1.2.2 存量无 history 字段账号，验证自动回填 1 条记录
        legacy = {
            "accounts": [
                {
                    "id": "acc_hist",
                    "label": "老账号",
                    "uid": "8888",
                    "cookie": "uid=8888; wps_sid=V02S_hist",
                    "valid": True,
                    "last_sign_date": "2026-12-29",
                    "last_sign_time": "08:00",
                    "last_sign_status": "ok",
                    "last_integral": 2400,
                    "last_delta": 20,
                    "days": 30,
                    "last_rewards": ["积分+20"],
                    "last_summary": "签到完成",
                }
            ]
        }
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump(legacy, f)
        server.reset_cfg_cache()

        # 未初始化口令前不可免鉴权读取旧账号数据
        self.assertEqual(self._req("GET", "/api/state")[0], 401)
        auth_hdr = self._setup_and_login("upgrade-pass-123")

        st, state_body, _, _ = self._req("GET", "/api/state", headers=auth_hdr)
        self.assertEqual(st, 200)
        acc = state_body["accounts"][0]
        self.assertEqual(len(acc["history"]), 1)
        self.assertEqual(acc["history"][0]["date"], "2026-12-29")
        self.assertEqual(acc["history"][0]["integral"], 2400)

        # 写入 16 天历史，验证自动截断至 14 天且日期倒序
        raw_hist = [
            {"date": f"2026-12-{day:02d}", "time": "08:00", "status": "ok", "integral": 2000 + day, "delta": 10, "days": day}
            for day in range(1, 17)
        ]
        norm_hist = server._normalize_history(raw_hist)
        self.assertEqual(len(norm_hist), 14)
        self.assertEqual(norm_hist[0]["date"], "2026-12-16")
        self.assertEqual(norm_hist[-1]["date"], "2026-12-03")

        # 验证当日首次 ok 有奖品后，再次 ok 无新奖品不会洗白当日奖品，偶发 transient_error 不覆盖当日 ok
        fake_res_1 = {
            "status": "ok",
            "ok": True,
            "integral": 2425,
            "delta": 25,
            "days": 31,
            "lingxi_credits": 100,
            "rewards": [{"name": "超级会员1天", "count": 1}],
            "summary": "首次完成",
            "logs": ["ok1"],
        }
        fake_res_2 = {
            "status": "ok",
            "ok": True,
            "integral": 2425,
            "delta": 0,
            "days": 31,
            "lingxi_credits": 100,
            "rewards": [],
            "summary": "今日已签",
            "logs": ["ok2"],
        }
        fake_res_3 = {
            "status": "transient_error",
            "ok": False,
            "error_msg": "timeout",
            "summary": "网络超时",
            "logs": ["err"],
        }
        with mock.patch.object(wps_api.WpsClient, "run_all", side_effect=[fake_res_1, fake_res_2, fake_res_3]):
            server._execute_account_checkin("acc_hist", dict(wps_api.DEFAULT_TASKS_CONFIG))
            server._execute_account_checkin("acc_hist", dict(wps_api.DEFAULT_TASKS_CONFIG))
            server._execute_account_checkin("acc_hist", dict(wps_api.DEFAULT_TASKS_CONFIG))

        today = server._today_str()
        acc_after = server._find_account(server.load_cfg(), "acc_hist")
        today_entry = [h for h in acc_after["history"] if h["date"] == today][0]
        self.assertEqual(today_entry["status"], "ok")
        self.assertEqual(today_entry["delta"], 25)
        self.assertIn("超级会员1天", today_entry["rewards"])

    def test_log_sanitization_masks_secrets(self):
        raw = "Cookie wps_sid=V02S_abc123; wpssign_session=tok_999; password=mysecret; https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k123 SECabcdef123456"
        clean = server.sanitize_log_text(raw)
        self.assertNotIn("V02S_abc123", clean)
        self.assertNotIn("tok_999", clean)
        self.assertNotIn("mysecret", clean)
        self.assertNotIn("k123", clean)
        self.assertNotIn("SECabcdef123456", clean)


class TestFrontendStaticAudit(unittest.TestCase):
    def test_no_root_absolute_api_or_image_paths_and_dom_ids_exist(self):
        html_path = os.path.join(APP_DIR, "ui", "index.html")
        with open(html_path, encoding="utf-8") as hf:
            html = hf.read()
        bad_abs = re.findall(r'["\'`]/(?:api|images)/[^"\'`]*', html)
        self.assertEqual(bad_abs, [], f"发现硬编码根路径：{bad_abs}")

        # 校验所有 $("id") 引用的 DOM ID 均在 HTML 中定义
        html_ids = set(re.findall(r'\bid="([^"]+)"', html))
        script_m = re.search(r"<script>(.*)</script>", html, re.S)
        self.assertIsNotNone(script_m)
        script = script_m.group(1)
        js_refs = set(re.findall(r'\$\("([^"]+)"\)', script))
        missing = sorted(js_refs - html_ids)
        self.assertEqual(missing, [], f"JS 引用了不存在的 DOM ID：{missing}")

        # 若系统安装了 node，校验内联脚本语法
        if shutil.which("node"):
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                tf.write(script)
                js_path = tf.name
            try:
                proc = subprocess.run(["node", "--check", js_path], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"JS 语法错误：\n{proc.stderr}")
            finally:
                os.unlink(js_path)


class TestFpkBuildAndLifecycle(unittest.TestCase):
    def test_build_fpk_and_lifecycle_including_port_conflict(self):
        # 1. 执行打包脚本
        proc = subprocess.run(
            ["bash", os.path.join(REPO_ROOT, "build.sh")],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"build.sh 失败：\n{proc.stdout}\n{proc.stderr}")

        fpk_path = os.path.join(os.path.dirname(REPO_ROOT), "wpssign.fpk")
        self.assertTrue(os.path.isfile(fpk_path))

        # 2. 校验包内不含 tests/ 或 .github/，且 wizard/upgrade 不含 wizard_port，manifest checkport=false
        with tarfile.open(fpk_path, "r:gz") as tf:
            outer_names = tf.getnames()
            for bad in ("tests", ".github"):
                self.assertFalse(any(n == bad or n.startswith(bad + "/") for n in outer_names))
            manifest_txt = tf.extractfile("manifest").read().decode("utf-8")
            self.assertIn("checkport             = false", manifest_txt)
            self.assertIn("distributor_url", manifest_txt)
            upg_wiz = json.loads(tf.extractfile("wizard/upgrade").read().decode("utf-8"))
            self.assertFalse(any(it.get("field") == "wizard_port" for st in upg_wiz for it in st.get("items", [])))

            # 3. 模拟隔离安装目录跑全生命周期
            sandbox = tempfile.mkdtemp(prefix="wpssign_life_")
            try:
                pkg_dest = os.path.join(sandbox, "target")
                pkg_var = os.path.join(sandbox, "var")
                cmd_dir = os.path.join(sandbox, "cmd")
                os.makedirs(pkg_dest)
                os.makedirs(pkg_var, mode=0o700)
                os.makedirs(cmd_dir)
                for m in tf.getmembers():
                    if m.name.startswith("cmd/") and m.isfile():
                        dst = os.path.join(cmd_dir, os.path.basename(m.name))
                        with open(dst, "wb") as out:
                            out.write(tf.extractfile(m).read())
                        os.chmod(dst, 0o755)
                app_tgz = tf.extractfile("app.tgz").read()
                with tarfile.open(fileobj=io.BytesIO(app_tgz), mode="r:gz") as itf:
                    for im in itf.getmembers():
                        self.assertFalse(im.name.startswith(("tests/", ".github/")))
                    itf.extractall(pkg_dest)

                port = _find_free_port()
                temp_log = os.path.join(sandbox, "temp.log")
                base_env = os.environ.copy()
                base_env.update({
                    "TRIM_APPDEST": pkg_dest,
                    "TRIM_PKGVAR": pkg_var,
                    "TRIM_SERVICE_PORT": "8393",
                    "TRIM_TEMP_LOGFILE": temp_log,
                })

                # 3a. install_callback 写入自定义端口与初始访问口令哈希（绝不留明文）
                env_inst = dict(base_env, wizard_port=str(port), wizard_password="InitPassword2026")
                r_inst = subprocess.run([os.path.join(cmd_dir, "install_callback")], env=env_inst, capture_output=True, text=True)
                self.assertEqual(r_inst.returncode, 0, r_inst.stderr)
                with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                    self.assertEqual(pf.read().strip(), str(port))
                cfg_file = os.path.join(pkg_var, "wps-config.json")
                with open(cfg_file, encoding="utf-8") as cf:
                    cfg_raw = cf.read()
                self.assertNotIn("InitPassword2026", cfg_raw)
                cfg_obj = json.loads(cfg_raw)
                self.assertTrue(cfg_obj["auth"]["enabled"])
                self.assertEqual(len(cfg_obj["auth"]["password_hash"]), 64)
                self.assertEqual(os.stat(cfg_file).st_mode & 0o777, 0o600)

                # 3b. upgrade_callback 不传 wizard_port，必须保留用户自定义端口
                r_upg = subprocess.run([os.path.join(cmd_dir, "upgrade_callback")], env=base_env, capture_output=True, text=True)
                self.assertEqual(r_upg.returncode, 0, r_upg.stderr)
                with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                    self.assertEqual(pf.read().strip(), str(port))

                # 3c. 端口冲突负向测试：先占用端口，cmd/main start 必须返回非 0 并写明确报错
                blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                blocker.bind(("127.0.0.1", port))
                blocker.listen(1)
                try:
                    r_conflict = subprocess.run([os.path.join(cmd_dir, "main"), "start"], env=base_env, capture_output=True, text=True)
                    self.assertNotEqual(r_conflict.returncode, 0, "端口被占时 cmd/main start 绝不能返回 0")
                    r_st_conflict = subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env)
                    self.assertEqual(r_st_conflict.returncode, 3)
                    with open(temp_log, encoding="utf-8") as lf:
                        err_txt = lf.read()
                    self.assertIn("已被其他服务占用", err_txt)
                finally:
                    blocker.close()

                # 3d. 释放端口后正常 start -> status(0) -> /api/health -> config_callback 冲突保护 -> stop -> status(3)
                r_start = subprocess.run([os.path.join(cmd_dir, "main"), "start"], env=base_env, capture_output=True, text=True)
                self.assertEqual(r_start.returncode, 0, f"启动失败：{r_start.stdout} {r_start.stderr}")
                try:
                    r_st_on = subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env)
                    self.assertEqual(r_st_on.returncode, 0)

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request("GET", "/api/health")
                    resp = conn.getresponse()
                    h_data = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(h_data["app"], "wpssign")

                    # 3d-1. 验证默认强制开启鉴权：未登录访问 /api/state 返回 401，用向导初始口令登录返回 200
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request("GET", "/api/state")
                    resp_un = conn.getresponse()
                    resp_un.read()
                    conn.close()
                    self.assertEqual(resp_un.status, 401)

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request(
                        "POST",
                        "/api/auth/login",
                        body=json.dumps({"password": "InitPassword2026"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    resp_in = conn.getresponse()
                    resp_in.read()
                    conn.close()
                    self.assertEqual(resp_in.status, 200)

                    # 3d-2. 验证 config_callback 安全重置口令：重置后旧口令失效、新口令可登录
                    env_cfg_pw = dict(base_env, wizard_port=str(port), wizard_password="ResetPassword999")
                    r_cfg_pw = subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_cfg_pw, capture_output=True, text=True)
                    self.assertEqual(r_cfg_pw.returncode, 0, r_cfg_pw.stderr)
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request(
                        "POST",
                        "/api/auth/login",
                        body=json.dumps({"password": "InitPassword2026"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    r_old = conn.getresponse()
                    r_old.read()
                    conn.close()
                    self.assertEqual(r_old.status, 401)

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request(
                        "POST",
                        "/api/auth/login",
                        body=json.dumps({"password": "ResetPassword999"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    r_new = conn.getresponse()
                    r_new.read()
                    conn.close()
                    self.assertEqual(r_new.status, 200)

                    # 3d-2. 尝试通过 config_callback 切换到被占用的新端口：必须拒绝、不改 port.conf 且保持原服务运行
                    busy_port = _find_free_port()
                    blocker2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    blocker2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    blocker2.bind(("127.0.0.1", busy_port))
                    blocker2.listen(1)
                    try:
                        env_cfg_bad = dict(base_env, wizard_port=str(busy_port))
                        r_cfg_bad = subprocess.run(
                            [os.path.join(cmd_dir, "config_callback")],
                            env=env_cfg_bad,
                            capture_output=True,
                            text=True,
                        )
                        self.assertNotEqual(r_cfg_bad.returncode, 0)
                        with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                            self.assertEqual(pf.read().strip(), str(port))
                        self.assertEqual(subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env).returncode, 0)
                    finally:
                        blocker2.close()
                finally:
                    r_stop = subprocess.run([os.path.join(cmd_dir, "main"), "stop"], env=base_env)
                    self.assertEqual(r_stop.returncode, 0)

                r_st_off = subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env)
                self.assertEqual(r_st_off.returncode, 3)

                # 3e. 卸载保留数据 vs 删除数据
                with open(os.path.join(pkg_var, "wps-config.json"), "w", encoding="utf-8") as cf:
                    cf.write('{"accounts":[]}')
                env_keep = dict(base_env, wizard_data_action="keep")
                r_keep = subprocess.run([os.path.join(cmd_dir, "uninstall_callback")], env=env_keep)
                self.assertEqual(r_keep.returncode, 0)
                self.assertTrue(os.path.isfile(os.path.join(pkg_var, "wps-config.json")))

                env_del = dict(base_env, wizard_data_action="delete")
                r_del = subprocess.run([os.path.join(cmd_dir, "uninstall_callback")], env=env_del)
                self.assertEqual(r_del.returncode, 0)
                self.assertTrue(os.path.isdir(pkg_var))
                self.assertEqual(os.listdir(pkg_var), [])
            finally:
                shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
