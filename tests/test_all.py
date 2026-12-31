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
import urllib.error
import urllib.request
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
                "daily_privilege_select": False,
            }
        )
        self.assertFalse(res["ok"])

    def test_points_mall_readonly_and_url_whitelist(self):
        self.assertTrue(
            wps_api.is_safe_wps_portal_url(
                "https://personal-act.wps.cn/rubik2/portal/HD2025091109421588/YM2025091109420092"
            )
        )
        self.assertFalse(wps_api.is_safe_wps_portal_url("http://personal-act.wps.cn/rubik2/portal/HD1/YM1"))
        self.assertFalse(wps_api.is_safe_wps_portal_url("https://evil.example.com/rubik2/portal/HD1/YM1"))
        self.assertFalse(wps_api.is_safe_wps_portal_url("javascript:alert(1)"))

        # 校验全局请求与跨站重定向安全白名单（禁止跨站/降级 HTTP 重定向带出 Cookie）
        self.assertTrue(wps_api.is_official_wps_https_url("https://personal-act.wps.cn/api/v1"))
        self.assertTrue(wps_api.is_official_wps_https_url("https://lingxi.kdocs.cn/api/public/v1/tasks"))
        self.assertFalse(wps_api.is_official_wps_https_url("http://personal-act.wps.cn/api/v1"))
        self.assertFalse(wps_api.is_official_wps_https_url("https://evil-wps.cn/api"))
        self.assertFalse(wps_api.is_official_wps_https_url("https://wps.cn.evil.com/api"))
        self.assertFalse(wps_api.is_official_wps_https_url("https://personal-act.wps.cn:8443/api"))

        rh = wps_api._SafeWpsRedirectHandler()
        orig_req = urllib.request.Request(
            "https://personal-act.wps.cn/rubik2/test",
            headers={"Cookie": "wps_sid=V02S_secret"},
        )
        ok_redir = rh.redirect_request(orig_req, None, 302, "Found", {}, "/rubik2/next")
        self.assertIsNotNone(ok_redir)
        with self.assertRaises(urllib.error.HTTPError):
            rh.redirect_request(orig_req, None, 302, "Found", {}, "https://evil.example.com/steal")
        with self.assertRaises(urllib.error.HTTPError):
            rh.redirect_request(orig_req, None, 302, "Found", {}, "http://personal-act.wps.cn/downgrade")

        client_guard = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)
        with self.assertRaises(wps_api.WpsError):
            client_guard._request("GET", "https://evil.example.com/steal")

        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)
        fake_tiance = (
            200,
            {
                "result": "ok",
                "data": [
                    {
                        "title": "积分商城",
                        "link": "https://personal-act.wps.cn/rubik2/portal/HD2025091109421588/YM2025091109420092?cs_from=test",
                    }
                ],
            },
        )
        fake_mall_page = {
            "result": "ok",
            "data": [
                {
                    "type": 30,
                    "integral_waterfall": {"month_expire": 180, "user_integral": 2680},
                },
                {
                    "type": 45,
                    "lottery_v2": {"lottery_list": [{"session_id": 1, "times": 5, "cost_integral": 20}]},
                },
            ],
        }
        with mock.patch.object(client, "_json", return_value=fake_tiance), mock.patch.object(
            client, "fetch_rubik_page", return_value=fake_mall_page
        ), mock.patch.object(client, "_component_action") as m_act:
            info = client.get_points_mall_info()
            self.assertTrue(info["ok"])
            self.assertEqual(info["month_expire"], 180)
            self.assertEqual(info["user_integral"], 2680)
            self.assertEqual(info["mall_url"], wps_api.POINTS_MALL_DEFAULT_URL)
            m_act.assert_not_called()

    def test_pc_extra_tasks_filtering_and_pending_recheck(self):
        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)
        pc_page = {
            "tasks": [
                {"task_id": 20, "title": "已在H5做过", "task_status": 0, "task_event": "click"},
                {"task_id": 305, "title": "在任务中心完成任意消费", "task_status": 0, "task_event": "combo"},
                {"task_id": 319, "title": "发微博推荐会员权益", "task_status": 0, "task_event": "weibo_share"},
                {"task_id": 11, "title": "完成1次PDF转换", "task_status": 0, "task_event": "func_exp"},
                {"task_id": 9, "title": "去教师认证", "task_status": 0, "task_event": "click"},
                {"task_id": 50, "title": "体验1次AI功能", "task_status": 0, "task_event": "click"},
            ],
            "task_cu": {
                "activity_number": wps_api.ACTIVITY,
                "page_number": wps_api.PAGE_PC,
                "component_number": "ZJ_PC",
                "component_node_id": "FN_PC",
                "filter_params": {},
            },
        }
        called_actions = []

        def _fake_act(body, csrf=True, referer=None):
            called_actions.append((body.get("component_action"), (body.get("task_center") or {}).get("task_id")))
            return 200, {"result": "ok", "data": {"task_center": {"success": True}}}

        with mock.patch.object(client, "page_info", return_value=pc_page), mock.patch.object(
            client, "_component_action", side_effect=_fake_act
        ):
            out = client.run_pc_extra_tasks(seen_task_ids={20})
            self.assertEqual(out["completed"], 1)
            self.assertEqual(out["skipped"], 4)
            self.assertEqual(called_actions, [("task_center.finish", 50), ("task_center.reward", 50)])

            recheck = client.claim_pending_task_rewards(
                [{"task_id": 77, "title": "延迟可领任务", "task_status": 1}, {"task_id": 78, "title": "已领", "task_status": 2}]
            )
            self.assertEqual(recheck["rewarded"], 1)
            self.assertIn(("task_center.reward", 77), called_actions)

    def test_daily_benefits_cross_page_aggregation_and_privilege_select(self):
        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)
        portals = [
            {"activity_number": "HD1", "page_number": "YM_PC", "filter_params": {}},
            {"activity_number": "HD1", "page_number": "YM_H5", "filter_params": {}},
        ]
        # 页 1 只有瓜分 + 限时免费权益（无打卡、无免费抽奖）；页 2 有 7 天打卡 + 免费抽奖
        page_pc = {
            "result": "ok",
            "data": [
                {
                    "type": 32,
                    "number": "ZJ_DP",
                    "component_node_id": "FN_DP",
                    "divide_prize": {
                        "remain_times": 1,
                        "divide_prize_details": [
                            {"title": "超级会员7天卡", "has_join": False, "stock": 100, "session_id": "s1", "cycle_id": "c1"}
                        ],
                    },
                },
                {
                    "type": 31,
                    "number": "ZJ_PS",
                    "component_node_id": "FN_PS",
                    "risk_block": False,
                    "privilege_select": {
                        "select_reach_limit": False,
                        "privilege_select_details": [
                            {
                                "privilege_id": 13,
                                "group_id": 1,
                                "privilege_type": "coupon",
                                "title": "超级会员满减优惠券",
                                "daily_stock_refresh_hour": 0,
                                "has_stock": True,
                                "has_select": False,
                            },
                            {
                                "privilege_id": 101,
                                "group_id": 1,
                                "privilege_type": "rubik_reward",
                                "title": "1小时超级会员",
                                "daily_stock_refresh_hour": 0,
                                "has_stock": True,
                                "has_select": False,
                            },
                        ],
                    },
                },
            ],
        }
        today = time.strftime("%Y-%m-%d")
        page_h5 = {
            "result": "ok",
            "data": [
                {
                    "type": 42,
                    "number": "ZJ_FC",
                    "component_node_id": "FN_FC",
                    "fragment_collect": {
                        "sign_series_id": "ser1",
                        "sign_records": [{"sign_date": today, "sign_status": "unsigned"}],
                    },
                },
                {
                    "type": 45,
                    "number": "ZJ_LT",
                    "component_node_id": "FN_LT",
                    "lottery_v2": {
                        "lottery_list": [{"session_id": 3001, "session_status": "IN_PROGRESS", "times": 1}]
                    },
                },
            ],
        }

        def _fake_fetch(act, pg, fp=None):
            return page_pc if pg == "YM_PC" else page_h5

        actions = []

        def _fake_action(body, csrf=True, referer=None):
            act_name = body.get("component_action")
            actions.append((act_name, body))
            if act_name == "fragment_collect.sign_in":
                return 200, {"result": "ok", "data": {"fragment_collect": {"sign_series_id": "ser1"}}}
            if act_name == "divide_prize.sign_up":
                return 200, {"result": "ok", "data": {}}
            if act_name == "lottery_v2.exec":
                return 200, {"result": "ok", "data": {"lottery_v2": {"reward_name": "2积分", "reward_type": "integral"}}}
            if act_name == "privilege_select.exec":
                return 200, {"result": "ok", "data": {"privilege_select": {"success": True}}}
            return 200, {"result": "ok", "data": {}}

        with mock.patch.object(client, "discover_daily_benefits_portal", return_value=portals), mock.patch.object(
            client, "fetch_rubik_page", side_effect=_fake_fetch
        ), mock.patch.object(client, "_component_action", side_effect=_fake_action):
            summary = client.run_daily_benefits(run_core=True, enable_privilege_select=True)
            self.assertTrue(summary["ok"])
            self.assertEqual(len(summary["portals"]), 2)
            self.assertTrue(summary["fragment"]["signed_now"])
            self.assertEqual(summary["divide_prize"]["joined"], 1)
            self.assertEqual(summary["lottery"]["draws"], 1)
            self.assertTrue(summary["privilege_select"]["received"])
            ps_calls = [b for name, b in actions if name == "privilege_select.exec"]
            self.assertEqual(len(ps_calls), 1)
            self.assertEqual(ps_calls[0]["privilege_select"]["privilege_id"], 101)

    def test_lingxi_growth_plan_fallback(self):
        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)

        def _fake_json(method, url, body=None, headers=None, params=None, **kw):
            if url.endswith("/api/public/v1/tasks"):
                return 200, {"result": "ok", "data": {"tasks": []}}
            if url.endswith("/api/public/v1/growth_plan"):
                return 200, {
                    "result": "ok",
                    "v7code": 0,
                    "data": {"login_reward": [{"task_key": "daily_check_in", "status": "claimable", "reward_amount": 50}]},
                }
            if url.endswith("/api/public/v1/tasks/daily_check_in/claim"):
                return 200, {"result": "ok", "data": {"status": "claimed"}}
            if url.endswith("/api/public/v1/credits/balance"):
                return 200, {"result": "ok", "data": {"balance": 350}}
            return 404, {"result": "error"}

        with mock.patch.object(client, "_json", side_effect=_fake_json):
            res = client.run_lingxi_checkin()
            self.assertTrue(res["ok"])
            self.assertTrue(res["signed"])
            self.assertFalse(res["skipped"])
            self.assertEqual(res["credits"], 350)

    def test_vip_status_and_direct_exchange_guards(self):
        client = wps_api.WpsClient("uid=12345; wps_sid=V02S_dummy", user_id=12345, sleep_fn=lambda _: None)
        now_ts = int(time.time())

        # 1. 仅稻壳会员 (12) 不满足 member_limit=20；超级会员 (vip_pro) 满足
        with mock.patch.object(
            client,
            "_json",
            side_effect=[
                (200, {"server_time": now_ts, "merchandises": [{"sku_key": "12", "effect_time": now_ts - 10, "expire_time": now_ts + 86400}]}),
                (200, {"server_time": now_ts, "merchandises": [{"sku_key": "vip_pro", "effect_time": now_ts - 10, "expire_time": now_ts + 86400 * 10}]}),
            ],
        ):
            v1 = client.get_vip_status()
            self.assertTrue(v1["ok"])
            self.assertFalse(v1["is_vip"])
            v2 = client.get_vip_status()
            self.assertTrue(v2["ok"])
            self.assertTrue(v2["is_vip"])
            self.assertEqual(v2["vip_name"], "WPS 超级会员")
            self.assertGreaterEqual(v2["remain_days"], 10)

        # 2. 商品列表严格过滤现金商品与非 WPS 实物，按积分升序排序
        raw_goods_resp = (
            200,
            {
                "result": "ok",
                "data": {
                    "list": [
                        {"goods_id": 2581, "name": "1个月WPS超级会员", "cost_rice": 1990, "cost_money": 0, "quota": 100, "member_limit": "20", "goods_type": "new_privilege", "meta_origin": "wps"},
                        {"goods_id": 2494, "name": "5天WPS超级会员", "cost_rice": 450, "cost_money": 0, "quota": 500, "member_limit": "20", "goods_type": "new_privilege", "meta_origin": "wps"},
                        {"goods_id": 3287, "name": "31天WPS超级会员[折扣兑]", "cost_rice": 1000, "cost_money": 9.9, "quota": 500, "member_limit": "", "goods_type": "new_privilege", "meta_origin": "wps"},
                        {"goods_id": 3801, "name": "手机支架", "cost_rice": 300, "cost_money": 0, "quota": 10, "member_limit": "", "goods_type": "entity", "meta_origin": "jd"},
                    ]
                },
            },
        )
        with mock.patch.object(client, "_json", return_value=raw_goods_resp):
            gr = client.fetch_vip_exchange_goods()
            self.assertTrue(gr["ok"])
            self.assertEqual([g["goods_id"] for g in gr["goods"]], [2494, 2581])

        # 3. need_sms=True 时严禁调用下单接口，必须返回 need_sms=True 引导官网
        fake_mall = {
            "ok": True,
            "user_integral": 2440,
            "month_expire": 0,
            "mall_url": wps_api.POINTS_MALL_DEFAULT_URL,
            "waterfall_cu": {"activity_number": "HD1", "page_number": "YM1", "component_number": "ZJ1", "component_node_id": "FN1", "filter_params": {}},
            "exchange_params": {"channel": "pc_welfare", "source": "pc_store", "integral_source": "store"},
        }
        fake_goods = {
            "ok": True,
            "goods": [
                {"goods_id": 2581, "name": "1个月WPS超级会员", "cost_rice": 1990, "cost_money": 0, "quota": 100, "member_limit": "20", "goods_type": "new_privilege", "meta_origin": "wps"}
            ],
        }
        fake_vip_ok = {"ok": True, "is_vip": True, "vip_name": "WPS 超级会员", "expire_date": "2027-02-01"}

        with mock.patch.object(client, "get_points_mall_info", return_value=fake_mall), mock.patch.object(
            client, "fetch_vip_exchange_goods", return_value=fake_goods
        ), mock.patch.object(client, "get_vip_status", return_value=fake_vip_ok), mock.patch.object(
            client, "check_exchange_need_sms", return_value={"ok": True, "need_sms": True, "msg": "need"}
        ), mock.patch.object(client, "_component_action") as m_act:
            ex_sms = client.exchange_vip_goods(2581)
            self.assertFalse(ex_sms["ok"])
            self.assertTrue(ex_sms["need_sms"])
            self.assertTrue(ex_sms["need_official_page"])
            m_act.assert_not_called()

            # 拒绝现金商品 ID
            ex_cash = client.exchange_vip_goods(3287)
            self.assertFalse(ex_cash["ok"])
            m_act.assert_not_called()

        # 4. need_sms=False 且资格齐全时正常调用 integral_waterfall.exchange 并刷新积分
        after_mall = dict(fake_mall, user_integral=450)
        with mock.patch.object(client, "get_points_mall_info", side_effect=[fake_mall, after_mall]), mock.patch.object(
            client, "fetch_vip_exchange_goods", return_value=fake_goods
        ), mock.patch.object(client, "get_vip_status", return_value=fake_vip_ok), mock.patch.object(
            client, "check_exchange_need_sms", return_value={"ok": True, "need_sms": False, "msg": "ok"}
        ), mock.patch.object(
            client, "_component_action", return_value=(200, {"result": "ok", "data": {"integral_waterfall": {"status": 0}}})
        ) as m_act_ok:
            ex_ok = client.exchange_vip_goods(2581)
            self.assertTrue(ex_ok["ok"])
            self.assertEqual(ex_ok["integral"], 450)
            self.assertEqual(ex_ok["goods_id"], 2581)
            m_act_ok.assert_called_once()
            sent_body = m_act_ok.call_args[0][0]
            self.assertEqual(sent_body["component_action"], "integral_waterfall.exchange")
            self.assertEqual(sent_body["integral_waterfall"]["goods_id"], 2581)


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

    def test_month_expire_persistence_and_notification_alert(self):
        auth_hdr = self._setup_and_login()

        def _seed(c):
            c["accounts"] = [
                server._normalize_account({
                    "id": "acc_exp",
                    "label": "主号",
                    "uid": "9001",
                    "cookie": "uid=9001; wps_sid=S9001",
                    "last_integral": 2650,
                    "month_expire": 150,
                    "mall_url": "https://evil.example.com/phish",
                })
            ]
            c["notify"] = {
                "channel": "wecom",
                "enabled": True,
                "only_on_error": False,
                "target": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=testkey123",
                "dingtalk_secret": "",
            }

        server.update_cfg(_seed)
        st, state_d, _, _ = self._req("GET", "/api/state", headers=auth_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(state_d["points_mall_url"], wps_api.POINTS_MALL_DEFAULT_URL)
        acc = state_d["accounts"][0]
        self.assertEqual(acc["month_expire"], 150)
        # 非官方域名必须被强制回退为默认官方商城链接
        self.assertEqual(acc["mall_url"], wps_api.POINTS_MALL_DEFAULT_URL)

        sent_msgs = []

        def _fake_send(ncfg, title, content):
            sent_msgs.append((title, content))
            return True, "ok"

        with mock.patch.object(notifier, "send_notification", side_effect=_fake_send):
            server._send_job_notification(
                [{"id": "acc_exp", "label": "主号", "status": "ok", "month_expire": 150, "summary": "签到成功", "rewards": []}],
                "每日自动签到",
            )
            server._send_job_notification(
                [{"id": "acc_exp", "label": "主号", "status": "ok", "month_expire": 0, "summary": "签到成功", "rewards": []}],
                "每日自动签到",
            )

        self.assertEqual(len(sent_msgs), 2)
        self.assertIn("本月底将过期 150 积分", sent_msgs[0][1])
        self.assertIn("会员专享", sent_msgs[0][1])
        self.assertIn("只增不耗", sent_msgs[1][1])

    def test_tiance_portal_links_cached_per_client(self):
        client = wps_api.WpsClient("uid=1001; wps_sid=SID_TEST", sleep_fn=lambda _: None)
        tiance_calls = []

        def _fake_json(method, url, **kwargs):
            if url == wps_api.TIANCE_MARKET_URL:
                tiance_calls.append(kwargs.get("body"))
                return 200, {
                    "result": "ok",
                    "data": [
                        {
                            "title": "积分商城",
                            "link": "https://personal-act.wps.cn/rubik2/portal/HD2025091109421588/YM2025091109420092?position=integral_mall",
                        },
                        {
                            "title": "天天领福利",
                            "link": "https://personal-act.wps.cn/rubik2/portal/HD2025010100000001/YM2025010100000001?position=pc_fuli",
                        },
                    ],
                }
            raise AssertionError(f"unexpected url: {url}")

        with mock.patch.object(client, "_json", side_effect=_fake_json):
            mall_portals = client.discover_points_mall_portal()
            benefit_portals = client.discover_daily_benefits_portal()

        self.assertEqual(len(tiance_calls), len(wps_api.TIANCE_BENEFIT_CHANNELS))
        self.assertTrue(any(p["activity_number"] == "HD2025091109421588" for p in mall_portals))
        self.assertTrue(any(p["activity_number"] == "HD2025010100000001" for p in benefit_portals))

    def test_account_create_and_update_persist_vip_and_fragment(self):
        auth_hdr = self._setup_and_login()
        fake_profile = {
            "valid": True,
            "reason": "",
            "uid": 952701,
            "nickname": "测试昵称",
            "integral": 2680,
            "days": 12,
            "month_expire": 150,
            "mall_url": wps_api.POINTS_MALL_DEFAULT_URL,
            "vip_status": {
                "ok": True,
                "is_vip": True,
                "vip_name": "超级会员",
                "expire_date": "2026-06-18",
            },
            "fragment_progress": {
                "found": True,
                "signed_days": 3,
                "target_days": 7,
                "remaining_days": 4,
                "reward_name": "超级会员1小时",
            },
        }
        fake_profile_updated = dict(
            fake_profile,
            integral=2720,
            fragment_progress={
                "found": True,
                "signed_days": 5,
                "target_days": 7,
                "remaining_days": 2,
                "reward_name": "超级会员1小时",
            },
        )
        with mock.patch.object(
            wps_auth,
            "normalize_and_extract_cookie",
            return_value=(True, {"uid": "952701", "cookie": "uid=952701; wps_sid=S952701", "nickname": "测试昵称"}),
        ), mock.patch.object(wps_api.WpsClient, "get_profile", return_value=fake_profile):
            st, d_create, _, _ = self._req(
                "POST",
                "/api/accounts",
                {"cookie": "uid=952701; wps_sid=S952701", "label": "主号"},
                headers=auth_hdr,
            )
        self.assertEqual(st, 200)
        self.assertTrue(d_create["ok"])
        acc_id = d_create["account"]["id"]

        st, state_d, _, _ = self._req("GET", "/api/state", headers=auth_hdr)
        self.assertEqual(st, 200)
        acc = state_d["accounts"][0]
        self.assertTrue(acc["vip_active"])
        self.assertEqual(acc["vip_name"], "超级会员")
        self.assertEqual(acc["vip_expire_date"], "2026-06-18")
        self.assertEqual(acc["fragment_days"], 3)
        self.assertEqual(acc["fragment_target"], 7)
        self.assertEqual(acc["fragment_reward"], "超级会员1小时")
        self.assertEqual(acc["month_expire"], 150)

        with mock.patch.object(
            wps_auth,
            "normalize_and_extract_cookie",
            return_value=(True, {"uid": "952701", "cookie": "uid=952701; wps_sid=S952701_NEW", "nickname": "测试昵称"}),
        ), mock.patch.object(wps_api.WpsClient, "get_profile", return_value=fake_profile_updated):
            st, d_same, _, _ = self._req(
                "POST",
                "/api/accounts",
                {"cookie": "uid=952701; wps_sid=S952701_NEW", "label": "主号"},
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertTrue(d_same["ok"])

            st, d_put, _, _ = self._req(
                "PUT",
                f"/api/accounts/{acc_id}",
                {"cookie": "uid=952701; wps_sid=S952701_NEW", "label": "主号更新"},
                headers=auth_hdr,
            )
            self.assertEqual(st, 200)
            self.assertTrue(d_put["ok"])

        st, state_d2, _, _ = self._req("GET", "/api/state", headers=auth_hdr)
        self.assertEqual(st, 200)
        acc2 = state_d2["accounts"][0]
        self.assertEqual(acc2["label"], "主号更新")
        self.assertEqual(acc2["last_integral"], 2720)
        self.assertEqual(acc2["fragment_days"], 5)
        self.assertTrue(acc2["vip_active"])

    def test_seventh_day_temp_vip_renewal_notification(self):
        self._setup_and_login()

        def _seed(c):
            c["accounts"] = [
                server._normalize_account({
                    "id": "acc_7th",
                    "label": "打卡号",
                    "uid": "9002",
                    "cookie": "uid=9002; wps_sid=S9002",
                    "last_integral": 680,
                })
            ]
            c["notify"] = {
                "channel": "wecom",
                "enabled": True,
                "only_on_error": False,
                "target": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=testkey7th",
                "dingtalk_secret": "",
            }

        server.update_cfg(_seed)
        sent_msgs = []

        def _fake_send(ncfg, title, content):
            sent_msgs.append((title, content))
            return True, "ok"

        with mock.patch.object(notifier, "send_notification", side_effect=_fake_send):
            server._send_job_notification(
                [{
                    "id": "acc_7th",
                    "label": "打卡号",
                    "status": "ok",
                    "integral": 680,
                    "received_7th_vip": True,
                    "month_expire": 0,
                    "summary": "签到成功",
                    "rewards": [],
                }],
                "每日自动签到",
            )
            server._send_job_notification(
                [{
                    "id": "acc_7th",
                    "label": "打卡号",
                    "status": "ok",
                    "integral": 200,
                    "received_7th_vip": True,
                    "month_expire": 0,
                    "summary": "签到成功",
                    "rewards": [],
                }],
                "每日自动签到",
            )

        self.assertEqual(len(sent_msgs), 2)
        self.assertIn("🎉 黄金续期提醒", sent_msgs[0][1])
        self.assertIn("兑会员", sent_msgs[0][1])
        self.assertIn("680 积分", sent_msgs[0][1])
        self.assertNotIn("黄金续期提醒", sent_msgs[1][1])

    def test_vip_mall_and_exchange_endpoints_auth_and_confirm(self):
        auth_hdr = self._setup_and_login()

        def _seed(c):
            c["accounts"] = [
                server._normalize_account({
                    "id": "acc_vip",
                    "label": "会员号",
                    "uid": "9002",
                    "cookie": "uid=9002; wps_sid=S9002",
                    "last_integral": 2440,
                })
            ]

        server.update_cfg(_seed)

        # 未登录必须 401
        self.assertEqual(self._req("GET", "/api/accounts/acc_vip/vip_mall")[0], 401)
        self.assertEqual(self._req("POST", "/api/accounts/acc_vip/vip_exchange", body={"goods_id": 2581, "confirm": True})[0], 401)

        # 未传 confirm=True 必须 400 拒绝
        st_nc, d_nc, _, _ = self._req("POST", "/api/accounts/acc_vip/vip_exchange", body={"goods_id": 2581}, headers=auth_hdr)
        self.assertEqual(st_nc, 400)
        self.assertFalse(d_nc["ok"])

        # 只读 /vip_mall 同步落盘会员态与 7 天打卡倒计时
        fake_ov = {
            "ok": True,
            "integral": 2440,
            "month_expire": 120,
            "mall_url": wps_api.POINTS_MALL_DEFAULT_URL,
            "vip_status": {"ok": True, "is_vip": True, "vip_name": "WPS 超级会员", "expire_date": "2027-01-20"},
            "need_sms": False,
            "need_sms_checked": True,
            "need_sms_msg": "免短信验证",
            "fragment_progress": {"found": True, "signed_days": 2, "target_days": 7, "remaining_days": 5, "reward_name": "临时超级会员"},
            "goods": [{"goods_id": 2581, "name": "1个月WPS超级会员", "cost_rice": 1990, "cost_money": 0, "quota": 180, "member_limit": "20", "can_exchange_now": True, "disabled_reason": ""}],
            "goods_ok": True,
            "goods_msg": "",
        }
        with mock.patch.object(wps_api.WpsClient, "get_vip_mall_overview", return_value=fake_ov):
            st_m, d_m, _, _ = self._req("GET", "/api/accounts/acc_vip/vip_mall", headers=auth_hdr)
            self.assertEqual(st_m, 200)
            self.assertEqual(d_m["fragment_progress"]["remaining_days"], 5)

        st_s, d_s, _, _ = self._req("GET", "/api/state", headers=auth_hdr)
        self.assertEqual(st_s, 200)
        acc = d_s["accounts"][0]
        self.assertTrue(acc["vip_active"])
        self.assertEqual(acc["vip_expire_date"], "2027-01-20")
        self.assertEqual(acc["fragment_days"], 2)
        self.assertEqual(acc["fragment_target"], 7)

        # 带 confirm=True 执行直兑并刷新积分
        fake_ex = {
            "ok": True,
            "goods_id": 2581,
            "goods_name": "1个月WPS超级会员",
            "cost_rice": 1990,
            "integral": 450,
            "month_expire": 0,
            "vip_status": {"ok": True, "is_vip": True, "vip_name": "WPS 超级会员", "expire_date": "2027-02-20"},
            "msg": "兑换成功",
        }
        with mock.patch.object(wps_api.WpsClient, "exchange_vip_goods", return_value=fake_ex):
            st_e, d_e, _, _ = self._req("POST", "/api/accounts/acc_vip/vip_exchange", body={"goods_id": 2581, "confirm": True}, headers=auth_hdr)
            self.assertEqual(st_e, 200)
            self.assertTrue(d_e["ok"])
            self.assertEqual(d_e["integral"], 450)
        self.assertEqual(server._find_account(server.load_cfg(), "acc_vip")["last_integral"], 450)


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

        # 校验 P1/P2 新增主题切换、紧凑视口、单账号暂停、运行自检及统一请求/卸载回收关键钩子存在
        for marker in ("wpssign_theme", "seg-3", ':root[data-theme="dark"]', "max-height:700px", "toggle-auto", "runtimeDiagLine", "pagehide", "keepalive: true"):
            self.assertIn(marker, html, f"前端缺少关键标记：{marker}")
        self.assertNotIn('fetch("./api/changelog"', html, "changelog 应统一通过 apiRequest 请求以复用 401/403 处理")

        # 校验内置窗口紧凑媒体查询位于基础样式之后，防止同优先级被覆盖
        style_m = re.search(r"<style>(.*?)</style>", html, re.S)
        self.assertIsNotNone(style_m)
        css = style_m.group(1)
        compact_pos = css.find("@media (min-width:601px) and (max-height:700px)")
        self.assertGreater(compact_pos, 0)
        for base_rule in (".app{", ".topbar{", ".sec-hd{", ".acc-card{", ".task-row{", ".foot{"):
            base_pos = css.find(base_rule)
            self.assertGreater(base_pos, 0, f"缺少基础样式：{base_rule}")
            self.assertGreater(compact_pos, base_pos, f"紧凑媒体查询必须位于 {base_rule} 之后，否则会被覆盖")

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


class TestUnifiedGatewayAndDualMode(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="wpssign_gw_")
        self.cfg_path = os.path.join(self.tmpdir, "wps-config.json")
        self.sock_path = os.path.join(self.tmpdir, "app.sock")
        server.GATEWAY_PREFIX = "/app/wpssign"
        server.TCP_RUNTIME_ENABLED = True
        server.TCP_RUNTIME_PORT = _find_free_port()
        server.init_runtime(self.cfg_path)

        self.gw_srv = server.ReusableThreadingUnixHTTPServer(self.sock_path, server.Handler)
        self.tcp_srv = server.ReusableThreadingHTTPServer(("127.0.0.1", server.TCP_RUNTIME_PORT), server.Handler)
        self.t_gw = threading.Thread(target=self.gw_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.t_tcp = threading.Thread(target=self.tcp_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.t_gw.start()
        self.t_tcp.start()

    def tearDown(self):
        server._stop_event.set()
        for srv in (self.gw_srv, self.tcp_srv):
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if server._qr_manager is not None:
            server._qr_manager.shutdown()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _unix_req(self, method: str, path: str, body=None, headers=None):
        hdrs = {"Host": "fnos.local", "Connection": "close"}
        if headers:
            hdrs.update(headers)
        raw_body = b""
        if body is not None:
            raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw_body))
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(4.0)
        try:
            s.connect(self.sock_path)
            s.sendall(head.encode("utf-8") + raw_body)
            chunks = []
            while True:
                buf = s.recv(8192)
                if not buf:
                    break
                chunks.append(buf)
        finally:
            s.close()
        raw = b"".join(chunks)
        sep = raw.find(b"\r\n\r\n")
        head_lines = raw[:sep].decode("utf-8", errors="replace").split("\r\n")
        status = int(head_lines[0].split(" ", 2)[1])
        resp_hdrs = {}
        cookies = []
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                lk = k.strip().lower()
                if lk == "set-cookie":
                    cookies.append(v.strip())
                resp_hdrs[lk] = v.strip()
        resp_body = raw[sep + 4:].decode("utf-8", errors="replace")
        try:
            parsed = json.loads(resp_body) if resp_body.strip() else {}
        except Exception:
            parsed = resp_body
        return status, parsed, resp_hdrs, cookies

    def _tcp_req(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.TCP_RUNTIME_PORT, timeout=4)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        txt = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            parsed = json.loads(txt) if txt.strip() else {}
        except Exception:
            parsed = txt
        return resp.status, parsed

    def test_unified_gateway_unix_socket_admin_sso_and_non_admin_403(self):
        # 1. 不带尾斜杠的 /app/wpssign 自动 302 跳转到 /app/wpssign/
        st, _, hdrs, _ = self._unix_req("GET", "/app/wpssign")
        self.assertEqual(st, 302)
        self.assertEqual(hdrs.get("location"), "/app/wpssign/")

        # 2. 健康检查无需鉴权即可通过 Unix Socket 返回
        st, hdata, _, _ = self._unix_req("GET", "/app/wpssign/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(hdata["app"], "wpssign")
        self.assertTrue(hdata["via_gateway"])

        # 3. 飞牛管理员头（X-Trim-Userid + X-Trim-Isadmin: true）直接免口令放行
        admin_hdrs = {
            "X-Trim-Userid": "1000",
            "X-Trim-Username": "nas_admin",
            "X-Trim-Isadmin": "true",
        }
        st, st_d, _, _ = self._unix_req("GET", "/app/wpssign/api/auth/status", headers=admin_hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(st_d["via_gateway"])
        self.assertTrue(st_d["gateway_admin"])
        self.assertTrue(st_d["authenticated"])
        self.assertFalse(st_d["gateway_require_password"])

        st, state_d, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=admin_hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(state_d["ok"])
        self.assertEqual(state_d["gateway_user"], "nas_admin")

        # 4. 非管理员或缺少 UID 一律 403 拦截（包含 auth/status、state 与写接口）
        for bad_hdrs in (
            {"X-Trim-Userid": "1001", "X-Trim-Username": "guest", "X-Trim-Isadmin": "false"},
            {"X-Trim-Isadmin": "true"},
            {},
        ):
            st_a, d_a, _, _ = self._unix_req("GET", "/app/wpssign/api/auth/status", headers=bad_hdrs)
            self.assertEqual(st_a, 403)
            self.assertTrue(d_a.get("forbidden"))
            st_s, d_s, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=bad_hdrs)
            self.assertEqual(st_s, 403)
            self.assertTrue(d_s.get("forbidden"))
            st_p, d_p, _, _ = self._unix_req("POST", "/app/wpssign/api/settings", body={"retry_count": 1}, headers=bad_hdrs)
            self.assertEqual(st_p, 403)
            self.assertTrue(d_p.get("forbidden"))

        # 5. 模拟真实飞牛 Nginx 重写 Host=localhost 后的同源 POST（Sec-Fetch-Site: same-origin 放行，cross-site 拦截）
        gw_same_origin = dict(
            admin_hdrs,
            Host="localhost",
            Origin="http://192.168.123.96:5666",
            Referer="http://192.168.123.96:5666/app/wpssign/",
            **{"Sec-Fetch-Site": "same-origin"},
        )
        st_w_ok, d_w_ok, _, _ = self._unix_req("POST", "/app/wpssign/api/settings", body={"retry_count": 2}, headers=gw_same_origin)
        self.assertEqual(st_w_ok, 200, d_w_ok)

        gw_cross_site = dict(
            admin_hdrs,
            Host="localhost",
            Origin="https://evil.example.com",
            **{"Sec-Fetch-Site": "cross-site"},
        )
        st_w_bad, _, _, _ = self._unix_req("POST", "/app/wpssign/api/settings", body={"retry_count": 1}, headers=gw_cross_site)
        self.assertEqual(st_w_bad, 403)

    def test_tcp_never_trusts_spoofed_gateway_headers(self):
        spoof = {
            "X-Trim-Userid": "1000",
            "X-Trim-Username": "admin",
            "X-Trim-Isadmin": "true",
        }
        st, d = self._tcp_req("GET", "/api/state", headers=spoof)
        self.assertEqual(st, 401)
        self.assertTrue(d.get("auth_required"))
        self.assertFalse(d.get("via_gateway"))

        st2, d2 = self._tcp_req("GET", "/api/auth/status", headers=spoof)
        self.assertEqual(st2, 200)
        self.assertFalse(d2["via_gateway"])
        self.assertFalse(d2["authenticated"])

    def test_gateway_secondary_password_toggle_preserves_tcp_protection(self):
        admin_hdrs = {
            "X-Trim-Userid": "1000",
            "X-Trim-Username": "nas_admin",
            "X-Trim-Isadmin": "true",
        }
        # 1. 网关管理员未设口令时直接请求开启二次口令 -> 提示先设口令
        st, d, _, _ = self._unix_req(
            "POST",
            "/app/wpssign/api/auth/password",
            body={"action": "gateway_policy", "require_password": True},
            headers=admin_hdrs,
        )
        self.assertEqual(st, 400)
        self.assertTrue(d.get("need_password"))

        # 2. 一步设置口令并开启网关二次口令保护，返回合法 Cookie（Path=/app/wpssign）
        st, d, _, cookies = self._unix_req(
            "POST",
            "/app/wpssign/api/auth/password",
            body={"action": "gateway_policy", "require_password": True, "new_password": "GwSecPassword2026"},
            headers=admin_hdrs,
        )
        self.assertEqual(st, 200)
        self.assertTrue(d["gateway_require_password"])
        self.assertTrue(cookies and "Path=/app/wpssign" in cookies[0])
        sess_cookie = cookies[0].split(";", 1)[0]

        # 3. 开启后不带 Cookie 访问网关必须返回 401
        st_no_ck, d_no_ck, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=admin_hdrs)
        self.assertEqual(st_no_ck, 401)
        self.assertTrue(d_no_ck.get("auth_required"))

        # 4. 携带新 Cookie（即使后面跟着旧 Path=/ 失效同名 Cookie）也能正确通过，随后关闭二次口令恢复免密
        auth_admin_hdrs = dict(admin_hdrs, Cookie=f"{sess_cookie}; wpssign_session=stale_old_root_token")
        st_ok, _, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=auth_admin_hdrs)
        self.assertEqual(st_ok, 200)

        st_off, d_off, _, _ = self._unix_req(
            "POST",
            "/app/wpssign/api/auth/password",
            body={"action": "gateway_policy", "require_password": False},
            headers=auth_admin_hdrs,
        )
        self.assertEqual(st_off, 200)
        self.assertFalse(d_off["gateway_require_password"])

        # 5. 网关恢复免密直通，但独立 TCP 端口仍严格要求口令（未登录 401）
        st_sso, _, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=admin_hdrs)
        self.assertEqual(st_sso, 200)

        st_tcp_un, _ = self._tcp_req("GET", "/api/state")
        self.assertEqual(st_tcp_un, 401)
        st_tcp_login, d_tcp_login = self._tcp_req("POST", "/api/auth/login", body={"password": "GwSecPassword2026"})
        self.assertEqual(st_tcp_login, 200)
        self.assertTrue(d_tcp_login["authenticated"])

    def test_p1_p2_account_pause_https_cookie_and_runtime_diag(self):
        admin_hdrs = {
            "X-Trim-Userid": "1000",
            "X-Trim-Username": "nas_admin",
            "X-Trim-Isadmin": "true",
        }
        # 1. HTTPS Cookie 识别（X-Forwarded-Proto / X-Forwarded-Scheme / Origin / Referer）
        _, ck_xfp = server._build_session_cookie_header("tok1", {"X-Forwarded-Proto": "https"}, cookie_path="/app/wpssign")
        _, ck_xfs = server._build_session_cookie_header("tok2", {"X-Forwarded-Scheme": "https"}, cookie_path="/app/wpssign")
        _, ck_org = server._build_session_cookie_header("tok3", {"Origin": "https://nas.example.com"}, cookie_path="/app/wpssign")
        _, ck_ref = server._build_session_cookie_header("tok4", {"Referer": "https://nas.example.com/app/wpssign/"}, cookie_path="/app/wpssign")
        _, ck_http = server._build_session_cookie_header(
            "tok5",
            {"Origin": "http://192.168.123.96:8393", "Referer": "https://docs.example.com/"},
            cookie_path="/",
        )
        for ck in (ck_xfp, ck_xfs, ck_org, ck_ref):
            self.assertIn("; Secure", ck)
        self.assertNotIn("; Secure", ck_http)

        # 2. /api/state 返回 gateway_prefix 与调度心跳字段
        server._touch_scheduler_heartbeat()
        st, state_d, _, _ = self._unix_req("GET", "/app/wpssign/api/state", headers=admin_hdrs)
        self.assertEqual(st, 200)
        self.assertEqual(state_d.get("gateway_prefix"), "/app/wpssign")
        self.assertTrue(bool(state_d.get("scheduler_heartbeat")))

        # 3. 写入两个账号，测试单账号暂停/恢复自动签到与 _auto_tick 跳过逻辑
        def _seed(c):
            c["auto_sign"] = True
            c["auto_time"] = "00:00"
            c["accounts"] = [
                server._normalize_account({"id": "acc_paused", "label": "暂停号", "uid": "1001", "cookie": "wps_sid=a; uid=1001", "valid": True}),
                server._normalize_account({"id": "acc_active", "label": "正常号", "uid": "1002", "cookie": "wps_sid=b; uid=1002", "valid": True}),
            ]

        server.update_cfg(_seed)

        # 非布尔值被拒绝
        st_bad, _, _, _ = self._unix_req(
            "PUT",
            "/app/wpssign/api/accounts/acc_paused",
            body={"auto_enabled": "false"},
            headers=admin_hdrs,
        )
        self.assertEqual(st_bad, 400)

        # 暂停 acc_paused 自动签到
        st_p, d_p, _, _ = self._unix_req(
            "PUT",
            "/app/wpssign/api/accounts/acc_paused",
            body={"auto_enabled": False},
            headers=admin_hdrs,
        )
        self.assertEqual(st_p, 200)
        self.assertFalse(d_p["account"]["auto_enabled"])
        self.assertIn("已暂停", d_p["msg"])

        # _auto_tick 仅调度未暂停的 acc_active
        called_ids = []

        def _fake_run(job_id, account_ids, trigger, notify_title=""):
            called_ids.extend(account_ids)
            return [{"id": aid, "status": "ok", "label": aid} for aid in account_ids]

        orig_jitter = server.AUTO_JITTER_MAX_SECONDS
        server.AUTO_JITTER_MAX_SECONDS = 0
        with server._jitter_lock:
            server._daily_jitter_date = ""
            server._daily_jitter_sec = 0
        try:
            with mock.patch.object(server, "_run_checkin_job_sync", side_effect=_fake_run):
                server._auto_tick()
        finally:
            server.AUTO_JITTER_MAX_SECONDS = orig_jitter
        self.assertEqual(called_ids, ["acc_active"])

        # 当全部账号均暂停时，_compute_next_run_text 给出准确提示
        st_p2, _, _, _ = self._unix_req(
            "PUT",
            "/app/wpssign/api/accounts/acc_active",
            body={"auto_enabled": False},
            headers=admin_hdrs,
        )
        self.assertEqual(st_p2, 200)
        self.assertEqual(server._compute_next_run_text(server.load_cfg()), "所有账号已暂停自动签到")

        # 恢复 acc_paused 自动签到
        st_r, d_r, _, _ = self._unix_req(
            "PUT",
            "/app/wpssign/api/accounts/acc_paused",
            body={"auto_enabled": True},
            headers=admin_hdrs,
        )
        self.assertEqual(st_r, 200)
        self.assertTrue(d_r["account"]["auto_enabled"])
        self.assertIn("已恢复", d_r["msg"])

    def test_corrupt_config_auto_backup_preserves_original_bytes(self):
        # 模拟磁盘上存在非空但损坏的 wps-config.json，初始化与写入时必须先自动留存 0600 备份而非直接抹除
        corrupt_dir = tempfile.mkdtemp(prefix="wpssign_corrupt_")
        try:
            bad_cfg = os.path.join(corrupt_dir, "wps-config.json")
            bad_payload = '{"accounts": [{"uid": "888888", "label": "珍贵账号", '  # 截断损坏 JSON
            with open(bad_cfg, "w", encoding="utf-8") as bf:
                bf.write(bad_payload)
            os.chmod(bad_cfg, 0o600)

            server.reset_cfg_cache()
            old_cfg_file = server.CONFIG_FILE
            try:
                server.CONFIG_FILE = bad_cfg
                loaded = server.load_cfg()
                self.assertEqual(loaded["accounts"], [])
                server.update_cfg(lambda c: c.update({"auto_time": "08:15"}))
            finally:
                server.CONFIG_FILE = old_cfg_file
                server.reset_cfg_cache()

            baks = [fn for fn in os.listdir(corrupt_dir) if fn.startswith("wps-config.json.corrupt.") and fn.endswith(".bak")]
            self.assertEqual(len(baks), 1, f"未生成损坏配置备份：{os.listdir(corrupt_dir)}")
            bak_full = os.path.join(corrupt_dir, baks[0])
            self.assertEqual(os.stat(bak_full).st_mode & 0o777, 0o600)
            with open(bak_full, encoding="utf-8") as rf:
                self.assertEqual(rf.read(), bad_payload)
        finally:
            shutil.rmtree(corrupt_dir, ignore_errors=True)


class TestFpkBuildAndLifecycle(unittest.TestCase):
    @staticmethod
    def _unix_get_json(sock_path: str, req_path: str, headers: dict = None):
        hdrs = {"Host": "fnos.local", "Connection": "close"}
        if headers:
            hdrs.update(headers)
        raw_req = (f"GET {req_path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n").encode("utf-8")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect(sock_path)
            s.sendall(raw_req)
            chunks = []
            while True:
                b = s.recv(4096)
                if not b:
                    break
                chunks.append(b)
        finally:
            s.close()
        raw = b"".join(chunks)
        sep = raw.find(b"\r\n\r\n")
        status = int(raw[:sep].decode("utf-8").split("\r\n", 1)[0].split(" ", 2)[1])
        body = json.loads(raw[sep + 4:].decode("utf-8"))
        return status, body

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

        # 2. 校验包内不含 tests/ 或 .github/，manifest 声明 os_min_version=1.1.3100 且 ui/config 为统一网关 iframe
        with tarfile.open(fpk_path, "r:gz") as tf:
            outer_names = tf.getnames()
            for bad in ("tests", ".github"):
                self.assertFalse(any(n == bad or n.startswith(bad + "/") for n in outer_names))
            manifest_txt = tf.extractfile("manifest").read().decode("utf-8")
            self.assertIn("checkport             = false", manifest_txt)
            self.assertIn("os_min_version        = 1.1.3100", manifest_txt)
            self.assertIn("distributor_url", manifest_txt)
            upg_wiz = json.loads(tf.extractfile("wizard/upgrade").read().decode("utf-8"))
            self.assertFalse(any(it.get("field") == "wizard_port" for st in upg_wiz for it in st.get("items", [])))

            # 3. 模拟隔离安装目录跑 v1.3.0 双模全生命周期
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

                sock_path = os.path.join(pkg_dest, "app.sock")
                port = _find_free_port()
                temp_log = os.path.join(sandbox, "temp.log")
                base_env = os.environ.copy()
                base_env.update({
                    "TRIM_APPDEST": pkg_dest,
                    "TRIM_PKGVAR": pkg_var,
                    "TRIM_SERVICE_PORT": "8393",
                    "TRIM_TEMP_LOGFILE": temp_log,
                })

                # 3a. 负向检查：安装时勾选开启独立 TCP 端口但未填口令必须被拒绝
                env_bad_inst = dict(base_env, wizard_tcp_mode="enabled", wizard_port=str(port), wizard_password="")
                r_bad_inst = subprocess.run([os.path.join(cmd_dir, "install_callback")], env=env_bad_inst, capture_output=True, text=True)
                self.assertNotEqual(r_bad_inst.returncode, 0)

                # 3b. 默认全新安装：仅飞牛统一网关（wizard_tcp_mode=disabled，无需填口令，零端口占用）
                env_gw_inst = dict(base_env, wizard_tcp_mode="disabled", wizard_port=str(port), wizard_password="")
                r_inst = subprocess.run([os.path.join(cmd_dir, "install_callback")], env=env_gw_inst, capture_output=True, text=True)
                self.assertEqual(r_inst.returncode, 0, r_inst.stderr)
                with open(os.path.join(pkg_var, "tcp_enabled.conf"), encoding="utf-8") as tf_c:
                    self.assertEqual(tf_c.read().strip(), "0")
                with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                    self.assertEqual(pf.read().strip(), str(port))

                # 3c. 升级回调：即使平台注入陈旧 wizard_port 环境变量，也必须保留原 port.conf；支持升级向导选择保留或关闭独立端口
                os.unlink(os.path.join(pkg_var, "tcp_enabled.conf"))
                env_upg_keep_tcp = dict(base_env, wizard_port="8393", wizard_tcp_mode="enabled")
                self.assertEqual(subprocess.run([os.path.join(cmd_dir, "upgrade_callback")], env=env_upg_keep_tcp).returncode, 0)
                with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                    self.assertEqual(pf.read().strip(), str(port))
                with open(os.path.join(pkg_var, "tcp_enabled.conf"), encoding="utf-8") as tf_c:
                    self.assertEqual(tf_c.read().strip(), "1")

                env_upg_default_gw = dict(base_env, wizard_port="8393", wizard_tcp_mode="disabled")
                r_upg = subprocess.run([os.path.join(cmd_dir, "upgrade_callback")], env=env_upg_default_gw, capture_output=True, text=True)
                self.assertEqual(r_upg.returncode, 0, r_upg.stderr)
                with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                    self.assertEqual(pf.read().strip(), str(port))
                with open(os.path.join(pkg_var, "tcp_enabled.conf"), encoding="utf-8") as tf_c:
                    self.assertEqual(tf_c.read().strip(), "0")

                # 3d. 纯网关模式启动（即使外部残留陈旧 wizard_tcp_mode=enabled / wizard_port=8393 环境变量，也以落盘文件为准）：仅创建 app.sock，不占 TCP 端口
                env_stale_start = dict(base_env, wizard_tcp_mode="enabled", wizard_port="8393")
                r_start_gw = subprocess.run([os.path.join(cmd_dir, "main"), "start"], env=env_stale_start, capture_output=True, text=True)
                self.assertEqual(r_start_gw.returncode, 0, f"网关模式启动失败：{r_start_gw.stdout} {r_start_gw.stderr}")
                try:
                    self.assertEqual(subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env).returncode, 0)
                    self.assertTrue(os.path.exists(sock_path))
                    # 确认 TCP 端口确实未监听
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)
                    st_h, d_h = self._unix_get_json(sock_path, "/app/wpssign/api/health")
                    self.assertEqual(st_h, 200)
                    self.assertFalse(d_h["tcp_enabled"])
                    st_s, d_s = self._unix_get_json(
                        sock_path,
                        "/app/wpssign/api/state",
                        {"X-Trim-Userid": "1000", "X-Trim-Username": "admin", "X-Trim-Isadmin": "true"},
                    )
                    self.assertEqual(st_s, 200)
                    self.assertTrue(d_s["ok"])

                    # 3e. config_callback 尝试开启独立端口但不设口令 -> 必须拒绝且保持原服务运行
                    env_cfg_nopw = dict(base_env, wizard_tcp_mode="enabled", wizard_port=str(port), wizard_reset_password="")
                    r_cfg_nopw = subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_cfg_nopw, capture_output=True, text=True)
                    self.assertNotEqual(r_cfg_nopw.returncode, 0)
                    self.assertEqual(subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env).returncode, 0)

                    # 3f. config_callback 开启独立端口 + 设置口令 -> 双监听均就绪且 TCP 强制口令
                    env_cfg_on = dict(
                        base_env,
                        wizard_tcp_mode="enabled",
                        wizard_port=str(port),
                        wizard_pw_action="reset",
                        wizard_reset_password="InitPassword2026",
                    )
                    r_cfg_on = subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_cfg_on, capture_output=True, text=True)
                    self.assertEqual(r_cfg_on.returncode, 0, r_cfg_on.stderr)

                    cfg_file = os.path.join(pkg_var, "wps-config.json")
                    with open(cfg_file, encoding="utf-8") as cf:
                        cfg_raw = cf.read()
                    self.assertNotIn("InitPassword2026", cfg_raw)
                    self.assertEqual(os.stat(cfg_file).st_mode & 0o777, 0o600)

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
                    sess_hdr = resp_in.getheader("Set-Cookie") or ""
                    resp_in.read()
                    conn.close()
                    self.assertEqual(resp_in.status, 200)

                    # 3f-2. 用户在 Web 端修改新口令后，飞牛「应用配置」再次打开调整端口并自动回填上次旧口令时，绝不能误覆盖 Web 新口令
                    sess_ck = sess_hdr.split(";", 1)[0]
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request(
                        "POST",
                        "/api/auth/password",
                        body=json.dumps({
                            "action": "set",
                            "current_password": "InitPassword2026",
                            "new_password": "WebUpdatedPassword888",
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Cookie": sess_ck},
                    )
                    resp_chg = conn.getresponse()
                    resp_chg.read()
                    conn.close()
                    self.assertEqual(resp_chg.status, 200)

                    # 情形 A：默认 wizard_pw_action=keep，即使平台回填旧口令也保持 Web 新口令不变
                    alt_port = _find_free_port()
                    env_refill_keep = dict(
                        base_env,
                        wizard_tcp_mode="enabled",
                        wizard_port=str(alt_port),
                        wizard_pw_action="keep",
                        wizard_reset_password="InitPassword2026",
                    )
                    self.assertEqual(subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_refill_keep).returncode, 0)

                    # 情形 B：平台连同上次的 wizard_pw_action=reset 与旧口令一起回填，同时用户改回原端口 -> HMAC 指纹防护生效，仍保护 Web 新口令
                    env_refill_reset = dict(
                        base_env,
                        wizard_tcp_mode="enabled",
                        wizard_port=str(port),
                        wizard_pw_action="reset",
                        wizard_reset_password="InitPassword2026",
                    )
                    self.assertEqual(subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_refill_reset).returncode, 0)

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request(
                        "POST",
                        "/api/auth/login",
                        body=json.dumps({"password": "WebUpdatedPassword888"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    resp_web_ok = conn.getresponse()
                    resp_web_ok.read()
                    conn.close()
                    self.assertEqual(resp_web_ok.status, 200)

                    # 3g. config_callback 切换到被占用的新端口 -> 拒绝、不改 port.conf 且保持原服务运行
                    busy_port = _find_free_port()
                    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    blocker.bind(("127.0.0.1", busy_port))
                    blocker.listen(1)
                    try:
                        env_cfg_bad = dict(base_env, wizard_tcp_mode="enabled", wizard_port=str(busy_port))
                        r_cfg_bad = subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_cfg_bad, capture_output=True, text=True)
                        self.assertNotEqual(r_cfg_bad.returncode, 0)
                        with open(os.path.join(pkg_var, "port.conf"), encoding="utf-8") as pf:
                            self.assertEqual(pf.read().strip(), str(port))
                        self.assertEqual(subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env).returncode, 0)
                    finally:
                        blocker.close()

                    # 3h. config_callback 切回关闭独立端口 -> TCP 停止监听，网关 app.sock 持续健康
                    env_cfg_off = dict(base_env, wizard_tcp_mode="disabled", wizard_port=str(port))
                    r_cfg_off = subprocess.run([os.path.join(cmd_dir, "config_callback")], env=env_cfg_off, capture_output=True, text=True)
                    self.assertEqual(r_cfg_off.returncode, 0, r_cfg_off.stderr)
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe2:
                        self.assertNotEqual(probe2.connect_ex(("127.0.0.1", port)), 0)
                    st_h2, d_h2 = self._unix_get_json(sock_path, "/app/wpssign/api/health")
                    self.assertEqual(st_h2, 200)
                    self.assertFalse(d_h2["tcp_enabled"])
                finally:
                    r_stop = subprocess.run([os.path.join(cmd_dir, "main"), "stop"], env=base_env)
                    self.assertEqual(r_stop.returncode, 0)

                self.assertEqual(subprocess.run([os.path.join(cmd_dir, "main"), "status"], env=base_env).returncode, 3)
                self.assertFalse(os.path.exists(sock_path))

                # 3h-2. 损坏的 wps-config.json 下调用 config_callback 必须先留存 .corrupt.*.bak 备份并拒绝盲目覆写
                corrupt_txt = '{"accounts":[{"uid":"9999","label":"勿删"'
                with open(os.path.join(pkg_var, "wps-config.json"), "w", encoding="utf-8") as cf:
                    cf.write(corrupt_txt)
                r_corrupt = subprocess.run(
                    [os.path.join(cmd_dir, "config_callback")],
                    env=dict(base_env, wizard_tcp_mode="disabled", wizard_pw_action="reset", wizard_reset_password="NewPassword123"),
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(r_corrupt.returncode, 0)
                with open(os.path.join(pkg_var, "wps-config.json"), encoding="utf-8") as cf:
                    self.assertEqual(cf.read(), corrupt_txt)
                self.assertTrue(any(fn.startswith("wps-config.json.corrupt.") for fn in os.listdir(pkg_var)))

                # 3i. 卸载保留数据 vs 删除数据
                with open(os.path.join(pkg_var, "wps-config.json"), "w", encoding="utf-8") as cf:
                    cf.write('{"accounts":[]}')
                env_keep = dict(base_env, wizard_data_action="keep")
                self.assertEqual(subprocess.run([os.path.join(cmd_dir, "uninstall_callback")], env=env_keep).returncode, 0)
                self.assertTrue(os.path.isfile(os.path.join(pkg_var, "wps-config.json")))

                env_del = dict(base_env, wizard_data_action="delete")
                self.assertEqual(subprocess.run([os.path.join(cmd_dir, "uninstall_callback")], env=env_del).returncode, 0)
                self.assertTrue(os.path.isdir(pkg_var))
                self.assertEqual(os.listdir(pkg_var), [])
            finally:
                shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
