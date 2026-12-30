#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""多通道消息推送模块（纯 Python 3 标准库，无第三方依赖）。

支持渠道：
  - wecom    : 企业微信群机器人（Webhook URL 或 key）
  - feishu   : 飞书自定义群机器人（Webhook URL 或 hook token）
  - dingtalk : 钉钉自定义群机器人（Webhook URL 或 access_token，支持可选 HMAC-SHA256 加签）
  - bark     : Bark iOS 推送（官方 api.day.app 或公网 HTTPS 自建服务）
  - pushplus : PushPlus 推送加（token 或官网 send URL）

安全约束：
  1. 严格仅允许 HTTPS，物理禁用 file:// / ftp:// / http:// 与 3xx 重定向。
  2. 固定平台采用“域名 + 路径”严格白名单并重建规范 URL。
  3. 对所有目标主机解析出的全部 IPv4/IPv6（含 IPv4-mapped IPv6）执行公网 IP 校验，
     拦截私网、回环、链路本地、CGNAT(100.64.0.0/10)、保留、组播与未指定地址，防 SSRF。
  4. 真实解析各平台 JSON 业务返回码，绝不吞错或假报成功。
"""

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

SUPPORTED_CHANNELS = ("wecom", "feishu", "dingtalk", "bark", "pushplus")

CHANNEL_LABELS = {
    "wecom": "企业微信",
    "feishu": "飞书",
    "dingtalk": "钉钉",
    "bark": "Bark",
    "pushplus": "PushPlus",
}

DEFAULT_NOTIFY_CONFIG = {
    "channel": "wecom",
    "enabled": False,
    "only_on_error": False,
    "target": "",
    "dingtalk_secret": "",
}

WECOM_BASE_URL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="
FEISHU_BASE_URL = "https://open.feishu.cn/open-apis/bot/v2/hook/"
DINGTALK_BASE_URL = "https://oapi.dingtalk.com/robot/send?access_token="
BARK_DEFAULT_HOST = "api.day.app"
PUSHPLUS_ENDPOINT = "https://www.pushplus.plus/send"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_DINGTALK_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_FEISHU_PATH_RE = re.compile(r"^/open-apis/bot/v2/hook/([A-Za-z0-9_-]{8,128})$")
_BARK_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")
_MAX_RESP_BYTES = 65536

_SSL_CTX = ssl.create_default_context()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁用所有 3xx 重定向，防止借由跳转绕过 SSRF 校验。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "推送接口不允许重定向（已安全拦截）",
            headers,
            fp,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """锁定已通过公网校验的目标 IP 建立连接，同时用原始主机名做 TLS SNI 与证书校验（防 DNS Rebinding）。"""

    def __init__(self, host, pinned_ips=None, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ips = list(pinned_ips or [])

    def connect(self):
        if not self._pinned_ips:
            raise OSError("未提供通过安全校验的目标公网 IP")
        last_err = None
        raw_sock = None
        for ip_str in self._pinned_ips:
            if not is_public_ip(ip_str):
                raise OSError("目标地址非公网 IP（%s），已安全拦截" % ip_str)
            try:
                raw_sock = socket.create_connection((ip_str, self.port), self.timeout, self.source_address)
                break
            except OSError as e:
                last_err = e
                raw_sock = None
        if raw_sock is None:
            raise last_err or OSError("连接推送服务器失败")
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        # IPv6 字面量去除方括号
        if server_hostname.startswith("[") and server_hostname.endswith("]"):
            server_hostname = server_hostname[1:-1]
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ips, context=None):
        super().__init__(context=context)
        self._pinned_ips = list(pinned_ips or [])

    def https_open(self, req):
        def _conn_factory(host, **kwargs):
            return _PinnedHTTPSConnection(host, pinned_ips=self._pinned_ips, **kwargs)

        return self.do_open(_conn_factory, req, context=self._context)


def _build_https_opener(pinned_ips=None) -> urllib.request.OpenerDirector:
    """仅注册 HTTPSHandler（可选绑定已校验公网 IP）与禁重定向处理器，不注册 file/ftp/http 处理器。"""
    opener = urllib.request.OpenerDirector()
    if pinned_ips is not None:
        opener.add_handler(_PinnedHTTPSHandler(pinned_ips=pinned_ips, context=_SSL_CTX))
    else:
        opener.add_handler(urllib.request.HTTPSHandler(context=_SSL_CTX))
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def is_public_ip(ip_str: str) -> bool:
    """判断给定 IP 字符串是否为合法公网单播地址（拒绝私网/回环/链路本地/CGNAT/保留/组播/未指定）。"""
    if not ip_str:
        return False
    # 去除 IPv6 zone index（如 fe80::1%eth0）
    clean = str(ip_str).split("%", 1)[0].strip()
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False
    return True


def _resolve_host_ips(hostname: str, port: int = 443) -> list:
    """解析域名对应的全部 IP 地址列表（便于单元测试注入 mock）。"""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips = []
    for item in infos:
        sockaddr = item[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def _resolve_validated_public_ips(hostname: str, port: int = 443) -> tuple:
    """校验主机名并返回通过公网校验的全部 IP 列表：(ok, ips_list, err_msg)。"""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, [], "推送地址缺少主机名"
    if host == "localhost" or any(host.endswith(sfx) for sfx in _FORBIDDEN_HOST_SUFFIXES):
        return False, [], "禁止推送到本机或内网域名"

    clean_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    try:
        ipaddress.ip_address(clean_host)
    except ValueError:
        is_literal = False
    else:
        is_literal = True

    if is_literal:
        if not is_public_ip(clean_host):
            return False, [], "禁止推送到内网、回环或保留 IP 地址"
        return True, [clean_host], ""

    try:
        ips = _resolve_host_ips(clean_host, port or 443)
    except OSError as e:
        return False, [], "推送域名解析失败：%s" % e

    if not ips:
        return False, [], "推送域名未解析到有效 IP 地址"

    for ip_str in ips:
        if not is_public_ip(ip_str):
            return False, [], "推送域名解析到内网或保留地址（%s），已拦截" % ip_str
    return True, ips, ""


def _check_host_public(hostname: str, port: int = 443, resolve_dns: bool = True) -> tuple:
    """校验主机名非内网保留名，且所有解析出的 IP 均为公网 IP。"""
    if not resolve_dns:
        host = (hostname or "").strip().lower().rstrip(".")
        if not host:
            return False, "推送地址缺少主机名"
        if host == "localhost" or any(host.endswith(sfx) for sfx in _FORBIDDEN_HOST_SUFFIXES):
            return False, "禁止推送到本机或内网域名"
        clean_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
        try:
            ipaddress.ip_address(clean_host)
        except ValueError:
            return True, ""
        return (True, "") if is_public_ip(clean_host) else (False, "禁止推送到内网、回环或保留 IP 地址")

    ok, _, err = _resolve_validated_public_ips(hostname, port)
    return ok, err


def _parse_https_url(raw: str) -> tuple:
    """严格解析 HTTPS URL，拒绝控制字符、凭据段、非 HTTPS 协议及非法端口。"""
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw):
        return None, "推送地址包含非法空白或控制字符"
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None, "推送地址格式无效"
    if parsed.scheme.lower() != "https":
        return None, "仅支持 HTTPS 协议的推送地址"
    if parsed.username or parsed.password:
        return None, "推送地址不允许包含用户名或密码"
    if parsed.fragment:
        return None, "推送地址不允许包含 # 锚点片段"
    try:
        port = parsed.port
    except ValueError:
        return None, "推送地址端口格式无效"
    if not parsed.hostname:
        return None, "推送地址缺少有效域名"
    return (parsed, parsed.hostname.lower(), port), ""


def _looks_like_bare_token(raw: str) -> bool:
    """判断用户输入是否为纯 key/token（而非 URL 或带协议/路径/域名字符串）。"""
    if "://" in raw or ":" in raw or "/" in raw or "?" in raw or "#" in raw or "." in raw:
        return False
    return True


def validate_notify_target(channel: str, target: str, resolve_dns: bool = True) -> tuple:
    """校验并规范化推送目标。

    Args:
        channel: 推送渠道（wecom / feishu / dingtalk / bark / pushplus）
        target: 用户填写的 Webhook URL 或 Token / Key
        resolve_dns: 是否对 Bark 自定义域名执行 DNS 公网 IP 校验（发送前强制为 True）

    Returns:
        (True, normalized_target) 校验通过；
        (False, error_msg) 校验失败及中文原因。
    """
    ch = str(channel or "").strip().lower()
    if ch not in SUPPORTED_CHANNELS:
        return False, "不支持的推送渠道：%s" % (ch or "空")

    raw = str(target or "").strip()
    if not raw:
        return False, "请填写推送地址或密钥"

    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return False, "推送地址包含非法控制字符"

    if ch == "wecom":
        if _looks_like_bare_token(raw):
            if not _TOKEN_RE.match(raw):
                return False, "企业微信 Key 格式无效"
            return True, WECOM_BASE_URL + raw
        res, err = _parse_https_url(raw)
        if err:
            return False, err
        parsed, host, port = res
        if host != "qyapi.weixin.qq.com" or port not in (None, 443):
            return False, "企业微信仅允许使用 https://qyapi.weixin.qq.com 官方地址"
        if parsed.path != "/cgi-bin/webhook/send":
            return False, "企业微信 Webhook 路径必须为 /cgi-bin/webhook/send"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
        keys = qs.get("key") or []
        if len(keys) != 1 or not _TOKEN_RE.match(keys[0]):
            return False, "企业微信 Webhook 缺少有效的 key 参数"
        return True, WECOM_BASE_URL + keys[0]

    if ch == "feishu":
        if _looks_like_bare_token(raw):
            if not _TOKEN_RE.match(raw):
                return False, "飞书 Webhook Token 格式无效"
            return True, FEISHU_BASE_URL + raw
        res, err = _parse_https_url(raw)
        if err:
            return False, err
        parsed, host, port = res
        if host not in ("open.feishu.cn", "open.larksuite.com") or port not in (None, 443):
            return False, "飞书仅允许使用 open.feishu.cn 或 open.larksuite.com 官方地址"
        if parsed.query:
            return False, "飞书 Webhook 地址不应包含额外查询参数"
        m = _FEISHU_PATH_RE.match(parsed.path)
        if not m:
            return False, "飞书 Webhook 路径必须为 /open-apis/bot/v2/hook/<token>"
        return True, "https://%s/open-apis/bot/v2/hook/%s" % (host, m.group(1))

    if ch == "dingtalk":
        if _looks_like_bare_token(raw):
            if not _DINGTALK_TOKEN_RE.match(raw):
                return False, "钉钉 access_token 格式无效"
            return True, DINGTALK_BASE_URL + raw
        res, err = _parse_https_url(raw)
        if err:
            return False, err
        parsed, host, port = res
        if host != "oapi.dingtalk.com" or port not in (None, 443):
            return False, "钉钉仅允许使用 https://oapi.dingtalk.com 官方地址"
        if parsed.path != "/robot/send":
            return False, "钉钉 Webhook 路径必须为 /robot/send"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
        tokens = qs.get("access_token") or []
        if len(tokens) != 1 or not _DINGTALK_TOKEN_RE.match(tokens[0]):
            return False, "钉钉 Webhook 缺少有效的 access_token 参数"
        return True, DINGTALK_BASE_URL + tokens[0]

    if ch == "pushplus":
        if _looks_like_bare_token(raw):
            if not _TOKEN_RE.match(raw):
                return False, "PushPlus Token 格式无效"
            return True, raw
        res, err = _parse_https_url(raw)
        if err:
            return False, err
        parsed, host, port = res
        if host not in ("www.pushplus.plus", "pushplus.plus") or port not in (None, 443):
            return False, "PushPlus 仅允许使用 https://www.pushplus.plus 官方地址"
        if parsed.path not in ("/send", "/send/"):
            return False, "PushPlus 地址路径必须为 /send"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
        tokens = qs.get("token") or []
        if len(tokens) != 1 or not _TOKEN_RE.match(tokens[0]):
            return False, "PushPlus 地址缺少有效的 token 参数"
        return True, tokens[0]

    if ch == "bark":
        if _looks_like_bare_token(raw):
            if not _TOKEN_RE.match(raw):
                return False, "Bark 设备 Key 格式无效"
            url = "https://%s/%s" % (BARK_DEFAULT_HOST, raw)
            if resolve_dns:
                ok_ip, ip_err = _check_host_public(BARK_DEFAULT_HOST, 443, resolve_dns=True)
                if not ok_ip:
                    return False, ip_err
            return True, url
        res, err = _parse_https_url(raw)
        if err:
            return False, err
        parsed, host, port = res
        if parsed.query:
            return False, "Bark 推送地址请只填写到设备 Key（不含查询参数）"
        segs = [s for s in parsed.path.split("/") if s]
        if not segs or len(segs) > 2:
            return False, "Bark 地址必须包含设备 Key 路径（如 https://api.day.app/你的Key）"
        for seg in segs:
            if seg in (".", "..") or not _BARK_SEG_RE.match(seg):
                return False, "Bark 路径包含非法字符"
        ok_ip, ip_err = _check_host_public(host, port or 443, resolve_dns=resolve_dns)
        if not ok_ip:
            return False, ip_err
        netloc = host if port in (None, 443) else "%s:%d" % (host, port)
        return True, "https://%s/%s" % (netloc, "/".join(segs))

    return False, "不支持的推送渠道"


def _mask_token_str(tok: str) -> str:
    s = str(tok or "").strip()
    if not s:
        return ""
    n = len(s)
    if n <= 8:
        return "*" * n
    if n <= 12:
        return s[:2] + "****" + s[-2:]
    return s[:4] + "****" + s[-4:]


def mask_secret(val: str) -> str:
    """对 Webhook URL 或密钥进行脱敏展示，绝不回传完整敏感凭据。"""
    s = str(val or "").strip()
    if not s:
        return ""
    if s.startswith("https://") or s.startswith("http://"):
        try:
            parsed = urllib.parse.urlsplit(s)
            host = parsed.netloc
            if parsed.query:
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                masked_parts = []
                for k, vals in qs.items():
                    v = vals[0] if vals else ""
                    masked_parts.append("%s=%s" % (k, _mask_token_str(v)))
                path_short = parsed.path
                if path_short.count("/") > 2:
                    path_short = "/.../" + path_short.rstrip("/").rsplit("/", 1)[-1]
                return "%s://%s%s?%s" % (
                    parsed.scheme, host, path_short, "&".join(masked_parts)
                )
            segs = [seg for seg in parsed.path.split("/") if seg]
            if segs:
                masked_last = _mask_token_str(segs[-1])
                prefix = "/.../" if len(segs) > 1 else "/"
                return "%s://%s%s%s" % (parsed.scheme, host, prefix, masked_last)
            return "%s://%s" % (parsed.scheme, host)
        except Exception:
            return _mask_token_str(s)
    return _mask_token_str(s)


def migrate_notify_config(cfg: dict) -> dict:
    """将旧版 cfg['wecom'] 平滑迁移为统一 cfg['notify'] 结构。"""
    notify = cfg.get("notify")
    if isinstance(notify, dict) and notify.get("channel") in SUPPORTED_CHANNELS:
        return {
            "channel": notify.get("channel") or "wecom",
            "enabled": bool(notify.get("enabled")),
            "only_on_error": bool(notify.get("only_on_error")),
            "target": str(notify.get("target") or "").strip(),
            "dingtalk_secret": str(notify.get("dingtalk_secret") or "").strip(),
        }
    legacy = cfg.get("wecom") if isinstance(cfg.get("wecom"), dict) else {}
    return {
        "channel": "wecom",
        "enabled": bool(legacy.get("enabled")),
        "only_on_error": False,
        "target": str(legacy.get("webhook") or "").strip(),
        "dingtalk_secret": "",
    }


def sanitize_notify_for_ui(notify_cfg: dict) -> dict:
    """生成可供 GET /api/state 返回的脱敏推送配置。"""
    n = notify_cfg if isinstance(notify_cfg, dict) else {}
    ch = str(n.get("channel") or "wecom").strip().lower()
    if ch not in SUPPORTED_CHANNELS:
        ch = "wecom"
    target = str(n.get("target") or "").strip()
    secret = str(n.get("dingtalk_secret") or "").strip()
    return {
        "channel": ch,
        "enabled": bool(n.get("enabled")),
        "only_on_error": bool(n.get("only_on_error")),
        "target_configured": bool(target),
        "target_masked": mask_secret(target),
        "dingtalk_secret_configured": bool(secret),
    }


def merge_notify_config(current: dict, patch: dict) -> dict:
    """按三态语义合并推送配置（空串/未传保留原值，clear_*=True 才清空）。"""
    base = {
        "channel": str((current or {}).get("channel") or "wecom").strip().lower(),
        "enabled": bool((current or {}).get("enabled")),
        "only_on_error": bool((current or {}).get("only_on_error")),
        "target": str((current or {}).get("target") or "").strip(),
        "dingtalk_secret": str((current or {}).get("dingtalk_secret") or "").strip(),
    }
    if base["channel"] not in SUPPORTED_CHANNELS:
        base["channel"] = "wecom"
    if not isinstance(patch, dict):
        return base

    if "channel" in patch:
        new_ch = str(patch.get("channel") or "").strip().lower()
        if new_ch in SUPPORTED_CHANNELS:
            if new_ch != base["channel"] and not patch.get("target") and not patch.get("clear_target"):
                # 切换渠道且未提供新目标时清空旧渠道目标，避免把旧平台 URL 发到新平台
                base["target"] = ""
            base["channel"] = new_ch
    if "enabled" in patch:
        base["enabled"] = bool(patch.get("enabled"))
    if "only_on_error" in patch:
        base["only_on_error"] = bool(patch.get("only_on_error"))

    if patch.get("clear_target") is True:
        base["target"] = ""
    elif "target" in patch:
        new_target = str(patch.get("target") or "").strip()
        if new_target:
            base["target"] = new_target
    elif "webhook" in patch:
        # 兼容旧版 wecom.webhook 字段
        new_wh = str(patch.get("webhook") or "").strip()
        if new_wh:
            base["target"] = new_wh

    if patch.get("clear_dingtalk_secret") is True:
        base["dingtalk_secret"] = ""
    elif "dingtalk_secret" in patch:
        new_sec = str(patch.get("dingtalk_secret") or "").strip()
        if new_sec:
            base["dingtalk_secret"] = new_sec

    return base


def build_dingtalk_signed_url(base_url: str, secret: str, timestamp_ms: int = None) -> str:
    """为钉钉 Webhook URL 计算并附加 HMAC-SHA256 timestamp 与 sign 查询参数。"""
    sec = str(secret or "").strip()
    if not sec:
        return base_url
    ts = str(int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms))
    string_to_sign = "%s\n%s" % (ts, sec)
    digest = hmac.new(
        sec.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(digest).decode("ascii"))
    sep = "&" if "?" in base_url else "?"
    return "%s%stimestamp=%s&sign=%s" % (base_url, sep, ts, sign)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    suffix = "…（已截断）"
    budget = max(0, max_bytes - len(suffix.encode("utf-8")))
    cut = raw[:budget].decode("utf-8", errors="ignore")
    return cut + suffix


def _https_post_json(url: str, payload: dict, timeout: int = 10) -> tuple:
    """执行受 SSRF 与 DNS Rebinding 保护的 HTTPS POST JSON 请求，返回 (http_status, parsed_json_or_dict, err_msg)。"""
    res, err = _parse_https_url(url)
    if err:
        return 0, {}, err
    _, host, port = res
    ok_ip, pinned_ips, ip_err = _resolve_validated_public_ips(host, port or 443)
    if not ok_ip:
        return 0, {}, ip_err

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "wpssign-notifier/1.2.0",
        },
        method="POST",
    )
    opener = _build_https_opener(pinned_ips=pinned_ips)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode() or 200
            raw = resp.read(_MAX_RESP_BYTES).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(_MAX_RESP_BYTES).decode("utf-8", errors="replace")
        except Exception:
            raw = ""
        if 300 <= e.code < 400:
            return e.code, {}, "推送接口返回重定向（HTTP %d），已安全拦截" % e.code
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            data = {"raw": raw[:200]}
        return e.code, data, "HTTP %d: %s" % (e.code, e.reason or raw[:120])
    except Exception as e:
        return 0, {}, "网络请求失败：%s" % e

    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return status, {}, "推送平台返回非 JSON 响应（HTTP %d）：%s" % (status, raw[:120])
    if not isinstance(data, dict):
        return status, {}, "推送平台返回异常数据结构"
    return status, data, ""


def send_notification(notify_cfg: dict, title: str, content: str, timeout: int = 10) -> tuple:
    """按配置向目标渠道发送推送消息。

    Args:
        notify_cfg: 包含 channel / target / dingtalk_secret 的字典（兼容 legacy webhook）
        title: 通知标题
        content: 通知正文
        timeout: HTTP 超时秒数

    Returns:
        (ok: bool, msg: str)
    """
    cfg = notify_cfg if isinstance(notify_cfg, dict) else {}
    ch = str(cfg.get("channel") or "wecom").strip().lower()
    raw_target = str(cfg.get("target") or cfg.get("webhook") or "").strip()
    secret = str(cfg.get("dingtalk_secret") or "").strip()

    ok, normalized = validate_notify_target(ch, raw_target, resolve_dns=True)
    if not ok:
        return False, normalized

    title_str = str(title or "").strip()
    content_str = str(content or "").strip()
    combined = ("%s\n%s" % (title_str, content_str)).strip() if title_str else content_str

    if ch == "wecom":
        payload = {"msgtype": "text", "text": {"content": _truncate_utf8(combined, 2000)}}
        status, data, err = _https_post_json(normalized, payload, timeout=timeout)
        if status == 0 or (300 <= status < 400):
            return False, err
        if status == 200 and data.get("errcode") == 0:
            return True, "企业微信推送成功"
        return False, "企业微信推送失败：%s" % (
            data.get("errmsg") or err or ("errcode=%s" % data.get("errcode"))
        )

    if ch == "feishu":
        payload = {"msgtype": "text", "content": {"text": _truncate_utf8(combined, 4000)}}
        status, data, err = _https_post_json(normalized, payload, timeout=timeout)
        if status == 0 or (300 <= status < 400):
            return False, err
        if status == 200 and (data.get("code") == 0 or data.get("StatusCode") == 0):
            return True, "飞书推送成功"
        return False, "飞书推送失败：%s" % (
            data.get("msg") or data.get("StatusMessage") or err or ("code=%s" % data.get("code"))
        )

    if ch == "dingtalk":
        url = build_dingtalk_signed_url(normalized, secret) if secret else normalized
        payload = {"msgtype": "text", "text": {"content": _truncate_utf8(combined, 4000)}}
        status, data, err = _https_post_json(url, payload, timeout=timeout)
        if status == 0 or (300 <= status < 400):
            return False, err
        if status == 200 and data.get("errcode") == 0:
            return True, "钉钉推送成功"
        return False, "钉钉推送失败：%s" % (
            data.get("errmsg") or err or ("errcode=%s" % data.get("errcode"))
        )

    if ch == "bark":
        payload = {
            "title": title_str or "WPS 签到助手（第三方）",
            "body": _truncate_utf8(content_str or title_str, 3500),
        }
        status, data, err = _https_post_json(normalized, payload, timeout=timeout)
        if status == 0 or (300 <= status < 400):
            return False, err
        if status == 200 and data.get("code") == 200:
            return True, "Bark 推送成功"
        return False, "Bark 推送失败：%s" % (
            data.get("message") or err or ("code=%s" % data.get("code"))
        )

    if ch == "pushplus":
        payload = {
            "token": normalized,
            "title": title_str or "WPS 签到助手（第三方）",
            "content": _truncate_utf8(content_str or title_str, 4000),
            "template": "txt",
        }
        status, data, err = _https_post_json(PUSHPLUS_ENDPOINT, payload, timeout=timeout)
        if status == 0 or (300 <= status < 400):
            return False, err
        if status == 200 and data.get("code") == 200:
            return True, "PushPlus 推送成功"
        return False, "PushPlus 推送失败：%s" % (
            data.get("msg") or err or ("code=%s" % data.get("code"))
        )

    return False, "不支持的推送渠道：%s" % ch
