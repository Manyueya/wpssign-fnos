#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WPS 官方原生扫码登录、Cookie 规范化补全与会话刷新模块（纯 Python 3 标准库）。

核心能力：
  1. QrLoginManager：双通道原生扫码登录（手机 WPS App 扫码 / 微信小程序扫码），
     直连 qr.wps.cn 与 account.wps.cn，不依赖浏览器自动化或第三方中转。
  2. get_qr_image(sid)：仅按服务端会话 sid 代理拉取官方白名单域二维码图片，
     修正上游错误 Content-Type，限制 <=512KB 并校验真实图片魔数，杜绝 SSRF。
  3. normalize_and_extract_cookie：支持 Copy as cURL（bash/cmd/跨行/-b/-H）、
     请求头 Cookie、JSON 字典/数组、DevTools 表格与纯键值；自动补全 uid 与本地
     Double-Submit act_csrf_token。
  4. fetch_account_info：调用官方 /p/auth/check（降级 /api/v3/islogin）获取 uid/昵称。
  5. try_refresh_cookie：调用官方 /passport/secure/api/grant_token(refresh_token)
     尝试无感刷新会话 Cookie，失败平滑降级。

安全约束：
  - 不收集明文密码，不绕过验证码或风控；遇到风控统一返回 risk_blocked 提示。
  - 日志严禁输出完整 wps_sid / Cookie / authcode / ssid / code_verifier。
"""

import base64
import hashlib
import http.cookiejar
from http.cookies import SimpleCookie
import json
import logging
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("wpssign.auth")

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0"
)

ACCOUNT_BASE = "https://account.wps.cn"
QR_BASE = "https://qr.wps.cn"
WECHAT_MP_APPID = "wx5b97b0686831c076"  # 金山文档 / WPS 官方小程序 AppID

VALID_CHANNELS = ("wps_app", "wechat_mp")
ALLOWED_QR_IMAGE_HOSTS = frozenset({
    "qr.wps.cn",
    "account.wps.cn",
    "qrcode.qwps.cn",
})

SESSION_TTL = 180          # 扫码会话有效期（秒）
MAX_SESSIONS = 10          # 最大同时活跃扫码会话数
MAX_QR_IMAGE_BYTES = 512 * 1024  # 二维码图片最大 512KB
POLL_REQUEST_TIMEOUT = 25  # 上游长轮询单次超时（秒）
CHOOSE_GRACE_SECONDS = 90  # 多账号选择时的额外宽限时间（秒）

# 常见风控 / 二次验证 / 设备限制错误标识
_RISK_KEYWORDS = (
    "risk",
    "captcha",
    "safe_verify",
    "safeverify",
    "needverify",
    "verify",
    "devicelimit",
    "ipaddrnotallow",
    "ratelimit",
    "toomanyrequests",
    "suspend",
    "need_bind",
    "needbind",
    "needsetpassword",
    "platformlimit",
    "companylimit",
)

# 合法 Cookie 键名（RFC 6265 token 简化白名单）
_COOKIE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# 关键字段输出排序优先级
_PRIORITY_COOKIE_KEYS = ("uid", "wps_sid", "act_csrf_token")

_SSL_CTX = ssl.create_default_context()


# ------------------------------------------------------------------ HTTP 工具

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止自动跟随 HTTP 重定向，防止重定向绕过域名白名单或泄漏 Cookie。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(cookie_jar: Optional[http.cookiejar.CookieJar] = None):
    handlers: List[Any] = [
        urllib.request.HTTPSHandler(context=_SSL_CTX),
        _NoRedirectHandler(),
    ]
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    return urllib.request.build_opener(*handlers)


def _parse_set_cookie_headers(header_lines: List[str]) -> Dict[str, str]:
    """解析多个 Set-Cookie 响应头，过滤空值与删除标记。"""
    result: Dict[str, str] = {}
    for line in header_lines or []:
        sc = SimpleCookie()
        try:
            sc.load(line)
        except Exception:
            # 兜底解析首段 k=v
            first = line.split(";", 1)[0].strip()
            if "=" in first:
                k, v = first.split("=", 1)
                k, v = k.strip(), v.strip()
                if _COOKIE_KEY_RE.match(k) and v and v.lower() != "deleted":
                    result[k] = v
            continue
        for name, morsel in sc.items():
            val = (morsel.value or "").strip()
            max_age = str(morsel.get("max-age") or "").strip()
            if max_age == "0" or not val or val.lower() == "deleted":
                continue
            if _COOKIE_KEY_RE.match(name):
                result[name] = val
    return result


def _jar_to_dict(jar: Optional[http.cookiejar.CookieJar]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if jar is None:
        return out
    for c in jar:
        if c.name and c.value and _COOKIE_KEY_RE.match(c.name):
            out[c.name] = c.value
    return out


def _http_request(
    method: str,
    url: str,
    *,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    form_body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    cookie_jar: Optional[http.cookiejar.CookieJar] = None,
    timeout: float = 15.0,
) -> Tuple[int, str, Dict[str, str], Dict[str, str]]:
    """执行标准库 HTTP 请求。

    返回 (status_code, body_text, set_cookies_dict, response_headers_lower)。
    网络/超时异常直接抛出，由调用方区分长轮询超时与普通错误。
    """
    if params:
        sep = "&" if "?" in url else "?"
        url = url + sep + urllib.parse.urlencode(params)

    req_headers: Dict[str, str] = {
        "User-Agent": UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }
    data: Optional[bytes] = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        req_headers["Content-Type"] = "application/json; charset=utf-8"
    elif form_body is not None:
        data = urllib.parse.urlencode(form_body).encode("utf-8")
        req_headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"

    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    opener = _build_opener(cookie_jar)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            sc_lines = resp.headers.get_all("Set-Cookie") or []
            set_cookies = _parse_set_cookie_headers(sc_lines)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, raw, set_cookies, resp_headers
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        sc_lines = e.headers.get_all("Set-Cookie") if e.headers else []
        set_cookies = _parse_set_cookie_headers(sc_lines or [])
        resp_headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, raw, set_cookies, resp_headers


def _parse_jsonp(text: str) -> Dict[str, Any]:
    """解析 JSON 或 JSONP（如 cb({...}); ）响应。"""
    s = (text or "").strip()
    if not s:
        return {}
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    # JSONP: funcName({...}) 或 try{funcName({...})}catch...
    m = re.search(r"\((\{.*\})\)\s*;?\s*$", s, re.S)
    if not m:
        start = s.find("{")
        end = s.rfind("}")
        if start != -1 and end > start:
            candidate = s[start:end + 1]
        else:
            return {}
    else:
        candidate = m.group(1)
    try:
        obj = json.loads(candidate)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _parse_json_safe(text: str) -> Dict[str, Any]:
    try:
        obj = json.loads(text or "")
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 10:
        return "***"
    return f"{val[:4]}...{val[-4:]}"


def _is_risk_code(code_or_msg: Any) -> bool:
    s = str(code_or_msg or "").lower()
    if not s:
        return False
    return any(k in s for k in _RISK_KEYWORDS)


def _validate_qr_image_url(url: str) -> Tuple[bool, str]:
    """严格校验二维码图片 URL：仅允许官方白名单域名的 HTTPS 地址。"""
    if not url or not isinstance(url, str):
        return False, "二维码地址为空"
    u = url.strip()
    if len(u) > 2048 or any(ch in u for ch in ("\r", "\n", "\x00")):
        return False, "二维码地址格式异常"
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme.lower() != "https":
        return False, "仅允许 HTTPS 官方二维码地址"
    if parsed.username or parsed.password:
        return False, "二维码地址不允许包含认证信息"
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_QR_IMAGE_HOSTS:
        return False, f"拒绝访问非官方白名单域名: {host or 'unknown'}"
    if parsed.port is not None and parsed.port != 443:
        return False, "二维码地址端口不合法"
    return True, u


def _detect_image_content_type(data: bytes) -> Optional[str]:
    """基于文件头魔数检测真实图片类型，不信任上游 Content-Type。"""
    if not data or len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return None


def _fetch_qr_image_bytes(url: str, timeout: float = 12.0) -> Tuple[bytes, str]:
    """按白名单拉取官方二维码图片，校验体积 <=512KB 及真实图片魔数。"""
    current_url = url
    for _ in range(2):  # 最多允许 1 次同白名单 HTTPS 重定向
        ok, clean_or_err = _validate_qr_image_url(current_url)
        if not ok:
            raise ValueError(clean_or_err)
        req = urllib.request.Request(
            clean_or_err,
            headers={
                "User-Agent": UA,
                "Referer": ACCOUNT_BASE + "/",
                "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
            },
            method="GET",
        )
        opener = _build_opener(None)
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(MAX_QR_IMAGE_BYTES + 1)
                if len(data) > MAX_QR_IMAGE_BYTES:
                    raise ValueError("二维码图片超过 512KB 限制")
                ctype = _detect_image_content_type(data)
                if not ctype:
                    raise ValueError("上游返回的不是有效图片数据")
                return data, ctype
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers:
                loc = e.headers.get("Location") or ""
                if loc:
                    current_url = urllib.parse.urljoin(clean_or_err, loc)
                    continue
            raise ValueError(f"拉取二维码失败 (HTTP {e.code})")
    raise ValueError("二维码重定向次数过多")


# ------------------------------------------------------------ Cookie 解析与补全

def generate_act_csrf_token() -> str:
    """生成 32 位小写十六进制 act_csrf_token（对齐官方前端 Double-Submit Cookie）。"""
    return secrets.token_hex(16)


def format_cookie_dict(cookies: Dict[str, str]) -> str:
    """将 Cookie 字典规范化输出为标准 `k=v; k2=v2` 字符串。"""
    clean: Dict[str, str] = {}
    for k, v in (cookies or {}).items():
        ks = str(k or "").strip()
        vs = str(v or "").strip()
        if not ks or not vs or not _COOKIE_KEY_RE.match(ks):
            continue
        if any(ch in vs for ch in ("\r", "\n", "\x00")):
            continue
        clean[ks] = vs
    ordered_keys: List[str] = []
    for pk in _PRIORITY_COOKIE_KEYS:
        if pk in clean:
            ordered_keys.append(pk)
    for k in clean:
        if k not in ordered_keys:
            ordered_keys.append(k)
    return "; ".join(f"{k}={clean[k]}" for k in ordered_keys)


def merge_cookie_strings(old_cookie: str, new_cookies: Dict[str, str]) -> str:
    """将新下发的 Cookie 字典合并到旧 Cookie 串中（新值覆盖旧值）。"""
    merged = parse_cookie_dict(old_cookie)
    for k, v in (new_cookies or {}).items():
        ks = str(k or "").strip()
        vs = str(v or "").strip()
        if ks and vs and _COOKIE_KEY_RE.match(ks) and vs.lower() != "deleted":
            merged[ks] = vs
    return format_cookie_dict(merged)


def _strip_outer_quotes(s: str) -> str:
    t = s.strip()
    if len(t) >= 3 and t.startswith("$'") and t.endswith("'"):
        t = t[2:-1]
        t = t.replace("\\'", "'").replace("\\\\", "\\")
        return t.strip()
    if len(t) >= 4 and t.startswith('^"') and t.endswith('^"'):
        t = t[2:-2]
        t = t.replace('^"', '"').replace('^^', '^')
        return t.strip()
    for left, right in (('"', '"'), ("'", "'"), ("\u201c", "\u201d"), ("\u2018", "\u2019")):
        if len(t) >= 2 and t[0] == left and t[-1] == right:
            return t[1:-1].strip()
    return t


def _looks_like_curl(text: str) -> bool:
    t = (text or "").lstrip()
    if re.match(r"^curl(\.exe)?\s+", t, re.I):
        return True
    # 片段形态：多个 -H / -b / --cookie 参数
    if re.search(r"(?:^|\s)(?:-H|--header|-b|--cookie)\s+['\"$^]", t):
        # 仅单行 `-H 'cookie: ...'` 也当作 curl 风格精确提取
        return True
    return False


def _extract_cookies_from_powershell(text: str) -> Dict[str, str]:
    """从 DevTools「Copy as PowerShell」脚本中提取 System.Net.Cookie 键值对。"""
    out: Dict[str, str] = {}
    # 匹配 New-Object System.Net.Cookie("name", "value", ...) 或单引号形式
    pat = re.compile(
        r"""System\.Net\.Cookie\s*\(\s*(['"])([^'"]+)\1\s*,\s*(['"])(.*?)\3""",
        re.I | re.S,
    )
    for m in pat.finditer(text):
        k = m.group(2).strip()
        v = m.group(4).strip()
        if m.group(3) == '"':
            # PowerShell 双引号内用 `" 或 "" 转义
            v = v.replace('`"', '"').replace('""', '"')
        if _COOKIE_KEY_RE.match(k) and v:
            out[k] = v
    return out


def _extract_cookies_from_fetch(text: str) -> List[str]:
    """从 DevTools「Copy as fetch / Copy as Node.js fetch」代码中提取 headers.cookie 字符串。"""
    chunks: List[str] = []
    # 匹配 "cookie": "..." 或 'cookie': '...'
    for m in re.finditer(r"""['"]cookie['"]\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", text, re.I):
        lit = m.group(1)
        if lit.startswith('"'):
            try:
                chunks.append(json.loads(lit))
                continue
            except Exception:
                pass
        chunks.append(_strip_outer_quotes(lit))
    return chunks


def _extract_cookies_from_curl(text: str) -> List[str]:
    """从 Copy as cURL（bash / zsh / Windows cmd）文本中提取全部 Cookie 段。"""
    # 合并 bash (`\` + 换行) 与 cmd (`^` + 换行) 续行
    flat = re.sub(r"\\\r?\n", " ", text)
    flat = re.sub(r"\^\r?\n", " ", flat)
    # 清理 Windows cmd 风格 `^\"` / `^"` / `^&` / `^%` 转义（仅在出现 cmd 特征时）
    if '^"' in flat or "^%" in flat or "^\\" in flat:
        flat = flat.replace('^\\^"', '\\"').replace('\\^"', '\\"')
        flat = flat.replace('^"', '"').replace("^%", "%").replace("^&", "&").replace("^^", "^")

    chunks: List[str] = []

    # 1. 匹配 -b / --cookie 后紧跟的引号或裸值参数
    # 支持 $'...', '...', "...", 非空白串
    val_pat = r"""(?:\$'(?:\\.|[^'])*'|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|\S+)"""
    for m in re.finditer(rf"(?:^|\s)(?:-b|--cookie)(?:\s+|=)({val_pat})", flat):
        raw_arg = m.group(1)
        val = _strip_outer_quotes(raw_arg)
        if raw_arg.startswith('"') and '\\"' in val:
            val = val.replace('\\"', '"')
        # 跳过形如 `-b cookies.txt`（不含 `=`）的文件路径参数
        if "=" in val:
            chunks.append(val)

    # 2. 匹配 -H / --header 中的 cookie: ...
    for m in re.finditer(rf"(?:^|\s)(?:-H|--header)(?:\s+|=)({val_pat})", flat):
        raw_arg = m.group(1)
        hdr = _strip_outer_quotes(raw_arg)
        if raw_arg.startswith('"') and '\\"' in hdr:
            hdr = hdr.replace('\\"', '"')
        cm = re.match(r"^\s*cookie\s*[:：]\s*(.+)$", hdr, re.I | re.S)
        if cm:
            val = cm.group(1).strip()
            if "=" in val:
                chunks.append(val)

    return chunks


def _parse_kv_string(text: str) -> Dict[str, str]:
    """将标准或半规范的 Cookie 字符串解析为字典。"""
    if not text:
        return {}
    t = str(text).strip()

    # JSON 字典或 Cookie 导出数组 [{"name": "...", "value": "..."}]
    if (t.startswith("{") and t.endswith("}")) or (t.startswith("[") and t.endswith("]")):
        for candidate in (t, t.replace("'", '"')):
            try:
                obj = json.loads(candidate)
                if isinstance(obj, dict):
                    out: Dict[str, str] = {}
                    for k, v in obj.items():
                        ks = str(k).strip()
                        vs = str(v).strip()
                        if _COOKIE_KEY_RE.match(ks) and vs:
                            out[ks] = vs
                    return out
                if isinstance(obj, list):
                    out = {}
                    for item in obj:
                        if isinstance(item, dict) and item.get("name"):
                            ks = str(item["name"]).strip()
                            vs = str(item.get("value") or "").strip()
                            if _COOKIE_KEY_RE.match(ks) and vs:
                                out[ks] = vs
                    if out:
                        return out
            except Exception:
                pass

    # 统一全角符号与换行
    t = (
        t.replace("；", ";")
        .replace("＝", "=")
        .replace("：", ":")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )
    t = _strip_outer_quotes(t)

    # 去掉开头的 `Cookie:` / `cookie:` 前缀
    t = re.sub(r"^\s*cookie\s*:\s*", "", t, flags=re.I)

    # 兼容 DevTools Application -> Cookies 表格复制：`名称\t值\t域\t路径...`
    if "\t" in t:
        rows = []
        for line in t.split("\n"):
            line = line.rstrip()
            if not line.strip():
                continue
            cols = line.split("\t")
            if len(cols) >= 2 and "=" not in cols[0]:
                rows.append(f"{cols[0].strip()}={cols[1].strip()}")
            else:
                rows.append(line)
        t = "; ".join(rows)

    t = t.replace("\t", ";").replace("\n", ";")

    out: Dict[str, str] = {}
    for seg in t.split(";"):
        seg = seg.strip()
        if not seg or "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        k = _strip_outer_quotes(k.strip())
        v = _strip_outer_quotes(v.strip())
        if not k or not v:
            continue
        if not _COOKIE_KEY_RE.match(k):
            continue
        out[k] = v
    return out


def parse_cookie_dict(raw_text: str) -> Dict[str, str]:
    """容错解析各种形态的 Cookie 文本（含 Copy as cURL / PowerShell / fetch）为字典。"""
    if not raw_text:
        return {}
    text = str(raw_text).strip()
    if "System.Net.Cookie" in text:
        pwsh_ck = _extract_cookies_from_powershell(text)
        if pwsh_ck:
            return pwsh_ck
    if _looks_like_curl(text):
        chunks = _extract_cookies_from_curl(text)
        merged: Dict[str, str] = {}
        for ch in chunks:
            merged.update(_parse_kv_string(ch))
        return merged
    if re.search(r"^\s*(?:await\s+)?fetch\s*\(", text, re.I) or (
        '"headers"' in text and re.search(r"""['"]cookie['"]\s*:""", text, re.I)
    ):
        f_chunks = _extract_cookies_from_fetch(text)
        if f_chunks:
            merged_f: Dict[str, str] = {}
            for ch in f_chunks:
                merged_f.update(_parse_kv_string(ch))
            if merged_f:
                return merged_f
    return _parse_kv_string(text)


def _extract_uid_and_nickname(payload: Dict[str, Any]) -> Tuple[str, str]:
    """从 account.wps.cn 返回体中提取 uid 与 nickname。"""
    if not isinstance(payload, dict):
        return "", ""
    sources = [payload]
    if isinstance(payload.get("data"), dict):
        sources.append(payload["data"])
    if isinstance(payload.get("user"), dict):
        sources.append(payload["user"])

    uid = ""
    nickname = ""
    for src in sources:
        if not uid:
            for k in ("userid", "uid", "user_id", "id"):
                val = src.get(k)
                if val is not None and str(val).strip().isdigit():
                    uid = str(val).strip()
                    break
        if not nickname:
            for k in ("nickname", "nick_name", "user_name", "username", "name"):
                val = src.get(k)
                if isinstance(val, str) and val.strip():
                    nickname = val.strip()
                    break
    return uid, nickname


def fetch_account_info(cookie_str: str, timeout: float = 12.0) -> Tuple[bool, Dict[str, Any], str]:
    """调用官方 /p/auth/check（降级 /api/v3/islogin）验证登录态并提取 uid 与昵称。

    返回 (ok: bool, info_dict: dict, reason: str)。
    info_dict 成功时含 {"uid", "nickname", "set_cookies"}。
    """
    ck = parse_cookie_dict(cookie_str)
    if not ck.get("wps_sid"):
        return False, {}, "Cookie 缺少 wps_sid"
    clean_cookie = format_cookie_dict(ck)

    base_headers = {
        "Cookie": clean_cookie,
        "Origin": ACCOUNT_BASE,
        "Referer": ACCOUNT_BASE + "/",
        "X-Requested-With": "XMLHttpRequest",
    }

    # 主接口：POST https://account.wps.cn/p/auth/check
    try:
        st, raw, set_cookies, _ = _http_request(
            "POST",
            ACCOUNT_BASE + "/p/auth/check",
            json_body={},
            headers=base_headers,
            timeout=timeout,
        )
        data = _parse_json_safe(raw)
        if st == 200 and data.get("result") == "ok":
            uid, nickname = _extract_uid_and_nickname(data)
            if uid:
                return True, {
                    "uid": uid,
                    "nickname": nickname,
                    "set_cookies": set_cookies,
                }, ""
        res_code = str(data.get("result") or "")
        if st in (401, 403) or res_code in ("userNotLogin", "InvalidSessionId", "TokenExpired", "SessionIDNotExist"):
            return False, {}, f"登录态无效或已过期（{res_code or f'HTTP {st}'}）"
    except Exception as e:
        logger.debug("p/auth/check 请求异常，尝试降级 islogin: %s", e)

    # 降级只读接口：GET https://account.wps.cn/api/v3/islogin
    try:
        st2, raw2, set_cookies2, _ = _http_request(
            "GET",
            ACCOUNT_BASE + "/api/v3/islogin",
            headers=base_headers,
            timeout=timeout,
        )
        data2 = _parse_json_safe(raw2)
        if st2 == 200 and data2.get("result") == "ok":
            uid, nickname = _extract_uid_and_nickname(data2)
            if uid:
                return True, {
                    "uid": uid,
                    "nickname": nickname,
                    "set_cookies": set_cookies2,
                }, ""
        res_code2 = str(data2.get("result") or data2.get("msg") or f"HTTP {st2}")
        return False, {}, f"获取账号信息失败（{res_code2}）"
    except Exception as e:
        return False, {}, f"请求账号校验接口失败：{e}"


def normalize_and_extract_cookie(
    raw_text: str,
    auto_enrich: bool = True,
) -> Tuple[bool, Any]:
    """解析并补全手动粘贴的 Cookie 或 Copy as cURL。

    返回:
      - 成功: (True, {"uid", "cookie", "nickname", "wps_sid", "act_csrf_token"})
      - 失败: (False, "可读中文错误原因")
    """
    text = str(raw_text or "").strip()
    if not text:
        return False, "请粘贴 Cookie 或浏览器「复制为 cURL」内容"

    is_curl = _looks_like_curl(text)
    ck = parse_cookie_dict(text)
    if not ck:
        if is_curl:
            return False, "检测到 cURL 命令，但未找到 Cookie（-b 或 -H 'cookie: ...'），请确认已登录 WPS 后再复制"
        return False, "未能识别出有效 Cookie 字段，请确认粘贴的是完整 Cookie 或 Copy as cURL 内容"

    wps_sid = (ck.get("wps_sid") or "").strip()
    if not wps_sid:
        found = ", ".join(sorted(ck.keys())[:8])
        return (
            False,
            f"Cookie 缺少关键登录字段 wps_sid（当前仅识别到 {len(ck)} 个字段：{found}）。"
            f"提示：wps_sid 受 HttpOnly 保护，无法通过控制台 document.cookie 读取，请使用「复制为 cURL」或从 Network 请求头复制",
        )

    uid = (ck.get("uid") or ck.get("userid") or "").strip()
    nickname = ""

    if uid and not uid.isdigit():
        if auto_enrich:
            uid = ""  # 尝试联网以真实 uid 纠正
        else:
            return False, "Cookie 中的 uid 格式无效，应为纯数字"

    if not uid:
        if not auto_enrich:
            return False, "Cookie 缺少 uid 字段"
        ok_info, info, reason = fetch_account_info(format_cookie_dict(ck))
        if not ok_info or not info.get("uid"):
            return False, f"Cookie 缺少 uid，且自动补全失败：{reason or '请检查 wps_sid 是否有效'}"
        uid = str(info["uid"]).strip()
        nickname = str(info.get("nickname") or "").strip()
        if info.get("set_cookies"):
            for k, v in info["set_cookies"].items():
                if k and v:
                    ck[k] = v
    elif auto_enrich and not nickname:
        # Cookie 已自带 uid 时，尽力通过官方账号接口补齐昵称（超时或失败不阻断导入）
        ok_info, info, _ = fetch_account_info(format_cookie_dict(ck), timeout=6.0)
        if ok_info and (not info.get("uid") or str(info["uid"]).strip() == uid):
            nickname = str(info.get("nickname") or "").strip()
            if info.get("set_cookies"):
                for k, v in info["set_cookies"].items():
                    if k and v:
                        ck[k] = v

    if not uid.isdigit():
        return False, "解析到的 uid 格式无效，应为纯数字"

    ck["uid"] = uid
    csrf = (ck.get("act_csrf_token") or "").strip()
    if not csrf:
        csrf = generate_act_csrf_token()
        ck["act_csrf_token"] = csrf

    normalized = format_cookie_dict(ck)
    return True, {
        "uid": uid,
        "cookie": normalized,
        "nickname": nickname,
        "wps_sid": wps_sid,
        "act_csrf_token": csrf,
    }


def try_refresh_cookie(
    cookie_str: str,
    timeout: float = 12.0,
) -> Tuple[bool, Optional[str], str]:
    """尝试调用官方 /passport/secure/api/grant_token(refresh_token) 无感续期 Cookie。

    返回 (refreshed: bool, merged_cookie: Optional[str], reason: str)。
    任何异常或不支持情形均安全降级返回 (False, None, reason)，绝不抛异常。
    """
    ck = parse_cookie_dict(cookie_str)
    if not ck.get("wps_sid"):
        return False, None, "Cookie 缺少 wps_sid，无法刷新"

    jar = http.cookiejar.CookieJar()
    clean_cookie = format_cookie_dict(ck)
    try:
        st, raw, set_cookies, _ = _http_request(
            "POST",
            ACCOUNT_BASE + "/passport/secure/api/grant_token",
            json_body={"grant_type": "refresh_token"},
            headers={
                "Cookie": clean_cookie,
                "Origin": ACCOUNT_BASE,
                "Referer": ACCOUNT_BASE + "/",
                "X-Requested-With": "XMLHttpRequest",
            },
            cookie_jar=jar,
            timeout=timeout,
        )
    except Exception as e:
        return False, None, f"自动续期网络异常：{e}"

    data = _parse_json_safe(raw)
    combined_new = _jar_to_dict(jar)
    combined_new.update(set_cookies)

    res_code = str(data.get("result") or "")
    if st in (401, 403) or res_code in (
        "TokenExpired",
        "TokenInvalid",
        "InvalidSessionId",
        "InvalidPublicKey",
        "InvalidSignature",
        "userNotLogin",
        "UNAUTHORIZED",
    ):
        return False, None, f"官方续期未通过（{res_code or f'HTTP {st}'}），请重新扫码"

    if 200 <= st < 300 and combined_new:
        merged = merge_cookie_strings(clean_cookie, combined_new)
        merged_dict = parse_cookie_dict(merged)
        if not merged_dict.get("wps_sid"):
            return False, None, "续期响应未保留有效 wps_sid"
        # 只要下发了新的 wps_sid 或关联刷新凭证（如 _ku/exp/nexp/wps_sid_kso）即视为成功续期
        changed = any(merged_dict.get(k) != ck.get(k) for k in combined_new)
        if changed or res_code == "ok":
            return True, merged, "已通过官方接口自动刷新会话 Cookie"
        return False, None, "会话 Cookie 无变化"

    if 200 <= st < 300 and res_code == "ok":
        return False, None, "官方接口未下发新的 Set-Cookie"

    detail = data.get("msg") or res_code or f"HTTP {st}"
    return False, None, f"自动续期失败（{detail}），请重新扫码"


# ------------------------------------------------------------ 原生双通道扫码登录

class QrLoginManager:
    """WPS 官方原生双通道扫码登录会话管理器（线程安全，纯标准库）。

    通道：
      - "wps_app"   ：手机 WPS App 扫码（PKCE + qr.wps.cn 长轮询 + grant_token / exchange/login）
      - "wechat_mp" ：微信小程序扫码（account.wps.cn 小程序码 + channel/wait + login/users + secure/api/login）
    """

    def __init__(
        self,
        *,
        ttl: int = SESSION_TTL,
        max_sessions: int = MAX_SESSIONS,
        poll_timeout: float = POLL_REQUEST_TIMEOUT,
        on_login_success: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        self.ttl = max(30, int(ttl))
        self.max_sessions = max(1, int(max_sessions))
        self.poll_timeout = max(2.0, float(poll_timeout))
        self._on_login_success = on_login_success
        self._lock = threading.RLock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._shutdown_event = threading.Event()

    # ------------------------------------------------------------ 公开接口

    def start_session(
        self,
        channel: str = "wps_app",
        account_id: str = "",
        label: str = "",
    ) -> Dict[str, Any]:
        """创建新的扫码登录会话并启动后台长轮询线程。"""
        if self._shutdown_event.is_set():
            return {"ok": False, "msg": "服务正在关闭，无法发起新的扫码会话"}

        ch = (channel or "wps_app").strip().lower()
        if ch not in VALID_CHANNELS:
            return {"ok": False, "msg": f"不支持的扫码通道：{ch}（仅支持 wps_app / wechat_mp）"}

        with self._lock:
            self._prune_expired_locked()
            if len(self._sessions) >= self.max_sessions:
                self._prune_expired_locked(force_expired=True)
            if len(self._sessions) >= self.max_sessions:
                return {
                    "ok": False,
                    "msg": f"当前活跃扫码会话已达上限（{self.max_sessions}），请稍后重试或关闭旧弹窗",
                }

        try:
            if ch == "wps_app":
                init_info = self._init_wps_app_qr()
            else:
                init_info = self._init_wechat_mp_qr()
        except Exception as e:
            logger.warning("发起扫码会话失败 channel=%s: %s", ch, e)
            return {"ok": False, "msg": f"获取官方二维码失败：{e}"}

        qr_url = init_info["qr_image_url"]
        ok_url, err_or_url = _validate_qr_image_url(qr_url)
        if not ok_url:
            return {"ok": False, "msg": f"官方二维码地址校验失败：{err_or_url}"}

        sid = secrets.token_urlsafe(18)
        now = time.time()
        cancel_ev = threading.Event()
        session: Dict[str, Any] = {
            "sid": sid,
            "channel": ch,
            "account_id": (account_id or "").strip(),
            "label": (label or "").strip(),
            "created_at": now,
            "expires_at": now + self.ttl,
            "state": "pending",
            "msg": "请使用手机 WPS 扫描二维码" if ch == "wps_app" else "请使用微信扫描小程序码",
            "nickname": "",
            "candidates": [],
            "account": None,
            "auth_result": None,
            "qr_image_url": err_or_url,
            "qr_image_cache": None,  # (bytes, content_type)
            "cancel_event": cancel_ev,
            "cookie_jar": http.cookiejar.CookieJar(),
            # 通道私有状态
            "loginid": init_info.get("loginid", ""),
            "code_verifier": init_info.get("code_verifier", ""),
            "channel_id": init_info.get("channel_id", ""),
            "ssid": "",
        }

        with self._lock:
            self._prune_expired_locked()
            if len(self._sessions) >= self.max_sessions:
                self._prune_expired_locked(force_expired=True)
            if len(self._sessions) >= self.max_sessions:
                return {"ok": False, "msg": "当前活跃扫码会话已达上限，请稍后重试"}
            self._sessions[sid] = session

        target = self._poll_wps_app_loop if ch == "wps_app" else self._poll_wechat_mp_loop
        t = threading.Thread(target=target, args=(sid,), name=f"wps-qr-{ch}-{sid[:6]}", daemon=True)
        session["thread"] = t
        t.start()

        return {
            "ok": True,
            "sid": sid,
            "channel": ch,
            "qr_image_url": f"/api/login/qr/image?sid={urllib.parse.quote(sid)}",
            "expires_in": self.ttl,
        }

    def get_qr_image(self, sid: str) -> Tuple[Optional[bytes], Optional[str], str]:
        """仅按 sid 代理获取二维码图片字节，返回 (bytes|None, content_type|None, err_msg)。"""
        if not sid:
            return None, None, "缺少会话标识 sid"
        with self._lock:
            self._prune_expired_locked()
            sess = self._sessions.get(sid)
            if not sess:
                return None, None, "扫码会话不存在或已过期"
            if sess.get("qr_image_cache"):
                data, ctype = sess["qr_image_cache"]
                return data, ctype, ""
            qr_url = sess.get("qr_image_url") or ""

        try:
            data, ctype = _fetch_qr_image_bytes(qr_url)
        except Exception as e:
            return None, None, str(e)

        with self._lock:
            sess2 = self._sessions.get(sid)
            if sess2 is not None:
                sess2["qr_image_cache"] = (data, ctype)
        return data, ctype, ""

    def poll_session(
        self,
        sid: str,
        *,
        consume: bool = True,
        include_secret: bool = False,
    ) -> Dict[str, Any]:
        """查询扫码状态；终态（success/expired/risk_blocked/error）在 consume=True 时消费即删。"""
        if not sid:
            return {"ok": False, "state": "error", "msg": "缺少 sid"}

        with self._lock:
            sess = self._sessions.get(sid)
            if not sess:
                return {
                    "ok": True,
                    "state": "expired",
                    "msg": "二维码会话不存在或已过期，请点击刷新",
                    "nickname": "",
                    "candidates": [],
                    "account": None,
                }
            if time.time() > sess["expires_at"] and sess["state"] in ("pending", "scanned", "choose_account"):
                sess["state"] = "expired"
                sess["msg"] = "二维码已过期，请点击刷新"
                sess["cancel_event"].set()

            state = sess["state"]
            public_state = "scanned" if state == "selecting" else state
            resp: Dict[str, Any] = {
                "ok": True,
                "state": public_state,
                "msg": sess.get("msg") or "",
                "nickname": sess.get("nickname") or "",
                "candidates": list(sess.get("candidates") or []),
                "account": sess.get("account"),
            }
            if include_secret and sess.get("auth_result") is not None:
                resp["_auth_result"] = dict(sess["auth_result"])

            if consume and state in ("success", "expired", "risk_blocked", "error"):
                sess["cancel_event"].set()
                self._sessions.pop(sid, None)
            return resp

    def select_account(
        self,
        sid: str,
        uid: str,
        *,
        include_secret: bool = False,
    ) -> Dict[str, Any]:
        """微信小程序多账号场景下，确认选中指定 uid 完成登录。"""
        uid_s = str(uid or "").strip()
        if not sid or not uid_s:
            return {"ok": False, "state": "error", "msg": "缺少 sid 或 uid"}

        with self._lock:
            self._prune_expired_locked()
            sess = self._sessions.get(sid)
            if not sess:
                return {"ok": False, "state": "expired", "msg": "扫码会话已过期，请重新扫码"}
            if sess.get("state") == "selecting":
                return {"ok": False, "state": "scanned", "msg": "正在确认登录，请勿重复提交"}
            if sess.get("state") != "choose_account":
                return {"ok": False, "state": sess.get("state", "error"), "msg": "当前会话不处于选号状态"}
            candidates = sess.get("candidates") or []
            matched = next((c for c in candidates if str(c.get("uid")) == uid_s), None)
            if not matched:
                return {"ok": False, "state": "error", "msg": "所选账号不在本次扫码授权列表中"}
            sess["state"] = "selecting"
            sess["msg"] = "正在完成登录，请稍候"
            ssid = sess.get("ssid") or ""
            hint_nick = matched.get("nickname") or ""

        self._exchange_wechat_ssid_login(sess, ssid, uid_s, hint_nick)
        return self.poll_session(sid, consume=True, include_secret=include_secret)

    def cancel_session(self, sid: str) -> bool:
        """取消并清理扫码会话，通知后台轮询线程尽快退出。"""
        if not sid:
            return False
        with self._lock:
            sess = self._sessions.pop(sid, None)
        if sess is None:
            return False
        sess["cancel_event"].set()
        return True

    def active_count(self) -> int:
        with self._lock:
            self._prune_expired_locked()
            return len(self._sessions)

    def shutdown(self) -> None:
        """优雅关闭：中止所有活跃轮询会话并释放内存。"""
        self._shutdown_event.set()
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for s in sessions:
            s["cancel_event"].set()

    # ------------------------------------------------------------ 内部：清理与状态更新

    def _prune_expired_locked(self, force_expired: bool = False) -> None:
        now = time.time()
        expired_sids = []
        for sid, sess in self._sessions.items():
            state = sess["state"]
            terminal = state in ("success", "expired", "risk_blocked", "error")
            if state == "selecting":
                continue
            if force_expired and not terminal and now > sess["expires_at"]:
                expired_sids.append(sid)
                continue
            # 终态或超时会话保留短暂窗口（30s）供前端轮询消费，超时自动回收
            limit = (
                min(sess["expires_at"] + 30, sess.get("terminal_at", now) + 30)
                if terminal
                else sess["expires_at"] + 30
            )
            if now > limit:
                expired_sids.append(sid)
        for sid in expired_sids:
            s = self._sessions.pop(sid, None)
            if s is not None:
                s["cancel_event"].set()

    def _set_terminal(self, sess: Dict[str, Any], state: str, msg: str) -> None:
        with self._lock:
            sess["state"] = state
            sess["msg"] = msg
            sess["terminal_at"] = time.time()
            sess["cancel_event"].set()

    def _is_stopped(self, sess: Dict[str, Any]) -> bool:
        return self._shutdown_event.is_set() or sess["cancel_event"].is_set()

    # ------------------------------------------------------------ 内部：通道 A (WPS App)

    def _init_wps_app_qr(self) -> Dict[str, str]:
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")

        st1, raw1, _, _ = _http_request(
            "GET",
            QR_BASE + "/api/v3/login_qrcode",
            params={"_jsonp": "cb", "code_challenge": code_challenge},
            headers={"Referer": ACCOUNT_BASE + "/"},
            timeout=12.0,
        )
        d1 = _parse_jsonp(raw1)
        loginid = str(d1.get("loginid") or "").strip()
        if st1 != 200 or not loginid:
            raise RuntimeError(f"初始化 WPS 二维码失败 (HTTP {st1})")

        st2, raw2, _, _ = _http_request(
            "GET",
            QR_BASE + "/api/v3/login_qrcode/url",
            params={"loginid": loginid},
            headers={"Referer": ACCOUNT_BASE + "/"},
            timeout=12.0,
        )
        d2 = _parse_json_safe(raw2)
        qr_url = str(d2.get("url") or "").strip()
        if st2 != 200 or d2.get("result") != "ok" or not qr_url:
            raise RuntimeError(f"获取 WPS 二维码图片地址失败 (HTTP {st2})")

        return {
            "loginid": loginid,
            "code_verifier": code_verifier,
            "qr_image_url": qr_url,
        }

    def _poll_wps_app_loop(self, sid: str) -> None:
        with self._lock:
            sess = self._sessions.get(sid)
        if not sess:
            return

        poll_state = "scan"
        consecutive_errors = 0

        while not self._is_stopped(sess):
            remaining = sess["expires_at"] - time.time()
            if remaining <= 0:
                self._set_terminal(sess, "expired", "二维码已过期，请点击刷新")
                return

            req_timeout = min(self.poll_timeout, max(1.0, remaining))
            try:
                st, raw, _, _ = _http_request(
                    "GET",
                    QR_BASE + "/api/v3/login_qrcode/login",
                    params={
                        "loginid": sess["loginid"],
                        "state": poll_state,
                        "_jsonp": "cb",
                    },
                    headers={"Referer": ACCOUNT_BASE + "/"},
                    timeout=req_timeout,
                )
                consecutive_errors = 0
            except (TimeoutError, OSError):
                # 长轮询正常超时或瞬时抖动：未过期则重连
                if time.time() >= sess["expires_at"]:
                    self._set_terminal(sess, "expired", "二维码已过期，请点击刷新")
                    return
                continue
            except Exception as e:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    self._set_terminal(sess, "error", f"轮询扫码状态失败：{e}")
                    return
                time.sleep(1.0)
                continue

            if self._is_stopped(sess):
                return

            if st != 200:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    self._set_terminal(sess, "error", f"扫码接口返回异常 (HTTP {st})")
                    return
                time.sleep(1.0)
                continue

            d = _parse_jsonp(raw)
            res = str(d.get("result") or "")
            if res and res != "ok":
                if res in ("QRCodeExpired", "InvalidQRLoginId"):
                    self._set_terminal(sess, "expired", "二维码已过期，请点击刷新")
                    return
                if _is_risk_code(res):
                    self._set_terminal(
                        sess,
                        "risk_blocked",
                        f"触发 WPS 安全限制（{res}），请改用「手动粘贴 cURL / Cookie」兜底",
                    )
                    return
                self._set_terminal(sess, "error", f"扫码失败（{res}），请刷新重试")
                return

            state_val = str(d.get("state") or "")
            if state_val == "pending" or not state_val:
                continue
            if state_val == "scan":
                poll_state = "confirm"
                with self._lock:
                    sess["state"] = "scanned"
                    sess["nickname"] = str(d.get("nickname") or "").strip()
                    sess["msg"] = "已扫码，请在手机 WPS 上点击确认登录"
                continue
            if state_val == "logined":
                self._exchange_wps_app_login(sess, d)
                return

        # 退出循环：若因过期（非主动取消）退出
        with self._lock:
            if sess["state"] in ("pending", "scanned") and time.time() >= sess["expires_at"]:
                sess["state"] = "expired"
                sess["msg"] = "二维码已过期，请点击刷新"
                sess["terminal_at"] = time.time()

    def _exchange_wps_app_login(self, sess: Dict[str, Any], payload: Dict[str, Any]) -> None:
        kso_code = str(payload.get("kso_authcode") or "").strip()
        auth_code = str(payload.get("authcode") or "").strip()
        jar: http.cookiejar.CookieJar = sess["cookie_jar"]
        collected: Dict[str, str] = {}
        last_err = ""

        # 分支 1：优先使用 PKCE + grant_token(slv="none")
        if kso_code:
            try:
                st, raw, set_cookies, _ = _http_request(
                    "POST",
                    ACCOUNT_BASE + "/passport/secure/api/grant_token",
                    json_body={
                        "grant_type": "authorization_code",
                        "code": kso_code,
                        "code_verifier": sess["code_verifier"],
                        "is_append": False,
                        "login_scenario": "qr",
                        "slv": "none",
                    },
                    headers={
                        "Origin": ACCOUNT_BASE,
                        "Referer": ACCOUNT_BASE + "/",
                        "X-Requested-With": "XMLHttpRequest",
                    },
                    cookie_jar=jar,
                    timeout=15.0,
                )
                d = _parse_json_safe(raw)
                collected.update(_jar_to_dict(jar))
                collected.update(set_cookies)
                res = str(d.get("result") or "")
                if _is_risk_code(res):
                    self._set_terminal(
                        sess,
                        "risk_blocked",
                        f"WPS 登录触发风控/设备限制（{res}），请改用「手动粘贴 cURL / Cookie」兜底",
                    )
                    return
                if st >= 400 or (res and res != "ok"):
                    last_err = res or d.get("msg") or f"HTTP {st}"
            except Exception as e:
                last_err = str(e)

        # 分支 2：兼容传统 authcode 换取会话
        if not collected.get("wps_sid") and auth_code:
            try:
                st2, raw2, set_cookies2, _ = _http_request(
                    "POST",
                    ACCOUNT_BASE + "/api/session/exchange/login",
                    form_body={"authcode": auth_code},
                    headers={
                        "Origin": ACCOUNT_BASE,
                        "Referer": ACCOUNT_BASE + "/",
                        "X-Requested-With": "XMLHttpRequest",
                    },
                    cookie_jar=jar,
                    timeout=15.0,
                )
                d2 = _parse_json_safe(raw2)
                collected.update(_jar_to_dict(jar))
                collected.update(set_cookies2)
                res2 = str(d2.get("result") or "")
                if _is_risk_code(res2):
                    self._set_terminal(
                        sess,
                        "risk_blocked",
                        f"WPS 登录触发风控/设备限制（{res2}），请改用「手动粘贴 cURL / Cookie」兜底",
                    )
                    return
                if st2 >= 400 or (res2 and res2 != "ok"):
                    last_err = res2 or d2.get("msg") or f"HTTP {st2}"
            except Exception as e:
                last_err = str(e)

        if not collected.get("wps_sid"):
            self._set_terminal(
                sess,
                "error",
                f"扫码已确认但未能换取 wps_sid（{last_err or '未返回有效会话 Cookie'}），请重试或改用手动粘贴",
            )
            return

        self._finalize_session_cookies(sess, collected, hint_nickname=sess.get("nickname") or "")

    # ------------------------------------------------------------ 内部：通道 B (微信小程序)

    def _init_wechat_mp_qr(self) -> Dict[str, str]:
        mp_data = json.dumps(
            {"keeponline": 1, "from": "", "qrShowAgreement": False},
            separators=(",", ":"),
        )
        st, raw, _, _ = _http_request(
            "GET",
            ACCOUNT_BASE + "/api/v3/miniprogram/code/img",
            params={
                "action": "verify",
                "mpappid": WECHAT_MP_APPID,
                "data": mp_data,
            },
            headers={"Referer": ACCOUNT_BASE + "/"},
            timeout=12.0,
        )
        d = _parse_json_safe(raw)
        cid = str(d.get("channel_id") or "").strip()
        qr_url = str(d.get("url") or "").strip()
        if st != 200 or d.get("result") != "ok" or not cid or not qr_url:
            raise RuntimeError(f"获取微信小程序码失败 (HTTP {st})")

        return {
            "channel_id": cid,
            "qr_image_url": qr_url,
        }

    def _poll_wechat_mp_loop(self, sid: str) -> None:
        with self._lock:
            sess = self._sessions.get(sid)
        if not sess:
            return

        consecutive_errors = 0
        while not self._is_stopped(sess):
            remaining = sess["expires_at"] - time.time()
            if remaining <= 0:
                self._set_terminal(sess, "expired", "小程序码已过期，请点击刷新")
                return

            req_timeout = min(self.poll_timeout, max(1.0, remaining))
            try:
                st, raw, _, _ = _http_request(
                    "GET",
                    QR_BASE + "/api/v3/channel/wait",
                    params={
                        "channel_id": sess["channel_id"],
                        "_jsonp": "cb",
                    },
                    headers={"Referer": ACCOUNT_BASE + "/"},
                    timeout=req_timeout,
                )
                consecutive_errors = 0
            except (TimeoutError, OSError):
                if time.time() >= sess["expires_at"]:
                    self._set_terminal(sess, "expired", "小程序码已过期，请点击刷新")
                    return
                continue
            except Exception as e:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    self._set_terminal(sess, "error", f"轮询微信扫码状态失败：{e}")
                    return
                time.sleep(1.0)
                continue

            if self._is_stopped(sess):
                return

            if st != 200:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    self._set_terminal(sess, "error", f"微信扫码接口异常 (HTTP {st})")
                    return
                time.sleep(1.0)
                continue

            d = _parse_jsonp(raw)
            res = str(d.get("result") or "")
            if res and res != "ok":
                if "expire" in res.lower() or "notexist" in res.lower():
                    self._set_terminal(sess, "expired", "小程序码已过期，请点击刷新")
                elif _is_risk_code(res):
                    self._set_terminal(
                        sess,
                        "risk_blocked",
                        f"触发微信扫码安全限制（{res}），请切换「手机 WPS App 扫码」或手动粘贴",
                    )
                else:
                    self._set_terminal(sess, "error", f"微信扫码失败（{res}）")
                return

            state_val = str(d.get("state") or "")
            if state_val == "pending" or not state_val:
                continue
            if state_val == "notified":
                raw_inner = d.get("data")
                if isinstance(raw_inner, str):
                    inner = _parse_json_safe(raw_inner)
                elif isinstance(raw_inner, dict):
                    inner = raw_inner
                else:
                    inner = {}

                inner_res = str(inner.get("result") or "")
                inner_data = inner.get("data") if isinstance(inner.get("data"), dict) else inner
                if inner_res and inner_res != "ok":
                    if _is_risk_code(inner_res):
                        self._set_terminal(
                            sess,
                            "risk_blocked",
                            f"微信授权触发风控（{inner_res}），请切换 WPS App 扫码或手动粘贴",
                        )
                    else:
                        self._set_terminal(sess, "error", f"微信扫码授权失败（{inner_res}）")
                    return

                status = str(inner_data.get("status") or "")
                if status == "scan":
                    with self._lock:
                        sess["state"] = "scanned"
                        sess["msg"] = "已扫码，请在微信小程序中点击确认授权"
                    continue
                if status in ("finish", "confirm"):
                    ssid = str(inner_data.get("ssid") or "").strip()
                    if not ssid:
                        self._set_terminal(sess, "error", "微信授权未返回有效 ssid，请重试")
                        return
                    self._resolve_wechat_ssid(sess, ssid)
                    return

        with self._lock:
            if sess["state"] in ("pending", "scanned") and time.time() >= sess["expires_at"]:
                sess["state"] = "expired"
                sess["msg"] = "小程序码已过期，请点击刷新"
                sess["terminal_at"] = time.time()

    def _resolve_wechat_ssid(self, sess: Dict[str, Any], ssid: str) -> None:
        """通过 ssid 查询关联 WPS 账号；单账号直接登录，多账号进入 choose_account。"""
        jar: http.cookiejar.CookieJar = sess["cookie_jar"]
        try:
            st, raw, _, _ = _http_request(
                "GET",
                ACCOUNT_BASE + "/api/v3/login/users",
                params={
                    "ssid": ssid,
                    "filter_rule": "normal",
                    "check_rule": "second_phone",
                },
                headers={
                    "Referer": ACCOUNT_BASE + "/v1/chooseaccount",
                    "X-Requested-With": "XMLHttpRequest",
                },
                cookie_jar=jar,
                timeout=12.0,
            )
        except Exception as e:
            self._set_terminal(sess, "error", f"查询微信关联账号失败：{e}")
            return

        d = _parse_json_safe(raw)
        res = str(d.get("result") or "")
        if st >= 400 or (res and res != "ok"):
            if _is_risk_code(res):
                self._set_terminal(
                    sess,
                    "risk_blocked",
                    f"该微信登录触发安全验证（{res}），请改用「手机 WPS App 扫码」或手动粘贴",
                )
            else:
                self._set_terminal(sess, "error", f"查询关联账号失败（{res or f'HTTP {st}'}）")
            return

        if d.get("need_bind") or d.get("register_token"):
            self._set_terminal(
                sess,
                "risk_blocked",
                "该微信尚未绑定 WPS 账号或需在官网完成绑定，请先在官方页面登录后再使用",
            )
            return

        # 兼容不同嵌套结构提取用户列表
        raw_users = (
            d.get("users")
            or d.get("user_list")
            or (d.get("data") or {}).get("users")
            or (d.get("data") or {}).get("user_list")
            or []
        )
        candidates: List[Dict[str, str]] = []
        risky_only = False
        if isinstance(raw_users, list):
            for u in raw_users:
                if not isinstance(u, dict):
                    continue
                uid_val = str(u.get("userid") or u.get("uid") or u.get("id") or "").strip()
                if not uid_val.isdigit():
                    continue
                reason_v2 = u.get("reason_v2")
                if u.get("disabled") or u.get("forbid") or (isinstance(reason_v2, dict) and reason_v2.get("key")):
                    risky_only = True
                    continue
                nick = str(
                    u.get("nickname")
                    or u.get("nick_name")
                    or u.get("user_name")
                    or u.get("account")
                    or f"UID {uid_val}"
                ).strip()
                candidates.append({"uid": uid_val, "nickname": nick})

        if not candidates:
            if risky_only:
                self._set_terminal(
                    sess,
                    "risk_blocked",
                    "关联账号受企业策略/风控/密码重置限制，无法直接登录，请改用 WPS App 扫码或手动粘贴",
                )
            else:
                self._set_terminal(sess, "error", "未查到可登录的 WPS 账号，请确认微信已绑定 WPS")
            return

        if len(candidates) == 1:
            self._exchange_wechat_ssid_login(
                sess,
                ssid,
                candidates[0]["uid"],
                candidates[0]["nickname"],
            )
            return

        # 多账号：暂停轮询，返回候选列表由用户在前端选择
        with self._lock:
            sess["ssid"] = ssid
            sess["candidates"] = candidates
            sess["state"] = "choose_account"
            sess["msg"] = f"检测到 {len(candidates)} 个关联账号，请选择要添加的个人账号"
            sess["expires_at"] = max(sess["expires_at"], time.time() + CHOOSE_GRACE_SECONDS)

    def _exchange_wechat_ssid_login(
        self,
        sess: Dict[str, Any],
        ssid: str,
        uid: str,
        hint_nickname: str = "",
    ) -> None:
        jar: http.cookiejar.CookieJar = sess["cookie_jar"]
        uid_param: Any = int(uid) if str(uid).isdigit() else uid
        try:
            st, raw, set_cookies, _ = _http_request(
                "POST",
                ACCOUNT_BASE + "/passport/secure/api/login",
                json_body={
                    "user_ids": [uid_param],
                    "ssid": ssid,
                    "from": "",
                    "page": "weblogin_v2",
                    "append_only": False,
                    "slv": "none",
                },
                headers={
                    "Origin": ACCOUNT_BASE,
                    "Referer": ACCOUNT_BASE + "/v1/chooseaccount",
                    "X-Requested-With": "XMLHttpRequest",
                },
                cookie_jar=jar,
                timeout=15.0,
            )
        except Exception as e:
            self._set_terminal(sess, "error", f"提交微信账号登录失败：{e}")
            return

        d = _parse_json_safe(raw)
        res = str(d.get("result") or "")
        if _is_risk_code(res) or d.get("need_verify") or d.get("risk"):
            self._set_terminal(
                sess,
                "risk_blocked",
                f"该账号触发安全校验或设备数限制（{res or 'AccountRisk'}），请改用「手机 WPS App 扫码」或手动粘贴兜底",
            )
            return

        collected = _jar_to_dict(jar)
        collected.update(set_cookies)
        if st >= 400 or (res and res != "ok") or not collected.get("wps_sid"):
            detail = res or d.get("msg") or f"HTTP {st}"
            self._set_terminal(
                sess,
                "error",
                f"微信扫码未能换取 wps_sid（{detail}），请切换 WPS App 扫码或手动粘贴",
            )
            return

        collected.setdefault("uid", str(uid))
        self._finalize_session_cookies(sess, collected, hint_nickname=hint_nickname)

    # ------------------------------------------------------------ 内部：组装凭据并回调

    def _finalize_session_cookies(
        self,
        sess: Dict[str, Any],
        cookies_dict: Dict[str, str],
        hint_nickname: str = "",
    ) -> None:
        ck = dict(cookies_dict)
        wps_sid = (ck.get("wps_sid") or "").strip()
        if not wps_sid:
            self._set_terminal(sess, "error", "登录响应缺少 wps_sid")
            return

        uid = str(ck.get("uid") or ck.get("userid") or "").strip()
        nickname = (hint_nickname or "").strip()

        # 调用官方 /p/auth/check 补全 uid 和昵称，并同步吸收可能下发的补充 Cookie
        ok_info, info, reason = fetch_account_info(format_cookie_dict(ck))
        if ok_info:
            if info.get("uid"):
                uid = str(info["uid"]).strip()
            if info.get("nickname"):
                nickname = str(info["nickname"]).strip()
            for k, v in (info.get("set_cookies") or {}).items():
                if k and v:
                    ck[k] = v
        elif not uid or not uid.isdigit():
            self._set_terminal(
                sess,
                "error",
                f"登录成功但获取账号 UID 失败：{reason}",
            )
            return

        if not uid.isdigit():
            self._set_terminal(sess, "error", "未能解析有效的数字 UID")
            return

        ck["uid"] = uid
        csrf = (ck.get("act_csrf_token") or "").strip() or generate_act_csrf_token()
        ck["act_csrf_token"] = csrf
        full_cookie = format_cookie_dict(ck)

        auth_result: Dict[str, Any] = {
            "uid": uid,
            "cookie": full_cookie,
            "nickname": nickname,
            "wps_sid": wps_sid,
            "act_csrf_token": csrf,
            "account_id": sess.get("account_id") or "",
            "label": sess.get("label") or nickname,
            "channel": sess.get("channel") or "",
        }

        account_view: Optional[Dict[str, Any]] = None
        if self._on_login_success is not None:
            try:
                cb_res = self._on_login_success(
                    dict(auth_result),
                    {
                        "sid": sess["sid"],
                        "account_id": sess.get("account_id") or "",
                        "label": sess.get("label") or "",
                        "channel": sess.get("channel") or "",
                    },
                )
                if isinstance(cb_res, dict) and cb_res.get("ok") is False:
                    self._set_terminal(
                        sess,
                        "error",
                        str(cb_res.get("msg") or "保存扫码账号失败"),
                    )
                    return
                account_view = cb_res.get("account") if isinstance(cb_res, dict) and "account" in cb_res else cb_res
            except Exception as e:
                logger.warning("扫码成功回调处理失败 uid=%s: %s", uid, e)
                self._set_terminal(sess, "error", f"保存扫码账号失败：{e}")
                return

        logger.info(
            "WPS 扫码登录成功 channel=%s uid=%s wps_sid=%s",
            sess.get("channel"),
            uid,
            _mask_secret(wps_sid),
        )
        with self._lock:
            sess["nickname"] = nickname
            sess["auth_result"] = auth_result
            sess["account"] = account_view
            sess["state"] = "success"
            sess["msg"] = "扫码登录成功"
            sess["terminal_at"] = time.time()
            sess["cancel_event"].set()
