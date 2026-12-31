#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WPS 签到助手（第三方）Web 服务（飞牛 fnOS fpk 内置，纯 Python 3 标准库）。

核心能力：
  1. 静态托管极简单页 app/ui/index.html 与应用图标，响应统一附加安全头。
  2. 全链路锁内原子配置读写 update_cfg()（0700 目录 + 0600 临时文件 + fsync + replace），
     彻底消除并发丢配置与权限竞态。
  3. 集成 WPS 原生双通道扫码（wps_auth.QrLoginManager）与 Copy as cURL 兜底，
     支持原地续期与跨 UID 防串号校验。
  4. 后台异步签到队列 + 按账号互斥锁 + Cookie 失效自动续期重试一次 + 三态结果落盘。
  5. 定时随机错峰执行、网络异常退避重试、五渠道 SSRF 防护推送（支持仅异常推送与按日去重告警）。
  6. RotatingFileHandler 日志轮转 + 脱敏内存环形日志缓冲 + SIGTERM/SIGINT 优雅停服。
"""

import argparse
import collections
import copy
import hashlib
import hmac
from http.cookies import SimpleCookie
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import secrets
import signal
import threading
import time
import urllib.parse
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import notifier
import wps_api
import wps_auth

APP_VERSION = "1.2.5"
APP_NAME = "WPS 签到助手（第三方）"
FEEDBACK_EMAIL = "1182248344@qq.com"
REPO_URL = "https://github.com/Manyueya/wpssign-fnos"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.path.join(BASE_DIR, "ui")
INDEX_FILE = os.path.join(UI_DIR, "index.html")
IMAGES_DIR = os.path.join(UI_DIR, "images")
CHANGELOG_FILE = os.path.join(BASE_DIR, "CHANGELOG.md")

MAX_BODY_BYTES = 256 * 1024
RECENT_LOGS_MAX = 200
MAX_JOBS_HISTORY = 50
MAX_ACCOUNT_LOGS = 120
MAX_ACCOUNT_HISTORY = 14

SESSION_COOKIE_NAME = "wpssign_session"
SESSION_TTL_SECONDS = 7 * 86400
MAX_WEB_SESSIONS = 64
PBKDF2_ITERATIONS = 200000
LOGIN_RATE_WINDOW_SECONDS = 60
LOGIN_MAX_FAILURES = 5

AUTO_JITTER_MAX_SECONDS = max(0, int(os.environ.get("WPSSIGN_JITTER_MAX_SEC", "180")))
RETRY_DELAY_SECONDS = max(1, int(os.environ.get("WPSSIGN_RETRY_DELAY_SEC", "1800")))
AUTO_LOOP_INTERVAL_SECONDS = max(0.2, float(os.environ.get("WPSSIGN_LOOP_INTERVAL_SEC", "30")))

_HHMM_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
_LOG_SECRET_RES = (
    (re.compile(r"(wps_sid|act_csrf_token|refresh_token|access_token|wpssign_session|password|token|key|sign)=([^;\s&\"']+)", re.I), r"\1=***"),
    (re.compile(r"(SEC[A-Za-z0-9]{8,})"), "SEC***"),
    (re.compile(r"(https://[^\s\"']*(?:webhook/send|bot/v2/hook|robot/send|api\.day\.app)/[^\s\"']*)", re.I), "[REDACTED_URL]"),
)

# ----------------------------------------------------------------- 日志与脱敏

_log_lock = threading.Lock()
_recent_logs = collections.deque(maxlen=RECENT_LOGS_MAX)
logger = logging.getLogger("wpssign")


def sanitize_log_text(text: str) -> str:
    """脱敏日志文本，严禁泄露 Cookie、wps_sid、Webhook 或密钥。"""
    s = str(text or "")
    for pat, repl in _LOG_SECRET_RES:
        s = pat.sub(repl, s)
    return s


class _SanitizingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return sanitize_log_text(super().format(record))


class _MemoryLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            with _log_lock:
                _recent_logs.append(msg)
        except Exception:
            pass


class _SecureRotatingFileHandler(RotatingFileHandler):
    """确保首次创建及每次轮转新建的日志文件均强制使用 0600 权限。"""

    def _open(self):
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(self.baseFilename, flags, 0o600)
        try:
            os.chmod(self.baseFilename, 0o600)
        except OSError:
            pass
        return os.fdopen(fd, self.mode, encoding=self.encoding)


def setup_logging(config_file: str) -> None:
    """初始化 RotatingFileHandler（2MB×3，恒 0600）与内存环形日志缓冲。"""
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for h in list(logger.handlers):
        logger.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass

    fmt = _SanitizingFormatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")

    mem_h = _MemoryLogHandler()
    mem_h.setFormatter(fmt)
    logger.addHandler(mem_h)

    parent = os.path.dirname(os.path.abspath(config_file)) if config_file else BASE_DIR
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        log_path = os.path.join(parent, "wpssign.log")
        fh = _SecureRotatingFileHandler(log_path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        logger.addHandler(sh)


def get_recent_logs() -> list:
    with _log_lock:
        return list(_recent_logs)


# ----------------------------------------------------------------- 原子配置层

_cfg_lock = threading.RLock()
_cfg_cache = None
CONFIG_FILE = ""


def _parse_hhmm(val: str):
    m = _HHMM_RE.match(str(val or "").strip())
    if not m:
        return None
    hh, mm = int(m.group(1)), int(m.group(2))
    return "%02d:%02d" % (hh, mm)


def _format_rewards(rewards) -> list:
    """将 wps_api 返回的 rewards 对象列表规整为清晰字符串数组（如 ['积分+20', '稻壳券×2']）。"""
    if not isinstance(rewards, list):
        return []
    agg = {}
    order = []
    for item in rewards:
        if isinstance(item, str):
            name = item.strip()
            cnt = 1
        elif isinstance(item, dict):
            name = str(item.get("name") or item.get("reward_name") or "").strip()
            try:
                cnt = max(1, int(item.get("count") or 1))
            except (TypeError, ValueError):
                cnt = 1
        else:
            continue
        if not name:
            continue
        if name not in agg:
            agg[name] = 0
            order.append(name)
        agg[name] += cnt
    out = []
    for name in order:
        cnt = agg[name]
        out.append("%s×%d" % (name, cnt) if cnt > 1 else name)
    return out


def _normalize_history_entry(item: dict):
    if not isinstance(item, dict):
        return None
    date_s = str(item.get("date") or "").strip()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date_s):
        return None
    st = str(item.get("status") or "").strip()
    if st not in ("ok", "auth_failed", "transient_error"):
        return None
    integral = item.get("integral")
    try:
        integral = int(integral) if integral is not None else None
    except (TypeError, ValueError):
        integral = None
    delta = item.get("delta")
    try:
        delta = int(delta) if delta is not None else None
    except (TypeError, ValueError):
        delta = None
    try:
        days = max(0, int(item.get("days") or 0))
    except (TypeError, ValueError):
        days = 0
    lingxi = item.get("lingxi_credits")
    try:
        lingxi = int(lingxi) if lingxi is not None else None
    except (TypeError, ValueError):
        lingxi = None
    return {
        "date": date_s,
        "time": str(item.get("time") or "").strip()[:16],
        "status": st,
        "integral": integral,
        "delta": delta,
        "days": days,
        "lingxi_credits": lingxi,
        "rewards": _format_rewards(item.get("rewards") or [])[:12],
        "summary": str(item.get("summary") or "").strip().replace("打卡打卡", "打卡")[:240],
    }


def _normalize_history(history_raw, fallback_acc: dict = None) -> list:
    by_date = {}
    if isinstance(history_raw, list):
        # 顺序遍历，若输入中有重复日期，按靠前优先或靠后优先：
        # 内部始终将最新记录排在 index 0，因此反向遍历让靠前条目覆盖靠后条目
        for raw_item in reversed(history_raw):
            norm = _normalize_history_entry(raw_item)
            if norm:
                by_date[norm["date"]] = norm

    # 存量迁移回填：历史为空但已有上次签到记录时自动补 1 条
    if not by_date and isinstance(fallback_acc, dict):
        fb_date = str(fallback_acc.get("last_sign_date") or "").strip()
        fb_status = str(fallback_acc.get("last_sign_status") or "").strip()
        if fb_date and fb_status in ("ok", "auth_failed", "transient_error"):
            norm = _normalize_history_entry({
                "date": fb_date,
                "time": fallback_acc.get("last_sign_time") or "",
                "status": fb_status,
                "integral": fallback_acc.get("last_integral"),
                "delta": fallback_acc.get("last_delta"),
                "days": fallback_acc.get("days") or 0,
                "lingxi_credits": fallback_acc.get("lingxi_credits"),
                "rewards": fallback_acc.get("last_rewards") or [],
                "summary": fallback_acc.get("last_summary") or "",
            })
            if norm:
                by_date[norm["date"]] = norm

    ordered = sorted(by_date.values(), key=lambda x: (x["date"], x.get("time") or ""), reverse=True)
    return ordered[:MAX_ACCOUNT_HISTORY]


def _normalize_auth_config(auth_raw) -> dict:
    a = auth_raw if isinstance(auth_raw, dict) else {}
    enabled = bool(a.get("enabled"))
    pw_hash = str(a.get("password_hash") or "").strip()
    pw_salt = str(a.get("password_salt") or "").strip()
    if enabled and (not pw_hash or not pw_salt):
        enabled = False
    if not enabled:
        return {"enabled": False, "password_hash": "", "password_salt": ""}
    return {
        "enabled": True,
        "password_hash": pw_hash,
        "password_salt": pw_salt,
    }


def _normalize_account(acc: dict) -> dict:
    a = dict(acc) if isinstance(acc, dict) else {}
    cookie = str(a.get("cookie") or "")
    uid = str(a.get("uid") or "").strip()
    if not uid and cookie:
        parsed_ck = wps_auth.parse_cookie_dict(cookie)
        uid = str(parsed_ck.get("uid") or "").strip()

    last_status = str(a.get("last_sign_status") or "").strip()
    if not last_status and a.get("last_sign_ok") is True:
        last_status = "ok"
    if last_status not in ("ok", "auth_failed", "transient_error", ""):
        last_status = ""

    last_rewards = a.get("last_rewards")
    if not isinstance(last_rewards, list):
        last_rewards = _format_rewards(a.get("last_prizes") or [])
    else:
        last_rewards = _format_rewards(last_rewards)

    last_logs = a.get("last_logs")
    if not isinstance(last_logs, list):
        last_logs = []
    else:
        last_logs = [sanitize_log_text(str(x)) for x in last_logs[-MAX_ACCOUNT_LOGS:]]

    last_auto_date = str(a.get("last_auto_date") or "").strip()
    if not last_auto_date and last_status == "ok" and a.get("last_sign_date"):
        last_auto_date = str(a.get("last_sign_date") or "")

    raw_me = a.get("month_expire")
    try:
        month_expire = int(raw_me) if (raw_me is not None and not isinstance(raw_me, bool)) else None
        if month_expire is not None and month_expire < 0:
            month_expire = None
    except (TypeError, ValueError):
        month_expire = None

    raw_mall_url = str(a.get("mall_url") or "").strip()
    mall_url = raw_mall_url if wps_api.is_safe_wps_portal_url(raw_mall_url) else wps_api.POINTS_MALL_DEFAULT_URL

    raw_fd = a.get("fragment_days")
    try:
        fragment_days = int(raw_fd) if (raw_fd is not None and not isinstance(raw_fd, bool)) else None
        if fragment_days is not None and fragment_days < 0:
            fragment_days = None
    except (TypeError, ValueError):
        fragment_days = None
    try:
        fragment_target = int(a.get("fragment_target") or 7)
        if not (3 <= fragment_target <= 14):
            fragment_target = 7
    except (TypeError, ValueError):
        fragment_target = 7

    out = {
        "id": str(a.get("id") or secrets.token_hex(8)),
        "label": str(a.get("label") or "").strip(),
        "uid": uid,
        "nickname": str(a.get("nickname") or "").strip(),
        "cookie": cookie,
        "valid": a.get("valid") if isinstance(a.get("valid"), bool) else None,
        "valid_reason": str(a.get("valid_reason") or "").strip(),
        "last_check": str(a.get("last_check") or "").strip() or None,
        "last_sign_date": str(a.get("last_sign_date") or "").strip() or None,
        "last_sign_time": str(a.get("last_sign_time") or "").strip() or "",
        "last_sign_status": last_status,
        "last_integral": a.get("last_integral"),
        "last_delta": a.get("last_delta"),
        "month_expire": month_expire,
        "mall_url": mall_url,
        "vip_active": a.get("vip_active") if isinstance(a.get("vip_active"), bool) else None,
        "vip_name": str(a.get("vip_name") or "").strip()[:32],
        "vip_expire_date": str(a.get("vip_expire_date") or "").strip()[:16],
        "fragment_days": fragment_days,
        "fragment_target": fragment_target,
        "fragment_reward": str(a.get("fragment_reward") or "").strip()[:32],
        "days": int(a.get("days") or 0),
        "lingxi_credits": a.get("lingxi_credits"),
        "last_rewards": last_rewards,
        "last_summary": str(a.get("last_summary") or "").strip().replace("打卡打卡", "打卡"),
        "last_logs": last_logs,
        "last_auto_date": last_auto_date,
        "last_expire_notify_date": str(a.get("last_expire_notify_date") or "").strip(),
    }
    out["history"] = _normalize_history(a.get("history"), fallback_acc=out)
    return out


def _migrate_cfg(cfg: dict) -> dict:
    raw = dict(cfg) if isinstance(cfg, dict) else {}
    accounts_raw = raw.get("accounts")
    accounts = [_normalize_account(a) for a in accounts_raw] if isinstance(accounts_raw, list) else []

    # 兼容旧版 auto: {"enabled": bool, "time": "HH:MM"}
    legacy_auto = raw.get("auto") if isinstance(raw.get("auto"), dict) else {}
    if isinstance(raw.get("auto_sign"), bool):
        auto_sign = raw["auto_sign"]
    elif "enabled" in legacy_auto:
        auto_sign = bool(legacy_auto.get("enabled"))
    else:
        auto_sign = True

    auto_time = _parse_hhmm(raw.get("auto_time") or legacy_auto.get("time")) or "07:30"

    try:
        retry_count = int(raw.get("retry_count") if raw.get("retry_count") is not None else 2)
    except (TypeError, ValueError):
        retry_count = 2
    retry_count = max(0, min(3, retry_count))

    tasks_config = wps_api.normalize_tasks_config(raw.get("tasks_config"))
    notify_cfg = notifier.migrate_notify_config(raw)
    auth_cfg = _normalize_auth_config(raw.get("auth"))

    return {
        "accounts": accounts,
        "auto_sign": auto_sign,
        "auto_time": auto_time,
        "retry_count": retry_count,
        "tasks_config": tasks_config,
        "notify": notify_cfg,
        "auth": auth_cfg,
    }


def _write_cfg_locked(cfg: dict) -> None:
    """须在持有 _cfg_lock 时调用：0700 目录 + 0600 临时文件 + fsync + 原子替换。"""
    if not CONFIG_FILE:
        raise RuntimeError("CONFIG_FILE 未初始化")
    parent = os.path.dirname(os.path.abspath(CONFIG_FILE)) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    tmp = "%s.tmp.%d.%s" % (CONFIG_FILE, os.getpid(), secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, CONFIG_FILE)
        try:
            os.chmod(CONFIG_FILE, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _load_disk_locked() -> dict:
    raw = {}
    if CONFIG_FILE and os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                raw = json.load(f)
        except Exception as e:
            logger.warning("读取配置文件失败，已回退默认配置：%s", e)
            raw = {}
    return _migrate_cfg(raw)


def load_cfg() -> dict:
    """线程安全读取配置深拷贝。"""
    global _cfg_cache
    with _cfg_lock:
        if _cfg_cache is None:
            _cfg_cache = _load_disk_locked()
        return copy.deepcopy(_cfg_cache)


def update_cfg(fn) -> dict:
    """锁内原子读-改-写，唯一配置写入口（严禁锁外 load+save）。"""
    global _cfg_cache
    with _cfg_lock:
        if _cfg_cache is None:
            _cfg_cache = _load_disk_locked()
        working = copy.deepcopy(_cfg_cache)
        fn(working)
        migrated = _migrate_cfg(working)
        _write_cfg_locked(migrated)
        _cfg_cache = migrated
        return copy.deepcopy(_cfg_cache)


def reset_cfg_cache() -> None:
    """供测试或切换 CONFIG_FILE 时重置内存缓存。"""
    global _cfg_cache
    with _cfg_lock:
        _cfg_cache = None


def _find_account(cfg: dict, account_id: str):
    for a in cfg.get("accounts") or []:
        if a.get("id") == account_id:
            return a
    return None


def _find_account_by_uid(cfg: dict, uid: str):
    uid_s = str(uid or "").strip()
    if not uid_s:
        return None
    for a in cfg.get("accounts") or []:
        if str(a.get("uid") or "").strip() == uid_s:
            return a
    return None


def _next_label(cfg: dict) -> str:
    used = {a.get("label") for a in (cfg.get("accounts") or [])}
    i = 1
    while True:
        cand = "账号 %d" % i
        if cand not in used:
            return cand
        i += 1


def read_changelog() -> str:
    try:
        with open(CHANGELOG_FILE, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


# ----------------------------------------------------------------- 可选 Web 访问口令与会话

_auth_lock = threading.Lock()
_web_sessions = collections.OrderedDict()  # {token: expire_ts}
_login_failures = {}  # {ip: [ts, ...]}


def _hash_password(password: str, salt_hex: str = None) -> tuple:
    salt = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        str(password).encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return dk.hex(), salt


def _is_auth_initialized(cfg: dict) -> bool:
    auth_cfg = (cfg or {}).get("auth") or {}
    return bool(
        auth_cfg.get("enabled")
        and str(auth_cfg.get("password_hash") or "").strip()
        and str(auth_cfg.get("password_salt") or "").strip()
    )


def _verify_password(password: str, auth_cfg: dict) -> bool:
    if not isinstance(auth_cfg, dict) or not auth_cfg.get("enabled"):
        return False
    salt = str(auth_cfg.get("password_salt") or "").strip()
    expected = str(auth_cfg.get("password_hash") or "").strip()
    if not salt or not expected:
        return False
    try:
        actual, _ = _hash_password(password, salt)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def _prune_sessions_locked(now_ts: float = None) -> None:
    now = now_ts if now_ts is not None else time.time()
    expired = [tok for tok, exp in _web_sessions.items() if exp <= now]
    for tok in expired:
        _web_sessions.pop(tok, None)


def _create_web_session() -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _auth_lock:
        _prune_sessions_locked(now)
        _web_sessions[token] = now + SESSION_TTL_SECONDS
        while len(_web_sessions) > MAX_WEB_SESSIONS:
            _web_sessions.popitem(last=False)
    return token


def _validate_web_session(token: str) -> bool:
    if not token:
        return False
    now = time.time()
    with _auth_lock:
        _prune_sessions_locked(now)
        exp = _web_sessions.get(token)
        if exp is None or exp <= now:
            _web_sessions.pop(token, None)
            return False
        # 滑动续期，活跃用户 7 天内不掉线
        _web_sessions[token] = now + SESSION_TTL_SECONDS
        _web_sessions.move_to_end(token)
        return True


def _revoke_web_session(token: str) -> None:
    if not token:
        return
    with _auth_lock:
        _web_sessions.pop(token, None)


def _clear_web_sessions(keep_token: str = None) -> None:
    with _auth_lock:
        if keep_token and keep_token in _web_sessions:
            exp = _web_sessions[keep_token]
            _web_sessions.clear()
            _web_sessions[keep_token] = exp
        else:
            _web_sessions.clear()


def _reset_auth_runtime() -> None:
    with _auth_lock:
        _web_sessions.clear()
        _login_failures.clear()


def _extract_session_token(headers) -> str:
    raw_cookie = headers.get("Cookie") or ""
    if not raw_cookie:
        return ""
    sc = SimpleCookie()
    try:
        sc.load(raw_cookie)
    except Exception:
        for seg in raw_cookie.split(";"):
            seg = seg.strip()
            if seg.startswith(SESSION_COOKIE_NAME + "="):
                return seg.split("=", 1)[1].strip()
        return ""
    morsel = sc.get(SESSION_COOKIE_NAME)
    return (morsel.value or "").strip() if morsel is not None else ""


def _build_session_cookie_header(token: str, headers, *, clear: bool = False) -> tuple:
    xfp = (headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
    secure_attr = "; Secure" if xfp == "https" else ""
    if clear:
        return (
            "Set-Cookie",
            "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax%s" % (SESSION_COOKIE_NAME, secure_attr),
        )
    return (
        "Set-Cookie",
        "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax%s"
        % (SESSION_COOKIE_NAME, token, SESSION_TTL_SECONDS, secure_attr),
    )


def _check_login_rate_limit(client_ip: str) -> bool:
    ip = str(client_ip or "unknown")
    now = time.time()
    cutoff = now - LOGIN_RATE_WINDOW_SECONDS
    with _auth_lock:
        arr = [t for t in _login_failures.get(ip, []) if t > cutoff]
        if arr:
            _login_failures[ip] = arr
        else:
            _login_failures.pop(ip, None)
        return len(arr) < LOGIN_MAX_FAILURES


def _record_login_failure(client_ip: str) -> None:
    ip = str(client_ip or "unknown")
    now = time.time()
    cutoff = now - LOGIN_RATE_WINDOW_SECONDS
    with _auth_lock:
        arr = [t for t in _login_failures.get(ip, []) if t > cutoff]
        arr.append(now)
        _login_failures[ip] = arr


def _clear_login_failures(client_ip: str) -> None:
    ip = str(client_ip or "unknown")
    with _auth_lock:
        _login_failures.pop(ip, None)


# ----------------------------------------------------------------- 运行态与异步任务

_acc_locks_guard = threading.Lock()
_acc_locks = {}
_running_accounts = set()

_jobs_lock = threading.Lock()
_jobs = collections.OrderedDict()
_running_job_ids = collections.OrderedDict()  # {job_id: True}

_retry_lock = threading.Lock()
_retry_state = {}  # {acc_id: {"date": "YYYY-MM-DD", "attempts": int, "next_retry_ts": float}}

_jitter_lock = threading.Lock()
_daily_jitter_date = ""
_daily_jitter_sec = 0

_stop_event = threading.Event()
_qr_manager = None


def _get_account_lock(acc_id: str) -> threading.Lock:
    with _acc_locks_guard:
        lk = _acc_locks.get(acc_id)
        if lk is None:
            lk = threading.Lock()
            _acc_locks[acc_id] = lk
        return lk


def _get_running_ids() -> set:
    with _acc_locks_guard:
        return set(_running_accounts)


def _today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def _account_view(acc: dict, today: str = None, running_ids: set = None) -> dict:
    """生成 /api/state 契约所需的脱敏账号视图（绝不暴露 Cookie/wps_sid）。"""
    today_s = today or _today_str()
    run_set = running_ids if running_ids is not None else _get_running_ids()
    last_date = acc.get("last_sign_date")
    last_status = acc.get("last_sign_status") or ""
    today_signed = bool(last_date == today_s and last_status == "ok")
    return {
        "id": acc.get("id") or "",
        "label": acc.get("label") or acc.get("nickname") or "未命名账号",
        "uid": acc.get("uid") or "",
        "nickname": acc.get("nickname") or "",
        "valid": acc.get("valid"),
        "valid_reason": acc.get("valid_reason") or "",
        "last_check": acc.get("last_check"),
        "today_signed": today_signed,
        "last_sign_date": last_date,
        "last_sign_time": acc.get("last_sign_time") or "",
        "last_sign_status": last_status,
        "last_integral": acc.get("last_integral"),
        "last_delta": acc.get("last_delta"),
        "month_expire": acc.get("month_expire"),
        "mall_url": acc.get("mall_url") if wps_api.is_safe_wps_portal_url(acc.get("mall_url")) else wps_api.POINTS_MALL_DEFAULT_URL,
        "vip_active": acc.get("vip_active"),
        "vip_name": acc.get("vip_name") or "",
        "vip_expire_date": acc.get("vip_expire_date") or "",
        "fragment_days": acc.get("fragment_days"),
        "fragment_target": int(acc.get("fragment_target") or 7),
        "fragment_reward": acc.get("fragment_reward") or "",
        "days": int(acc.get("days") or 0),
        "lingxi_credits": acc.get("lingxi_credits"),
        "last_rewards": list(acc.get("last_rewards") or []),
        "last_summary": acc.get("last_summary") or "",
        "last_logs": list(acc.get("last_logs") or []),
        "history": copy.deepcopy(acc.get("history") or []),
        "running": (acc.get("id") in run_set),
    }


def _compute_next_run_text(cfg: dict) -> str:
    if not cfg.get("auto_sign"):
        return "自动签到已关闭"
    hhmm = cfg.get("auto_time") or "07:30"
    parsed = _parse_hhmm(hhmm) or "07:30"
    hh, mm = (int(x) for x in parsed.split(":"))
    now = datetime.now()
    today = now.strftime("%Y-%m-%d")
    target_today = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    accounts = cfg.get("accounts") or []
    pending = [
        a for a in accounts
        if a.get("valid") is not False and a.get("last_auto_date") != today
    ]
    if now < target_today:
        return "预计今天 %s 附近自动签到" % parsed
    if pending:
        return "今日 %s 时段待执行（含错峰延迟）" % parsed
    return "预计明天 %s 附近自动签到" % parsed


def _cleanup_running_job_ids_locked() -> None:
    stale = [
        jid for jid in list(_running_job_ids.keys())
        if jid not in _jobs or _jobs[jid].get("status") != "running"
    ]
    for jid in stale:
        _running_job_ids.pop(jid, None)


def _get_running_jobs_snapshot() -> list:
    with _jobs_lock:
        _cleanup_running_job_ids_locked()
        return [copy.deepcopy(_jobs[jid]) for jid in _running_job_ids.keys()]


def _get_running_job_snapshot():
    with _jobs_lock:
        _cleanup_running_job_ids_locked()
        if not _running_job_ids:
            return None
        # 优先展示批量任务，其次展示最新创建的运行中任务
        for jid in reversed(list(_running_job_ids.keys())):
            j = _jobs[jid]
            if j.get("trigger") in ("manual_all", "auto", "retry") or len(j.get("account_ids") or []) > 1:
                return copy.deepcopy(j)
        last_jid = next(reversed(_running_job_ids))
        return copy.deepcopy(_jobs[last_jid])


def _get_job_snapshot(job_id: str):
    with _jobs_lock:
        job = _jobs.get(job_id)
        return copy.deepcopy(job) if job else None


def _get_busy_account_ids_locked() -> set:
    busy = set()
    _cleanup_running_job_ids_locked()
    for jid in _running_job_ids.keys():
        for aid in (_jobs[jid].get("account_ids") or []):
            busy.add(aid)
    return busy


def _try_create_job(
    acc_ids: list,
    trigger: str,
    *,
    reject_if_any_running: bool = False,
    reject_if_account_busy: bool = False,
) -> tuple:
    """在 _jobs_lock 内原子校验并创建异步任务，返回 (created_job, conflict_job)。"""
    clean_ids = [str(a) for a in (acc_ids or []) if a]
    with _jobs_lock:
        _cleanup_running_job_ids_locked()
        if reject_if_any_running and _running_job_ids:
            first_jid = next(iter(_running_job_ids))
            return None, copy.deepcopy(_jobs[first_jid])

        if reject_if_account_busy and clean_ids:
            running_acc_set = _get_running_ids()
            target_set = set(clean_ids)
            for jid in _running_job_ids.keys():
                j = _jobs[jid]
                if target_set.intersection(j.get("account_ids") or []):
                    return None, copy.deepcopy(j)
            if target_set.intersection(running_acc_set):
                return None, {"job_id": "", "status": "running", "account_ids": list(target_set & running_acc_set)}

        job_id = "job_" + secrets.token_hex(6)
        job = {
            "job_id": job_id,
            "status": "running",
            "trigger": trigger,
            "account_ids": list(clean_ids),
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": "",
            "progress": {
                "done": 0,
                "total": len(clean_ids),
                "percent": 0,
                "current_id": "",
                "current_label": "",
                "message": "准备执行签到任务…",
            },
            "summary": "",
            "results": [],
        }
        _jobs[job_id] = job
        _running_job_ids[job_id] = True
        # 仅淘汰已结束的历史任务，绝不淘汰运行中任务
        while len(_jobs) > MAX_JOBS_HISTORY:
            evict_id = None
            for cand_id in _jobs.keys():
                if cand_id not in _running_job_ids:
                    evict_id = cand_id
                    break
            if evict_id is None:
                break
            _jobs.pop(evict_id, None)
        return copy.deepcopy(job), None


def _create_job(acc_ids: list, trigger: str) -> dict:
    job, _ = _try_create_job(acc_ids, trigger)
    return job


def _update_job(job_id: str, **updates) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job:
            return
        if "progress" in updates and isinstance(updates["progress"], dict):
            job["progress"].update(updates.pop("progress"))
        job.update(updates)
        if job.get("status") != "running":
            _running_job_ids.pop(job_id, None)


# ----------------------------------------------------------------- 业务服务层

def _best_effort_fetch_nickname(cookie: str, expected_uid: str) -> str:
    """尽力通过官方 /p/auth/check 补齐账号昵称（仅在 UID 一致时返回，异常静默忽略）。"""
    if not cookie or not expected_uid:
        return ""
    try:
        ok_info, info, _ = wps_auth.fetch_account_info(cookie, timeout=6.0)
        if ok_info and str(info.get("uid") or "").strip() == str(expected_uid).strip():
            return str(info.get("nickname") or "").strip()
    except Exception:
        pass
    return ""


def _apply_profile_extras(acc: dict, info: dict) -> None:
    """统一将 get_profile / get_vip_mall_overview / run_all 的只读扩展资产写回账号字典。"""
    if not isinstance(acc, dict) or not isinstance(info, dict):
        return
    if info.get("integral") is not None:
        acc["last_integral"] = info["integral"]
    if info.get("month_expire") is not None:
        acc["month_expire"] = info["month_expire"]
    if wps_api.is_safe_wps_portal_url(info.get("mall_url")):
        acc["mall_url"] = info["mall_url"]
    vs = info.get("vip_status")
    if isinstance(vs, dict) and vs.get("ok"):
        acc["vip_active"] = bool(vs.get("is_vip"))
        acc["vip_name"] = str(vs.get("vip_name") or "")
        acc["vip_expire_date"] = str(vs.get("expire_date") or "")
    fp = info.get("fragment_progress")
    if not (isinstance(fp, dict) and fp.get("found")):
        fp = ((info.get("module_results") or {}).get("daily_benefits") or {}).get("fragment")
    if isinstance(fp, dict) and fp.get("found"):
        acc["fragment_days"] = int(fp.get("signed_days") or 0)
        acc["fragment_target"] = int(fp.get("target_days") or 7)
        if fp.get("reward_name"):
            acc["fragment_reward"] = str(fp.get("reward_name") or "")


def _profile_refresh_async(acc_id: str) -> None:
    """后台轻量异步补齐积分/连续天数/昵称（失败静默）。"""
    def _worker():
        try:
            cfg = load_cfg()
            acc = _find_account(cfg, acc_id)
            if not acc or not acc.get("cookie") or not acc.get("uid"):
                return
            uid_str = str(acc["uid"]).strip()
            client = wps_api.WpsClient(acc["cookie"], user_id=int(uid_str), timeout=10, max_retries=0)
            info = client.get_profile()
            fetched_nick = str(info.get("nickname") or "").strip()
            if not fetched_nick and not acc.get("nickname") and info.get("valid") is not False:
                fetched_nick = _best_effort_fetch_nickname(acc["cookie"], uid_str)
            now_hm = datetime.now().strftime("%Y-%m-%d %H:%M")

            def _apply(c):
                a = _find_account(c, acc_id)
                if not a:
                    return
                if fetched_nick and not a.get("nickname"):
                    a["nickname"] = fetched_nick
                _apply_profile_extras(a, info)
                if info.get("days"):
                    a["days"] = int(info["days"])
                a["last_check"] = now_hm
                if info.get("valid") is True:
                    a["valid"] = True
                    a["valid_reason"] = ""

            update_cfg(_apply)
        except Exception as e:
            logger.info("后台异步补齐资料跳过 acc=%s: %s", acc_id, e)

    threading.Thread(target=_worker, daemon=True).start()


def _upsert_account_from_auth(auth_result: dict, meta: dict) -> dict:
    """QrLoginManager.on_login_success 回调：在 update_cfg() 内原子落盘并防串号。"""
    uid = str(auth_result.get("uid") or "").strip()
    cookie = str(auth_result.get("cookie") or "").strip()
    nickname = str(auth_result.get("nickname") or "").strip()
    target_acc_id = str((meta or {}).get("account_id") or "").strip()
    req_label = str((meta or {}).get("label") or "").strip()[:30]

    if not uid or not uid.isdigit() or not cookie:
        return {"ok": False, "msg": "扫码未获取到有效的账号 UID 或登录凭据"}

    outcome = {"ok": False, "msg": "保存账号失败", "account": None, "updated": False}
    now_hm = datetime.now().strftime("%Y-%m-%d %H:%M")

    def _apply(c):
        if target_acc_id:
            acc = _find_account(c, target_acc_id)
            if acc is None:
                outcome["msg"] = "目标账号不存在，无法完成原地续期"
                return
            existing_uid = str(acc.get("uid") or "").strip()
            if existing_uid and existing_uid != uid:
                outcome["msg"] = (
                    "扫码账号（UID %s）与原账号（UID %s）不一致，已阻止覆盖以防串号"
                    % (uid, existing_uid)
                )
                return
            acc["uid"] = uid
            acc["cookie"] = cookie
            if nickname:
                acc["nickname"] = nickname
            acc["valid"] = True
            acc["valid_reason"] = ""
            acc["last_check"] = now_hm
            acc["last_expire_notify_date"] = ""
            outcome["ok"] = True
            outcome["updated"] = True
            outcome["account"] = copy.deepcopy(acc)
            outcome["msg"] = "登录态已原地续期，历史记录已保留"
            return

        # 新增流程命中同 UID 自动转为原地续期
        same = _find_account_by_uid(c, uid)
        if same is not None:
            same["cookie"] = cookie
            if nickname:
                same["nickname"] = nickname
            if req_label:
                same["label"] = req_label
            same["valid"] = True
            same["valid_reason"] = ""
            same["last_check"] = now_hm
            same["last_expire_notify_date"] = ""
            outcome["ok"] = True
            outcome["updated"] = True
            outcome["account"] = copy.deepcopy(same)
            outcome["msg"] = "检测到相同账号（UID %s），已自动原地更新登录态" % uid
            return

        acc = _normalize_account({
            "id": secrets.token_hex(8),
            "label": req_label or nickname or _next_label(c),
            "uid": uid,
            "nickname": nickname,
            "cookie": cookie,
            "valid": True,
            "valid_reason": "",
            "last_check": now_hm,
        })
        c.setdefault("accounts", []).append(acc)
        outcome["ok"] = True
        outcome["updated"] = False
        outcome["account"] = copy.deepcopy(acc)
        outcome["msg"] = "扫码添加账号成功（UID %s）" % uid

    update_cfg(_apply)
    if not outcome["ok"]:
        return {"ok": False, "msg": outcome["msg"]}

    acc_saved = outcome["account"]
    logger.info(
        "扫码%s账号成功 id=%s uid=%s channel=%s",
        "续期" if outcome["updated"] else "添加",
        acc_saved["id"],
        uid,
        (meta or {}).get("channel") or "",
    )
    _profile_refresh_async(acc_saved["id"])
    return {
        "ok": True,
        "updated": outcome["updated"],
        "msg": outcome["msg"],
        "account": _account_view(acc_saved),
    }


def _check_single_account_readonly(acc: dict) -> dict:
    """只读检测单个账号登录态，不写磁盘。"""
    aid = acc.get("id") or ""
    label = acc.get("label") or acc.get("nickname") or "账号"
    uid = str(acc.get("uid") or "").strip()
    cookie = str(acc.get("cookie") or "").strip()
    out = {
        "id": aid,
        "label": label,
        "uid": uid,
        "nickname": acc.get("nickname") or "",
        "valid": False,
        "integral": None,
        "month_expire": None,
        "mall_url": "",
        "vip_status": None,
        "fragment_progress": None,
        "days": int(acc.get("days") or 0),
        "reason": "",
    }
    if not cookie or not uid or not uid.isdigit():
        out["reason"] = "Cookie 缺少有效 UID 或登录态，请重新扫码"
        return out
    try:
        client = wps_api.WpsClient(cookie, user_id=int(uid))
        info = client.get_profile()
        out["valid"] = bool(info.get("valid"))
        out["integral"] = info.get("integral")
        out["month_expire"] = info.get("month_expire")
        if wps_api.is_safe_wps_portal_url(info.get("mall_url")):
            out["mall_url"] = info["mall_url"]
        out["vip_status"] = info.get("vip_status")
        out["fragment_progress"] = info.get("fragment_progress")
        out["days"] = int(info.get("days") or 0)
        if info.get("nickname"):
            out["nickname"] = str(info["nickname"]).strip()
        elif out["valid"] and not out["nickname"]:
            out["nickname"] = _best_effort_fetch_nickname(cookie, uid)
        out["reason"] = str(info.get("reason") or "").strip()
    except Exception as e:
        out["reason"] = "检测异常：%s" % e
    return out


def _apply_validity_results(results: list) -> None:
    """将单号或批量有效性检测结果在单次 update_cfg() 中原子写回。"""
    if not results:
        return
    now_hm = datetime.now().strftime("%Y-%m-%d %H:%M")
    by_id = {r["id"]: r for r in results if r and r.get("id")}

    def _apply(c):
        for a in c.get("accounts") or []:
            r = by_id.get(a.get("id"))
            if not r:
                continue
            a["valid"] = bool(r.get("valid"))
            a["valid_reason"] = str(r.get("reason") or "")
            a["last_check"] = now_hm
            _apply_profile_extras(a, r)
            if r.get("days"):
                a["days"] = int(r["days"])
            if r.get("nickname"):
                a["nickname"] = str(r["nickname"]).strip()
            if a["valid"]:
                a["last_expire_notify_date"] = ""

    update_cfg(_apply)


def _execute_account_checkin(acc_id: str, tasks_config: dict) -> dict:
    """带按账号互斥锁的单账号签到执行（含 auth_failed 自动续期重试一次与原子落盘）。"""
    acc_lock = _get_account_lock(acc_id)
    if not acc_lock.acquire(blocking=False):
        return {
            "id": acc_id,
            "label": "",
            "status": "skipped",
            "ok": False,
            "summary": "该账号正在执行中，已跳过重复任务",
        }
    with _acc_locks_guard:
        _running_accounts.add(acc_id)

    try:
        cfg = load_cfg()
        acc = _find_account(cfg, acc_id)
        if not acc:
            return {"id": acc_id, "label": "", "status": "skipped", "ok": False, "summary": "账号已不存在"}

        label = acc.get("label") or acc.get("nickname") or "账号"
        uid = str(acc.get("uid") or "").strip()
        cookie = str(acc.get("cookie") or "").strip()
        if not cookie or not uid or not uid.isdigit():
            res = {
                "status": "auth_failed",
                "ok": False,
                "auth_failed": True,
                "error_msg": "本地 Cookie 缺少有效 UID，请重新扫码",
                "summary": "登录态无效，请重新扫码",
                "logs": ["本地 Cookie 缺少有效 UID，请重新扫码"],
            }
        else:
            logger.info("开始签到 id=%s label=%s uid=%s", acc_id, label, uid)
            try:
                client = wps_api.WpsClient(cookie, user_id=int(uid))
                res = client.run_all(tasks_config=tasks_config)
            except Exception as e:
                res = {
                    "status": "transient_error",
                    "ok": False,
                    "auth_failed": False,
                    "error_msg": "执行异常：%s" % e,
                    "summary": "执行异常：%s" % e,
                    "logs": ["执行异常：%s" % e],
                }

            # auth_failed：尝试官方接口自动续期一次
            if res.get("status") == "auth_failed" or res.get("auth_failed"):
                logger.info("账号 %s(%s) 登录态失效，尝试官方接口自动续期", label, uid)
                refreshed, merged_cookie, refresh_reason = wps_auth.try_refresh_cookie(cookie)
                if refreshed and merged_cookie:
                    def _save_refreshed(c):
                        target = _find_account(c, acc_id)
                        if target and str(target.get("uid") or "") == uid:
                            target["cookie"] = merged_cookie

                    update_cfg(_save_refreshed)
                    logger.info("账号 %s(%s) 自动续期 Cookie 成功，重跑签到", label, uid)
                    try:
                        client2 = wps_api.WpsClient(merged_cookie, user_id=int(uid))
                        res2 = client2.run_all(tasks_config=tasks_config)
                        res2_logs = list(res2.get("logs") or [])
                        res2_logs.insert(0, "登录态已自动续期，重新执行签到")
                        res2["logs"] = res2_logs
                        res = res2
                    except Exception as e:
                        res["logs"] = list(res.get("logs") or []) + ["自动续期后重跑异常：%s" % e]
                else:
                    res["logs"] = list(res.get("logs") or []) + [
                        "自动续期未成功（%s），请重新扫码续期" % (refresh_reason or "需重新登录")
                    ]

        status = str(res.get("status") or ("ok" if res.get("ok") else "transient_error"))
        if status not in ("ok", "auth_failed", "transient_error"):
            status = "ok" if res.get("ok") else "transient_error"

        if status == "ok" and not res.get("nickname") and not acc.get("nickname") and cookie and uid.isdigit():
            fetched_nick = _best_effort_fetch_nickname(cookie, uid)
            if fetched_nick:
                res["nickname"] = fetched_nick

        now_dt = datetime.now()
        today = now_dt.strftime("%Y-%m-%d")
        now_hm = now_dt.strftime("%H:%M")
        formatted_rewards = _format_rewards(res.get("rewards") or res.get("prizes") or [])
        summary = str(res.get("summary") or res.get("error_msg") or (
            "签到完成" if status == "ok" else ("登录态已失效，请重新扫码" if status == "auth_failed" else "网络异常，稍后重试")
        ))
        logs_clean = [sanitize_log_text(str(x)) for x in (res.get("logs") or [])][-MAX_ACCOUNT_LOGS:]

        def _persist(c):
            a = _find_account(c, acc_id)
            if not a:
                return
            a["last_sign_status"] = status
            a["last_sign_time"] = now_hm
            a["last_summary"] = summary
            a["last_logs"] = logs_clean
            if res.get("nickname"):
                a["nickname"] = str(res["nickname"]).strip()
            _apply_profile_extras(a, res)
            if res.get("delta") is not None:
                a["last_delta"] = res["delta"]
            if res.get("days"):
                a["days"] = int(res["days"])
            if res.get("lingxi_credits") is not None:
                a["lingxi_credits"] = res["lingxi_credits"]

            if status == "ok":
                a["last_sign_date"] = today
                a["last_auto_date"] = today
                a["valid"] = True
                a["valid_reason"] = ""
                a["last_check"] = "%s %s" % (today, now_hm)
                a["last_rewards"] = formatted_rewards
                a["last_expire_notify_date"] = ""
            elif status == "auth_failed":
                a["valid"] = False
                a["valid_reason"] = str(res.get("error_msg") or "登录态已失效，请重新扫码续期")
                a["last_check"] = "%s %s" % (today, now_hm)
            # transient_error 不覆盖 last_sign_date / last_auto_date，保留重试机会且不误标失效

            # 更新近 14 天签到历史记录（按日期去重，倒序保存）
            hist = list(a.get("history") or [])
            existing_today = None
            other_days = []
            for item in hist:
                if isinstance(item, dict) and item.get("date") == today:
                    if existing_today is None:
                        existing_today = item
                else:
                    other_days.append(item)

            if existing_today and existing_today.get("status") == "ok" and status == "transient_error":
                # 今日已成功签到，偶发重签网络抖动不覆盖今日成功记录
                merged_entry = existing_today
            else:
                merged_rewards = list(formatted_rewards)
                merged_delta = res.get("delta")
                if existing_today and existing_today.get("status") == "ok" and status == "ok":
                    prev_rewards = list(existing_today.get("rewards") or [])
                    if not merged_rewards and prev_rewards:
                        merged_rewards = prev_rewards
                    elif prev_rewards and merged_rewards:
                        for rw in prev_rewards:
                            if rw not in merged_rewards:
                                merged_rewards.append(rw)
                    prev_delta = existing_today.get("delta")
                    if isinstance(prev_delta, int) and prev_delta > 0:
                        if not isinstance(merged_delta, int) or merged_delta <= 0:
                            merged_delta = prev_delta
                        else:
                            merged_delta = prev_delta + merged_delta
                    if not a.get("last_rewards") and merged_rewards:
                        a["last_rewards"] = list(merged_rewards)

                merged_entry = {
                    "date": today,
                    "time": now_hm,
                    "status": status,
                    "integral": a.get("last_integral"),
                    "delta": merged_delta,
                    "days": int(a.get("days") or 0),
                    "lingxi_credits": a.get("lingxi_credits"),
                    "rewards": merged_rewards,
                    "summary": summary,
                }
            a["history"] = _normalize_history([merged_entry] + other_days)

        update_cfg(_persist)
        logger.info("签到结束 id=%s label=%s status=%s summary=%s", acc_id, label, status, summary)

        frag_mod = ((res.get("module_results") or {}).get("daily_benefits") or {}).get("fragment") or {}
        received_7th_vip = bool(res.get("received_7th_vip") or (isinstance(frag_mod, dict) and frag_mod.get("received_7th")))

        return {
            "id": acc_id,
            "label": label,
            "status": status,
            "ok": (status == "ok"),
            "integral": res.get("integral"),
            "delta": res.get("delta"),
            "month_expire": res.get("month_expire"),
            "received_7th_vip": received_7th_vip,
            "rewards": formatted_rewards,
            "summary": summary,
        }
    finally:
        with _acc_locks_guard:
            _running_accounts.discard(acc_id)
        acc_lock.release()


def _send_job_notification(results: list, trigger_title: str) -> None:
    """按 notify.enabled / only_on_error 与失效按日去重策略推送汇总或告警。"""
    if not results:
        return
    cfg = load_cfg()
    ncfg = cfg.get("notify") or {}
    if not ncfg.get("enabled") or not ncfg.get("target"):
        return

    today = _today_str()
    acct_map = {a.get("id"): a for a in (cfg.get("accounts") or [])}

    auth_failed_new = []
    transient_failed = []
    for r in results:
        st = r.get("status")
        if st == "auth_failed":
            acc = acct_map.get(r.get("id"))
            if not acc or acc.get("last_expire_notify_date") != today:
                auth_failed_new.append(r)
        elif st == "transient_error":
            transient_failed.append(r)

    only_on_error = bool(ncfg.get("only_on_error"))
    if only_on_error and not auth_failed_new and not transient_failed:
        return

    # 若全部为今天已告警过的失效账号且无成功/临时失败，避免重复打扰
    if not only_on_error:
        non_dedup = [
            r for r in results
            if r.get("status") != "auth_failed" or r in auth_failed_new
        ]
        if not non_dedup:
            return

    lines = [datetime.now().strftime("%Y-%m-%d %H:%M")]
    ok_cnt = 0
    expiring_notes = []
    vip_renew_notes = []
    for r in results:
        st = r.get("status")
        lbl = r.get("label") or "账号"
        if st == "ok":
            ok_cnt += 1
            icon = "[成功]"
        elif st == "auth_failed":
            icon = "[失效]"
        elif st == "transient_error":
            icon = "[异常]"
        else:
            continue
        line = "%s %s：%s" % (icon, lbl, r.get("summary") or st)
        if r.get("rewards"):
            line += "（奖品：%s）" % "、".join(r["rewards"][:5])
        lines.append(line)
        acc_obj = acct_map.get(r.get("id"))
        if st == "ok" and r.get("received_7th_vip"):
            pts = r.get("integral")
            if pts is None and isinstance(acc_obj, dict):
                pts = acc_obj.get("last_integral")
            if isinstance(pts, int) and pts >= 450:
                vip_renew_notes.append("%s（当前 %d 积分）" % (lbl, pts))
        me = r.get("month_expire")
        if me is None:
            me = acc_obj.get("month_expire") if isinstance(acc_obj, dict) else None
        if isinstance(me, int) and me > 0:
            expiring_notes.append("%s 本月底将过期 %d 积分" % (lbl, me))

    if vip_renew_notes:
        lines.append("")
        lines.append(
            "🎉 黄金续期提醒：%s 今日打卡满 7 天已领到免费临时会员！有效期内可直接打开应用「兑会员」0 元纯积分续期 WPS 正式会员。"
            % "；".join(vip_renew_notes)
        )

    if expiring_notes:
        lines.append("")
        lines.append("⚠️ 积分过期提醒：%s，请尽快前往 WPS 官方积分商城「会员专享」兑换 WPS 会员时长。" % "；".join(expiring_notes))
    elif ok_cnt > 0:
        lines.append("")
        lines.append("提示：WPS 积分可在官方积分商城「会员专享」免费兑换 WPS 超级会员时长（本助手只增不耗，请在官方页自主兑换）。")

    if auth_failed_new:
        lines.append("")
        lines.append("提示：检测到登录态已失效，请打开 NAS 应用点击「重新扫码」原地续期（不丢失历史记录）。")

    title = "%s · %s（%d/%d）" % (APP_NAME, trigger_title, ok_cnt, len(results))
    ok, msg = notifier.send_notification(ncfg, title, "\n".join(lines))
    if ok:
        logger.info("推送通知成功 channel=%s: %s", ncfg.get("channel"), msg)
        if auth_failed_new:
            notified_ids = {r.get("id") for r in auth_failed_new}

            def _mark_notified(c):
                for a in c.get("accounts") or []:
                    if a.get("id") in notified_ids:
                        a["last_expire_notify_date"] = today

            update_cfg(_mark_notified)
    else:
        logger.warning("推送通知失败 channel=%s: %s", ncfg.get("channel"), msg)


def _run_checkin_job_sync(job_id: str, acc_ids: list, trigger: str, notify_title: str = "") -> list:
    """在工作线程中依次执行签到任务、更新 job 进度并按需推送。"""
    cfg = load_cfg()
    tasks_cfg = cfg.get("tasks_config") or dict(wps_api.DEFAULT_TASKS_CONFIG)
    total = len(acc_ids)
    results = []
    try:
        for idx, aid in enumerate(acc_ids):
            if _stop_event.is_set():
                break
            fresh_cfg = load_cfg()
            acc = _find_account(fresh_cfg, aid)
            lbl = (acc.get("label") or acc.get("nickname") or "账号") if acc else aid
            _update_job(
                job_id,
                progress={
                    "done": idx,
                    "total": total,
                    "percent": int((idx / total) * 100) if total else 0,
                    "current_id": aid,
                    "current_label": lbl,
                    "message": "正在签到：%s（%d/%d）" % (lbl, idx + 1, total),
                },
            )
            r = _execute_account_checkin(aid, tasks_cfg)
            results.append(r)

        ok_cnt = sum(1 for r in results if r.get("status") == "ok")
        fail_cnt = sum(1 for r in results if r.get("status") in ("auth_failed", "transient_error"))
        summary = "签到完成：成功 %d/%d" % (ok_cnt, len(results)) if results else "未执行账号"
        if fail_cnt:
            summary += "（异常/失效 %d）" % fail_cnt

        _update_job(
            job_id,
            status="done",
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            progress={
                "done": len(results),
                "total": total,
                "percent": 100,
                "current_id": "",
                "current_label": "",
                "message": summary,
            },
            summary=summary,
            results=results,
        )

        if notify_title:
            _send_job_notification(results, notify_title)
        elif trigger == "manual_one":
            # 单号手动签到：仅当出现首次失效时按需告警
            if any(r.get("status") == "auth_failed" for r in results):
                _send_job_notification(results, "登录态失效提醒")
    except Exception as e:
        logger.warning("签到任务执行异常 job=%s: %s", job_id, e)
        _update_job(
            job_id,
            status="error",
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            summary="任务异常：%s" % e,
            results=results,
        )
    return results


def start_async_checkin(
    acc_ids: list,
    trigger: str,
    notify_title: str = "",
    *,
    reject_if_any_running: bool = False,
    reject_if_account_busy: bool = False,
):
    """原子创建异步 job 并投递后台线程。冲突时返回 (None, conflict_job)，成功返回 (job, None)。"""
    job, conflict = _try_create_job(
        acc_ids,
        trigger,
        reject_if_any_running=reject_if_any_running,
        reject_if_account_busy=reject_if_account_busy,
    )
    if job is None:
        return None, conflict
    t = threading.Thread(
        target=_run_checkin_job_sync,
        args=(job["job_id"], list(acc_ids), trigger, notify_title),
        daemon=True,
    )
    t.start()
    return job, None


# ----------------------------------------------------------------- 定时调度线程

def _get_daily_jitter(today: str) -> int:
    global _daily_jitter_date, _daily_jitter_sec
    with _jitter_lock:
        if _daily_jitter_date != today:
            _daily_jitter_date = today
            _daily_jitter_sec = (
                secrets.randbelow(AUTO_JITTER_MAX_SECONDS + 1)
                if AUTO_JITTER_MAX_SECONDS > 0 else 0
            )
            logger.info("今日自动签到随机错峰延迟已生成：%d 秒", _daily_jitter_sec)
        return _daily_jitter_sec


def _auto_tick() -> None:
    cfg = load_cfg()
    if not cfg.get("auto_sign"):
        return
    accounts = cfg.get("accounts") or []
    if not accounts:
        return

    now = datetime.now()
    today = now.strftime("%Y-%m-%d")
    hhmm = _parse_hhmm(cfg.get("auto_time")) or "07:30"
    hh, mm = (int(x) for x in hhmm.split(":"))
    base_dt = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    day_end = now.replace(hour=23, minute=59, second=50, microsecond=0)
    max_jitter_today = max(0, int((day_end - base_dt).total_seconds()))
    jitter = min(_get_daily_jitter(today), max_jitter_today)
    target_dt = base_dt + timedelta(seconds=jitter)
    if now < target_dt:
        return

    max_retries = int(cfg.get("retry_count") or 0)
    now_ts = time.time()
    running_ids = _get_running_ids()
    with _jobs_lock:
        running_ids = running_ids | _get_busy_account_ids_locked()
    due_ids = []
    is_retry_round = False

    with _retry_lock:
        # 清理跨日重试状态
        for k in list(_retry_state.keys()):
            if _retry_state[k].get("date") != today:
                _retry_state.pop(k, None)

        for a in accounts:
            aid = a.get("id")
            if not aid or aid in running_ids:
                continue
            if a.get("last_auto_date") == today:
                _retry_state.pop(aid, None)
                continue
            if a.get("valid") is False:
                # 已失效账号不自动重试，等待用户续期
                continue
            rs = _retry_state.get(aid)
            if rs is None:
                due_ids.append(aid)
            else:
                attempts = int(rs.get("attempts") or 0)
                if attempts <= max_retries and now_ts >= float(rs.get("next_retry_ts") or 0):
                    due_ids.append(aid)
                    is_retry_round = True

    if not due_ids:
        return

    trigger = "retry" if is_retry_round else "auto"
    title = "自动重试签到" if is_retry_round else "每日自动签到"
    job, conflict = _try_create_job(due_ids, trigger, reject_if_account_busy=True)
    if job is None:
        logger.info("定时任务本轮跳过：存在运行中冲突任务 %s", (conflict or {}).get("job_id") or "")
        return
    results = _run_checkin_job_sync(job["job_id"], due_ids, trigger, notify_title=title)

    with _retry_lock:
        for r in results:
            aid = r.get("id")
            if not aid:
                continue
            st = r.get("status")
            if st == "transient_error":
                prev = _retry_state.get(aid) or {"date": today, "attempts": 0}
                attempts = int(prev.get("attempts") or 0) + 1
                _retry_state[aid] = {
                    "date": today,
                    "attempts": attempts,
                    "next_retry_ts": time.time() + RETRY_DELAY_SECONDS,
                }
                if attempts <= max_retries:
                    logger.info(
                        "账号 %s 遭遇临时异常，将于 %d 秒后第 %d/%d 次重试",
                        r.get("label") or aid,
                        RETRY_DELAY_SECONDS,
                        attempts,
                        max_retries,
                    )
            else:
                _retry_state.pop(aid, None)


def auto_loop() -> None:
    """后台定时循环：可被 _stop_event 即刻唤醒优雅退出。"""
    while not _stop_event.wait(AUTO_LOOP_INTERVAL_SECONDS):
        try:
            _auto_tick()
        except Exception as e:
            logger.warning("自动签到调度异常：%s", e)


# ----------------------------------------------------------------- HTTP 服务层

def _normalize_host(netloc: str, scheme: str = "") -> str:
    nl = str(netloc or "").strip().lower()
    if not nl:
        return ""
    if scheme == "http" and nl.endswith(":80"):
        return nl[:-3]
    if scheme == "https" and nl.endswith(":443"):
        return nl[:-4]
    return nl


def _collect_allowed_hosts(headers) -> list:
    """提取当前请求合法的目标 Host 列表（兼容 fnOS / Nginx 反向代理 X-Forwarded-Host）。"""
    out = []
    raw_host = (headers.get("Host") or "").strip()
    if raw_host:
        out.append(raw_host)
    xfh = (headers.get("X-Forwarded-Host") or "").split(",", 1)[0].strip()
    if xfh and not any(c.isspace() or c in "/\\?#@\"'" for c in xfh):
        if xfh not in out:
            out.append(xfh)
        xfp = (headers.get("X-Forwarded-Port") or "").split(",", 1)[0].strip()
        if xfp.isdigit() and ":" not in xfh.rsplit("]", 1)[-1]:
            with_port = "%s:%s" % (xfh, xfp)
            if with_port not in out:
                out.append(with_port)
    return out


def _is_same_origin(origin_or_ref: str, host_candidates) -> bool:
    if not origin_or_ref:
        return True
    hosts = [host_candidates] if isinstance(host_candidates, str) else list(host_candidates or [])
    hosts = [h.strip().lower() for h in hosts if h and h.strip()]
    if not hosts:
        return False
    try:
        parsed = urllib.parse.urlsplit(origin_or_ref)
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return False
    src = _normalize_host(parsed.netloc, scheme)
    for dst_raw in hosts:
        dst_norm = _normalize_host(dst_raw, scheme)
        if src == dst_raw or src == dst_norm:
            return True
    return False


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "wpssign/%s" % APP_VERSION

    def log_message(self, fmt, *args):
        pass

    def _send_bytes(
        self,
        code: int,
        body: bytes,
        ctype: str = "application/json; charset=utf-8",
        cache_control: str = "no-store",
        extra_headers: list = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for hk, hv in extra_headers:
                self.send_header(hk, hv)
        if self.close_connection:
            self.send_header("Connection", "close")
        # 注意：严禁加 X-Frame-Options: DENY，确保兼容 fnOS 桌面 iframe
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _json(self, obj: dict, code: int = 200, extra_headers: list = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, body, "application/json; charset=utf-8", "no-store", extra_headers=extra_headers)

    def _is_authenticated(self, cfg: dict = None) -> bool:
        c = cfg if cfg is not None else load_cfg()
        if not _is_auth_initialized(c):
            return False
        token = _extract_session_token(self.headers)
        return _validate_web_session(token)

    def _require_auth(self) -> bool:
        cfg = load_cfg()
        if self._is_authenticated(cfg):
            return True
        setup_required = not _is_auth_initialized(cfg)
        self.close_connection = True
        self._json({
            "ok": False,
            "auth_required": True,
            "setup_required": setup_required,
            "msg": "首次使用请先设置 Web 访问口令" if setup_required else "请先输入访问口令登录",
        }, 401)
        return False

    def _serve_file(self, path: str, ctype: str, cache_control: str = "no-store") -> None:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            self._json({"ok": False, "msg": "资源不存在"}, 404)
            return
        self._send_bytes(200, data, ctype, cache_control)

    def _check_origin_csrf(self) -> bool:
        allowed_hosts = _collect_allowed_hosts(self.headers)
        origin = self.headers.get("Origin")
        if origin is not None:
            if not _is_same_origin(origin, allowed_hosts):
                self.close_connection = True
                self._json({"ok": False, "msg": "跨站请求已被拒绝（Origin 同源校验失败）"}, 403)
                return False
            return True
        referer = self.headers.get("Referer")
        if referer is not None:
            if not _is_same_origin(referer, allowed_hosts):
                self.close_connection = True
                self._json({"ok": False, "msg": "跨站请求已被拒绝（Referer 同源校验失败）"}, 403)
                return False
        return True

    def _read_json_body(self, *, allow_empty_without_ct: bool = False):
        """校验写接口同源、Content-Length(<=256KB)、Content-Type 与 JSON 语法。"""
        if not self._check_origin_csrf():
            return None

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None or raw_cl == "":
            content_len = 0
        else:
            try:
                content_len = int(raw_cl)
            except ValueError:
                self.close_connection = True
                self._json({"ok": False, "msg": "无效的 Content-Length"}, 400)
                return None
            if content_len < 0:
                self.close_connection = True
                self._json({"ok": False, "msg": "无效的 Content-Length"}, 400)
                return None

        if content_len > MAX_BODY_BYTES:
            self.close_connection = True
            self._json({"ok": False, "msg": "请求体超过 256KB 上限"}, 413)
            return None

        ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if not (allow_empty_without_ct and content_len == 0):
            if ct != "application/json":
                self.close_connection = True
                self._json({"ok": False, "msg": "写接口要求 Content-Type: application/json"}, 415)
                return None

        if content_len == 0:
            return {}

        raw = self.rfile.read(content_len)
        if len(raw) > MAX_BODY_BYTES:
            self._json({"ok": False, "msg": "请求体超过 256KB 上限"}, 413)
            return None

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json({"ok": False, "msg": "请求体不是有效的 JSON 格式"}, 400)
            return None
        if not isinstance(data, dict):
            self._json({"ok": False, "msg": "JSON 请求体必须为对象"}, 400)
            return None
        return data

    # -------------------------------------------------------------- GET

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path in ("/", "/index.html"):
            self._serve_file(INDEX_FILE, "text/html; charset=utf-8", "no-store")
            return

        if path in ("/images/icon_64.png", "/icon_64.png"):
            self._serve_file(os.path.join(IMAGES_DIR, "icon_64.png"), "image/png", "public, max-age=3600")
            return

        if path in ("/images/icon_256.png", "/icon_256.png"):
            self._serve_file(os.path.join(IMAGES_DIR, "icon_256.png"), "image/png", "public, max-age=3600")
            return

        # 免鉴权健康探活（供 cmd/main 与外部监控检查服务归属，不含任何敏感数据）
        if path == "/api/health":
            self._json({
                "ok": True,
                "app": "wpssign",
                "version": APP_VERSION,
            })
            return

        # 免鉴权认证状态查询（供前端决定渲染首次设口令页、锁屏登录页还是主界面；不含任何业务数据）
        if path == "/api/auth/status":
            cfg = load_cfg()
            initialized = _is_auth_initialized(cfg)
            self._json({
                "ok": True,
                "auth_enabled": True,
                "setup_required": not initialized,
                "authenticated": self._is_authenticated(cfg),
                "app_name": APP_NAME,
                "version": APP_VERSION,
            })
            return

        if not self._require_auth():
            return

        if path in ("/api/changelog", "/api/version"):
            self._json({
                "ok": True,
                "version": APP_VERSION,
                "app_name": APP_NAME,
                "feedback_email": FEEDBACK_EMAIL,
                "repo_url": REPO_URL,
                "changelog": read_changelog(),
            })
            return

        if path == "/api/state":
            cfg = load_cfg()
            today = _today_str()
            running_ids = _get_running_ids()
            self._json({
                "ok": True,
                "version": APP_VERSION,
                "app_name": APP_NAME,
                "feedback_email": FEEDBACK_EMAIL,
                "repo_url": REPO_URL,
                "points_mall_url": wps_api.POINTS_MALL_DEFAULT_URL,
                "auth_enabled": True,
                "today": today,
                "auto_sign": bool(cfg.get("auto_sign")),
                "auto_time": cfg.get("auto_time") or "07:30",
                "next_run_text": _compute_next_run_text(cfg),
                "tasks_config": cfg.get("tasks_config") or dict(wps_api.DEFAULT_TASKS_CONFIG),
                "notify": notifier.sanitize_notify_for_ui(cfg.get("notify") or {}),
                "retry_count": int(cfg.get("retry_count") or 0),
                "running_job": _get_running_job_snapshot(),
                "running_jobs": _get_running_jobs_snapshot(),
                "accounts": [_account_view(a, today, running_ids) for a in (cfg.get("accounts") or [])],
                "recent_logs": get_recent_logs(),
            })
            return

        if path == "/api/login/qr/image":
            # 严禁客户端传入任意 URL 参数
            if "url" in qs:
                self._json({"ok": False, "msg": "禁止传入外部 URL 参数"}, 400)
                return
            sid = (qs.get("sid") or [""])[0].strip()
            if not sid or _qr_manager is None:
                self._json({"ok": False, "msg": "缺少有效的会话标识 sid"}, 400)
                return
            img_bytes, ctype, err = _qr_manager.get_qr_image(sid)
            if not img_bytes or not ctype:
                self._json({"ok": False, "msg": err or "获取二维码图片失败"}, 404)
                return
            self._send_bytes(200, img_bytes, ctype, "no-store")
            return

        if path == "/api/login/qr/poll":
            sid = (qs.get("sid") or [""])[0].strip()
            if not sid or _qr_manager is None:
                self._json({"ok": False, "state": "error", "msg": "缺少有效的会话标识 sid"}, 400)
                return
            res = _qr_manager.poll_session(sid, consume=True, include_secret=False)
            self._json(res)
            return

        if path.startswith("/api/accounts/") and path.endswith("/vip_mall"):
            acc_id = urllib.parse.unquote(path[len("/api/accounts/"):-len("/vip_mall")]).strip()
            cfg = load_cfg()
            acc = _find_account(cfg, acc_id)
            if not acc:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return
            uid = str(acc.get("uid") or "").strip()
            cookie = str(acc.get("cookie") or "").strip()
            if not cookie or not uid or not uid.isdigit():
                self._json({"ok": False, "msg": "账号凭据不完整，请重新扫码"}, 400)
                return
            try:
                client = wps_api.WpsClient(cookie, user_id=int(uid))
                overview = client.get_vip_mall_overview()
            except Exception as e:
                self._json({"ok": False, "msg": "查询官方积分商城失败：%s" % e}, 500)
                return

            # 同步只读资产（积分、月底过期积分、会员态、7 天打卡进度）到本地配置
            def _sync_mall(c):
                target_a = _find_account(c, acc_id)
                if not target_a:
                    return
                _apply_profile_extras(target_a, overview)

            update_cfg(_sync_mall)
            self._json({
                "ok": True,
                "account_id": acc_id,
                "account_label": acc.get("label") or acc.get("nickname") or "账号",
                **overview,
            })
            return

        if path.startswith("/api/jobs/"):
            job_id = urllib.parse.unquote(path[len("/api/jobs/"):]).strip()
            job = _get_job_snapshot(job_id)
            if not job:
                self._json({"ok": False, "msg": "任务不存在或已过期"}, 404)
                return
            self._json({"ok": True, **job})
            return

        self._json({"ok": False, "msg": "接口不存在"}, 404)

    # -------------------------------------------------------------- POST

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        # 未登录拦截：除首次初始化口令与登录/登出外，其余全部管理与业务写接口均强制鉴权
        if path not in ("/api/auth/setup", "/api/auth/login", "/api/auth/logout"):
            if not self._require_auth():
                return

        body = self._read_json_body()
        if body is None:
            return

        # 0. Web 访问口令首次初始化 / 登录 / 登出 / 修改（默认强制开启，不可关闭）
        if path == "/api/auth/setup":
            if _is_auth_initialized(load_cfg()):
                self._json({"ok": False, "msg": "访问口令已设置，请直接使用口令登录"}, 403)
                return
            new_pwd = str(body.get("new_password") or "")
            if len(new_pwd) < 6 or len(new_pwd) > 128:
                self._json({"ok": False, "msg": "访问口令长度需在 6 至 128 个字符之间"}, 400)
                return
            pw_hash, pw_salt = _hash_password(new_pwd)
            holder = {"conflict": False}

            def _init_auth(c):
                if _is_auth_initialized(c):
                    holder["conflict"] = True
                    return
                c["auth"] = {
                    "enabled": True,
                    "password_hash": pw_hash,
                    "password_salt": pw_salt,
                }

            update_cfg(_init_auth)
            if holder["conflict"]:
                self._json({"ok": False, "msg": "访问口令已设置，请直接使用口令登录"}, 403)
                return
            tok = _create_web_session()
            _clear_web_sessions(keep_token=tok)
            cookie_hdr = _build_session_cookie_header(tok, self.headers)
            logger.info("首次 Web 访问口令初始化成功")
            self._json(
                {
                    "ok": True,
                    "auth_enabled": True,
                    "setup_required": False,
                    "authenticated": True,
                    "msg": "访问口令设置成功，已自动登录",
                },
                200,
                extra_headers=[cookie_hdr],
            )
            return

        if path == "/api/auth/login":
            cfg = load_cfg()
            auth_cfg = cfg.get("auth") or {}
            if not _is_auth_initialized(cfg):
                self._json({
                    "ok": False,
                    "setup_required": True,
                    "msg": "尚未设置访问口令，请先完成首次口令初始化",
                }, 400)
                return
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not _check_login_rate_limit(client_ip):
                self._json({
                    "ok": False,
                    "msg": "口令错误次数过多，请 60 秒后再试",
                }, 429)
                return
            pwd = str(body.get("password") or "")
            if not pwd or not _verify_password(pwd, auth_cfg):
                _record_login_failure(client_ip)
                logger.warning("Web 访问口令验证失败 ip=%s", client_ip)
                self._json({"ok": False, "msg": "访问口令错误，请重试"}, 401)
                return
            _clear_login_failures(client_ip)
            tok = _create_web_session()
            cookie_hdr = _build_session_cookie_header(tok, self.headers)
            logger.info("Web 访问口令登录成功 ip=%s", client_ip)
            self._json(
                {"ok": True, "auth_enabled": True, "setup_required": False, "authenticated": True, "msg": "验证通过"},
                200,
                extra_headers=[cookie_hdr],
            )
            return

        if path == "/api/auth/logout":
            tok = _extract_session_token(self.headers)
            _revoke_web_session(tok)
            clear_hdr = _build_session_cookie_header("", self.headers, clear=True)
            self._json({"ok": True, "msg": "已退出登录"}, 200, extra_headers=[clear_hdr])
            return

        if path == "/api/auth/password":
            action = str(body.get("action") or "set").strip().lower()
            cfg = load_cfg()
            auth_cfg = cfg.get("auth") or {}
            current_pwd = str(body.get("current_password") or "")

            if action == "disable":
                self._json({
                    "ok": False,
                    "msg": "为保障账号与配置安全，Web 访问口令保护默认始终开启，不可关闭",
                }, 400)
                return

            if action == "set":
                new_pwd = str(body.get("new_password") or "")
                if len(new_pwd) < 6 or len(new_pwd) > 128:
                    self._json({"ok": False, "msg": "新口令长度需在 6 至 128 个字符之间"}, 400)
                    return
                if not current_pwd or not _verify_password(current_pwd, auth_cfg):
                    self._json({"ok": False, "msg": "当前口令不正确，无法修改"}, 400)
                    return
                pw_hash, pw_salt = _hash_password(new_pwd)

                def _update_auth(c):
                    c["auth"] = {
                        "enabled": True,
                        "password_hash": pw_hash,
                        "password_salt": pw_salt,
                    }

                update_cfg(_update_auth)
                new_tok = _create_web_session()
                _clear_web_sessions(keep_token=new_tok)
                cookie_hdr = _build_session_cookie_header(new_tok, self.headers)
                logger.info("Web 访问口令已修改")
                self._json(
                    {
                        "ok": True,
                        "auth_enabled": True,
                        "authenticated": True,
                        "msg": "访问口令已修改（其他设备需重新登录）",
                    },
                    200,
                    extra_headers=[cookie_hdr],
                )
                return

            self._json({"ok": False, "msg": "不支持的操作类型（仅支持 set）"}, 400)
            return

        # 1. 手动导入 / 添加账号（支持 Copy as cURL 与仅 wps_sid 自动补全）
        if path == "/api/accounts":
            raw_cookie = str(body.get("cookie") or "").strip()
            req_label = str(body.get("label") or "").strip()[:30]
            if not raw_cookie:
                self._json({"ok": False, "msg": "请先粘贴 Copy as cURL 或 Cookie 内容"}, 400)
                return
            ok, extracted = wps_auth.normalize_and_extract_cookie(raw_cookie, auto_enrich=True)
            if not ok:
                self._json({"ok": False, "msg": str(extracted)}, 400)
                return

            uid = str(extracted.get("uid") or "").strip()
            cookie_norm = str(extracted.get("cookie") or "").strip()
            nickname = str(extracted.get("nickname") or "").strip()

            # 只读验活并补齐积分/连续天数/昵称
            profile = {}
            try:
                client = wps_api.WpsClient(cookie_norm, user_id=int(uid))
                profile = client.get_profile()
            except Exception as e:
                profile = {"valid": None, "reason": "验活跳过：%s" % e}

            if profile.get("nickname") and not nickname:
                nickname = str(profile["nickname"]).strip()

            now_hm = datetime.now().strftime("%Y-%m-%d %H:%M")
            res_holder = {"account": None, "updated": False}

            def _apply(c):
                same = _find_account_by_uid(c, uid)
                if same is not None:
                    same["cookie"] = cookie_norm
                    if req_label:
                        same["label"] = req_label
                    if nickname:
                        same["nickname"] = nickname
                    _apply_profile_extras(same, profile)
                    if profile.get("days"):
                        same["days"] = int(profile["days"])
                    if isinstance(profile.get("valid"), bool):
                        same["valid"] = profile["valid"]
                        same["valid_reason"] = str(profile.get("reason") or "")
                    same["last_check"] = now_hm
                    same["last_expire_notify_date"] = ""
                    res_holder["account"] = copy.deepcopy(same)
                    res_holder["updated"] = True
                    return

                acc = _normalize_account({
                    "id": secrets.token_hex(8),
                    "label": req_label or nickname or _next_label(c),
                    "uid": uid,
                    "nickname": nickname,
                    "cookie": cookie_norm,
                    "valid": profile.get("valid") if isinstance(profile.get("valid"), bool) else True,
                    "valid_reason": str(profile.get("reason") or ""),
                    "last_check": now_hm,
                    "last_integral": profile.get("integral"),
                    "month_expire": profile.get("month_expire"),
                    "mall_url": profile.get("mall_url") if wps_api.is_safe_wps_portal_url(profile.get("mall_url")) else wps_api.POINTS_MALL_DEFAULT_URL,
                    "days": int(profile.get("days") or 0),
                })
                _apply_profile_extras(acc, profile)
                c.setdefault("accounts", []).append(acc)
                res_holder["account"] = copy.deepcopy(acc)
                res_holder["updated"] = False

            update_cfg(_apply)
            acc_saved = res_holder["account"]
            logger.info(
                "手动%s账号 id=%s uid=%s valid=%s",
                "更新" if res_holder["updated"] else "添加",
                acc_saved["id"],
                uid,
                acc_saved.get("valid"),
            )
            if acc_saved.get("valid") is False:
                msg = (
                    "账号已%s（UID %s），但检测到当前 Cookie 已失效，请重新扫码或粘贴最新有效凭据"
                    % ("更新" if res_holder["updated"] else "导入", uid)
                )
            else:
                msg = (
                    "已识别相同账号（UID %s），原地更新登录态成功" % uid
                    if res_holder["updated"]
                    else "账号添加成功（UID %s）" % uid
                )
            self._json({
                "ok": True,
                "account": _account_view(acc_saved),
                "updated": res_holder["updated"],
                "msg": msg,
            })
            return

        # 2. 扫码登录控制接口
        if path == "/api/login/qr/start":
            if _qr_manager is None:
                self._json({"ok": False, "msg": "扫码服务未初始化"}, 500)
                return
            channel = str(body.get("channel") or "wps_app").strip().lower()
            account_id = str(body.get("account_id") or "").strip()
            label = str(body.get("label") or "").strip()[:30]
            if account_id:
                cfg = load_cfg()
                if _find_account(cfg, account_id) is None:
                    self._json({"ok": False, "msg": "目标账号不存在"}, 404)
                    return
            res = _qr_manager.start_session(channel=channel, account_id=account_id, label=label)
            self._json(res, 200 if res.get("ok") else 400)
            return

        if path == "/api/login/qr/select":
            if _qr_manager is None:
                self._json({"ok": False, "msg": "扫码服务未初始化"}, 500)
                return
            sid = str(body.get("sid") or "").strip()
            uid = str(body.get("uid") or "").strip()
            if not sid or not uid:
                self._json({"ok": False, "msg": "缺少会话标识 sid 或目标 uid"}, 400)
                return
            res = _qr_manager.select_account(sid, uid, include_secret=False)
            self._json(res)
            return

        if path == "/api/login/qr/cancel":
            if _qr_manager is not None:
                sid = str(body.get("sid") or "").strip()
                if sid:
                    _qr_manager.cancel_session(sid)
            self._json({"ok": True})
            return

        # 3. 有效性检测（单号或全量，并发探测后单次原子写回）
        if path == "/api/check_valid" or path.startswith("/api/check_valid/"):
            target_id = (
                urllib.parse.unquote(path[len("/api/check_valid/"):]).strip()
                if path.startswith("/api/check_valid/")
                else str(body.get("account_id") or "").strip()
            )
            cfg = load_cfg()
            accounts = cfg.get("accounts") or []
            if target_id:
                acc = _find_account(cfg, target_id)
                if not acc:
                    self._json({"ok": False, "msg": "账号不存在"}, 404)
                    return
                res = _check_single_account_readonly(acc)
                _apply_validity_results([res])
                self._json({"ok": True, "result": res, "results": [res]})
                return

            if not accounts:
                self._json({"ok": True, "results": [], "msg": "暂无账号"})
                return

            results = [None] * len(accounts)

            def _worker(idx, item):
                results[idx] = _check_single_account_readonly(item)

            threads = []
            for idx, item in enumerate(accounts):
                t = threading.Thread(target=_worker, args=(idx, item), daemon=True)
                t.start()
                threads.append(t)
            for t in threads:
                t.join(timeout=45)
            valid_results = [r for r in results if r is not None]
            _apply_validity_results(valid_results)
            self._json({"ok": True, "results": valid_results})
            return

        # 4. 异步签到接口（原子防并发竞态）
        if path == "/api/checkin/all":
            cfg = load_cfg()
            accounts = cfg.get("accounts") or []
            if not accounts:
                self._json({"ok": False, "msg": "尚未添加任何账号"}, 400)
                return
            acc_ids = [a["id"] for a in accounts if a.get("id")]
            job, conflict = start_async_checkin(
                acc_ids,
                "manual_all",
                notify_title="手动一键签到",
                reject_if_any_running=True,
            )
            if job is None:
                self._json({
                    "ok": False,
                    "job_id": (conflict or {}).get("job_id") or "",
                    "status": "running",
                    "msg": "当前已有签到任务正在执行中，请等待完成后再试",
                }, 409)
                return
            self._json({"ok": True, "job_id": job["job_id"], "status": "running"})
            return

        if path.startswith("/api/checkin/"):
            acc_id = urllib.parse.unquote(path[len("/api/checkin/"):]).strip()
            cfg = load_cfg()
            if _find_account(cfg, acc_id) is None:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return
            job, conflict = start_async_checkin(
                [acc_id],
                "manual_one",
                reject_if_account_busy=True,
            )
            if job is None:
                self._json({
                    "ok": False,
                    "job_id": (conflict or {}).get("job_id") or "",
                    "msg": "该账号正在签到中，请稍候",
                }, 409)
                return
            self._json({"ok": True, "job_id": job["job_id"], "status": "running"})
            return

        # 4b. 手动二次确认直兑 WPS 纯积分（0 元）会员（绝不自动触发，仅用户主动确认）
        if path.startswith("/api/accounts/") and path.endswith("/vip_exchange"):
            acc_id = urllib.parse.unquote(path[len("/api/accounts/"):-len("/vip_exchange")]).strip()
            if body.get("confirm") is not True:
                self._json({"ok": False, "msg": "兑换操作必须经用户显式二次确认（confirm=true）"}, 400)
                return
            try:
                goods_id = int(body.get("goods_id") or 0)
            except (TypeError, ValueError):
                goods_id = 0
            if goods_id <= 0:
                self._json({"ok": False, "msg": "请选择要兑换的 WPS 会员商品"}, 400)
                return
            cfg = load_cfg()
            acc = _find_account(cfg, acc_id)
            if not acc:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return
            uid = str(acc.get("uid") or "").strip()
            cookie = str(acc.get("cookie") or "").strip()
            if not cookie or not uid or not uid.isdigit():
                self._json({"ok": False, "msg": "账号登录凭据不完整，请重新扫码"}, 400)
                return

            acc_lock = _get_account_lock(acc_id)
            if not acc_lock.acquire(blocking=False):
                self._json({"ok": False, "msg": "该账号正在执行签到或兑换任务，请稍候再试"}, 409)
                return
            try:
                client = wps_api.WpsClient(cookie, user_id=int(uid))
                res = client.exchange_vip_goods(goods_id)
                if res.get("ok"):
                    def _apply_ex(c):
                        a = _find_account(c, acc_id)
                        if not a:
                            return
                        if res.get("integral") is not None:
                            a["last_integral"] = res["integral"]
                        if res.get("month_expire") is not None:
                            a["month_expire"] = res["month_expire"]
                        vs = res.get("vip_status")
                        if isinstance(vs, dict) and vs.get("ok"):
                            a["vip_active"] = bool(vs.get("is_vip"))
                            a["vip_name"] = str(vs.get("vip_name") or "")
                            a["vip_expire_date"] = str(vs.get("expire_date") or "")

                    update_cfg(_apply_ex)
                    logger.info(
                        "用户手动直兑 WPS 会员成功 id=%s goods_id=%d goods=%s cost=%s",
                        acc_id,
                        goods_id,
                        res.get("goods_name") or "",
                        res.get("cost_rice"),
                    )
                else:
                    logger.info(
                        "用户手动直兑 WPS 会员未完成 id=%s goods_id=%d need_sms=%s msg=%s",
                        acc_id,
                        goods_id,
                        bool(res.get("need_sms")),
                        res.get("msg") or "",
                    )
                self._json(res, 200)
            except Exception as e:
                self._json({"ok": False, "need_official_page": True, "msg": "兑换请求异常：%s" % e}, 500)
            finally:
                acc_lock.release()
            return

        # 5. 设置更新（部分字段即时保存 + 严格校验 + 三态推送脱敏合并）
        if path == "/api/settings":
            new_time = None
            if "auto_time" in body:
                new_time = _parse_hhmm(body.get("auto_time"))
                if not new_time:
                    self._json({"ok": False, "msg": "定时时间格式应为 HH:MM（如 07:30）"}, 400)
                    return
            elif isinstance(body.get("auto"), dict) and "time" in body["auto"]:
                new_time = _parse_hhmm(body["auto"].get("time"))
                if not new_time:
                    self._json({"ok": False, "msg": "定时时间格式应为 HH:MM（如 07:30）"}, 400)
                    return

            new_retry = None
            if "retry_count" in body:
                try:
                    new_retry = int(body["retry_count"])
                except (TypeError, ValueError):
                    self._json({"ok": False, "msg": "重试次数必须为 0~3 的整数"}, 400)
                    return
                if not (0 <= new_retry <= 3):
                    self._json({"ok": False, "msg": "重试次数必须在 0~3 之间"}, 400)
                    return

            if isinstance(body.get("tasks_config"), dict):
                cur_cfg_for_tasks = load_cfg()
                preview_tasks = dict(cur_cfg_for_tasks.get("tasks_config") or wps_api.DEFAULT_TASKS_CONFIG)
                for k in wps_api.DEFAULT_TASKS_CONFIG:
                    if k in body["tasks_config"]:
                        preview_tasks[k] = bool(body["tasks_config"][k])
                if not any(preview_tasks.values()):
                    self._json({"ok": False, "msg": "请至少保留开启 1 项每日积分任务"}, 400)
                    return

            notify_patch = None
            if isinstance(body.get("notify"), dict):
                notify_patch = dict(body["notify"])
            elif isinstance(body.get("wecom"), dict):
                # 兼容旧版 wecom 字段
                notify_patch = {
                    "channel": "wecom",
                    "enabled": bool(body["wecom"].get("enabled")),
                    "target": str(body["wecom"].get("webhook") or "").strip(),
                }

            # 若用户填写了新的推送目标，先执行 SSRF 与格式白名单校验
            if notify_patch is not None:
                cur_cfg = load_cfg()
                merged_preview = notifier.merge_notify_config(cur_cfg.get("notify") or {}, notify_patch)
                if "channel" in notify_patch:
                    ch_in = str(notify_patch.get("channel") or "").strip().lower()
                    if ch_in not in notifier.SUPPORTED_CHANNELS:
                        self._json({"ok": False, "msg": "不支持的推送渠道：%s" % ch_in}, 400)
                        return
                supplied_target = str(notify_patch.get("target") or notify_patch.get("webhook") or "").strip()
                if supplied_target:
                    ok_v, norm_or_err = notifier.validate_notify_target(
                        merged_preview["channel"], supplied_target, resolve_dns=True
                    )
                    if not ok_v:
                        self._json({"ok": False, "msg": norm_or_err}, 400)
                        return
                    notify_patch["target"] = norm_or_err

            def _apply(c):
                if "auto_sign" in body:
                    c["auto_sign"] = bool(body["auto_sign"])
                elif isinstance(body.get("auto"), dict) and "enabled" in body["auto"]:
                    c["auto_sign"] = bool(body["auto"]["enabled"])
                if new_time is not None:
                    c["auto_time"] = new_time
                if new_retry is not None:
                    c["retry_count"] = new_retry
                if isinstance(body.get("tasks_config"), dict):
                    merged_tasks = dict(c.get("tasks_config") or wps_api.DEFAULT_TASKS_CONFIG)
                    for k in wps_api.DEFAULT_TASKS_CONFIG:
                        if k in body["tasks_config"]:
                            merged_tasks[k] = bool(body["tasks_config"][k])
                    c["tasks_config"] = merged_tasks
                if notify_patch is not None:
                    c["notify"] = notifier.merge_notify_config(c.get("notify") or {}, notify_patch)

            updated_cfg = update_cfg(_apply)
            logger.info("配置已更新 auto_sign=%s auto_time=%s", updated_cfg["auto_sign"], updated_cfg["auto_time"])
            self._json({
                "ok": True,
                "auto_sign": updated_cfg["auto_sign"],
                "auto_time": updated_cfg["auto_time"],
                "next_run_text": _compute_next_run_text(updated_cfg),
                "retry_count": updated_cfg["retry_count"],
                "tasks_config": updated_cfg["tasks_config"],
                "notify": notifier.sanitize_notify_for_ui(updated_cfg["notify"]),
            })
            return

        # 6. 测试推送（兼容临时参数或已存配置，真实返回结果）
        if path in ("/api/notify/test", "/api/test_wecom"):
            cfg = load_cfg()
            saved = dict(cfg.get("notify") or notifier.DEFAULT_NOTIFY_CONFIG)
            ch = str(body.get("channel") or ("wecom" if path == "/api/test_wecom" and not body.get("channel") else saved.get("channel")) or "wecom").strip().lower()
            raw_target = str(body.get("target") or body.get("webhook") or "").strip()
            raw_secret = str(body.get("dingtalk_secret") or "").strip()

            if not raw_target:
                if saved.get("channel") == ch and saved.get("target"):
                    raw_target = saved["target"]
                else:
                    self._json({"ok": False, "msg": "请先填写推送地址或密钥"}, 400)
                    return

            if ch == "dingtalk" and not raw_secret and saved.get("channel") == "dingtalk":
                raw_secret = saved.get("dingtalk_secret") or ""

            ok_v, norm_or_err = notifier.validate_notify_target(ch, raw_target, resolve_dns=True)
            if not ok_v:
                self._json({"ok": False, "msg": norm_or_err}, 400)
                return

            test_cfg = {
                "channel": ch,
                "target": norm_or_err,
                "dingtalk_secret": raw_secret,
            }
            ok, msg = notifier.send_notification(
                test_cfg,
                "%s · 测试推送" % APP_NAME,
                "发送时间：%s\n看到此消息说明通知通道已配置成功。" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )
            self._json({"ok": ok, "msg": msg})
            return

        self._json({"ok": False, "msg": "接口不存在"}, 404)

    # -------------------------------------------------------------- PUT

    def do_PUT(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not self._require_auth():
            return
        body = self._read_json_body()
        if body is None:
            return

        if path.startswith("/api/accounts/"):
            acc_id = urllib.parse.unquote(path[len("/api/accounts/"):]).strip()
            cfg = load_cfg()
            existing = _find_account(cfg, acc_id)
            if existing is None:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return

            has_label = "label" in body
            has_cookie = "cookie" in body and str(body.get("cookie") or "").strip() != ""
            if not has_label and not has_cookie:
                self._json({"ok": False, "msg": "请提供要修改的备注名或新的 Cookie"}, 400)
                return

            new_label = None
            if has_label:
                new_label = str(body.get("label") or "").strip()
                if not new_label:
                    self._json({"ok": False, "msg": "备注名不能为空"}, 400)
                    return
                if len(new_label) > 30:
                    self._json({"ok": False, "msg": "备注名不能超过 30 个字"}, 400)
                    return

            extracted = None
            profile = {}
            if has_cookie:
                ok, res = wps_auth.normalize_and_extract_cookie(str(body.get("cookie")), auto_enrich=True)
                if not ok:
                    self._json({"ok": False, "msg": str(res)}, 400)
                    return
                extracted = res
                new_uid = str(extracted.get("uid") or "").strip()
                old_uid = str(existing.get("uid") or "").strip()
                if old_uid and new_uid and old_uid != new_uid:
                    self._json({
                        "ok": False,
                        "msg": "新 Cookie 所属账号（UID %s）与原账号（UID %s）不一致，已阻止覆盖以防串号"
                        % (new_uid, old_uid),
                    }, 400)
                    return
                try:
                    client = wps_api.WpsClient(extracted["cookie"], user_id=int(new_uid))
                    profile = client.get_profile()
                except Exception as e:
                    profile = {"valid": None, "reason": "验活跳过：%s" % e}

            now_hm = datetime.now().strftime("%Y-%m-%d %H:%M")
            holder = {"account": None, "not_found": False, "uid_mismatch": ""}

            def _apply(c):
                a = _find_account(c, acc_id)
                if a is None:
                    holder["not_found"] = True
                    return
                if extracted is not None:
                    new_uid = str(extracted.get("uid") or "").strip()
                    old_uid = str(a.get("uid") or "").strip()
                    if old_uid and new_uid and old_uid != new_uid:
                        holder["uid_mismatch"] = "UID 不一致（原 %s，新 %s）" % (old_uid, new_uid)
                        return
                    a["uid"] = new_uid
                    a["cookie"] = extracted["cookie"]
                    nick = str(extracted.get("nickname") or profile.get("nickname") or "").strip()
                    if nick:
                        a["nickname"] = nick
                    _apply_profile_extras(a, profile)
                    if profile.get("days"):
                        a["days"] = int(profile["days"])
                    if isinstance(profile.get("valid"), bool):
                        a["valid"] = profile["valid"]
                        a["valid_reason"] = str(profile.get("reason") or "")
                    else:
                        a["valid"] = True
                        a["valid_reason"] = ""
                    a["last_check"] = now_hm
                    a["last_expire_notify_date"] = ""
                if new_label is not None:
                    a["label"] = new_label
                holder["account"] = copy.deepcopy(a)

            update_cfg(_apply)
            if holder["not_found"]:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return
            if holder["uid_mismatch"]:
                self._json({"ok": False, "msg": holder["uid_mismatch"]}, 400)
                return

            if has_cookie and holder["account"].get("valid") is False:
                put_msg = "凭据已写入，但检测到该 Cookie 当前已失效，请重新扫码或更换最新 Cookie"
            else:
                put_msg = "账号凭据已更新" if has_cookie else "备注名已修改"
            self._json({
                "ok": True,
                "account": _account_view(holder["account"]),
                "msg": put_msg,
            })
            return

        self._json({"ok": False, "msg": "接口不存在"}, 404)

    # -------------------------------------------------------------- DELETE

    def do_DELETE(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not self._require_auth():
            return
        body = self._read_json_body(allow_empty_without_ct=True)
        if body is None:
            return

        if path.startswith("/api/accounts/"):
            acc_id = urllib.parse.unquote(path[len("/api/accounts/"):]).strip()
            stat = {"removed": 0}

            def _apply(c):
                before = len(c.get("accounts") or [])
                c["accounts"] = [a for a in (c.get("accounts") or []) if a.get("id") != acc_id]
                stat["removed"] = before - len(c["accounts"])

            update_cfg(_apply)
            if not stat["removed"]:
                self._json({"ok": False, "msg": "账号不存在"}, 404)
                return
            with _retry_lock:
                _retry_state.pop(acc_id, None)
            logger.info("已删除账号 id=%s", acc_id)
            self._json({"ok": True, "msg": "账号已删除"})
            return

        self._json({"ok": False, "msg": "接口不存在"}, 404)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def init_runtime(config_file: str) -> None:
    """初始化配置路径、进程 umask、日志系统与扫码管理器（便于启动与测试复用）。"""
    global CONFIG_FILE, _qr_manager
    try:
        os.umask(0o077)
    except Exception:
        pass
    CONFIG_FILE = os.path.abspath(config_file)
    _stop_event.clear()
    reset_cfg_cache()
    _reset_auth_runtime()
    with _jobs_lock:
        _jobs.clear()
        _running_job_ids.clear()
    with _retry_lock:
        _retry_state.clear()
    setup_logging(CONFIG_FILE)
    load_cfg()
    if _qr_manager is not None:
        try:
            _qr_manager.shutdown()
        except Exception:
            pass
    _qr_manager = wps_auth.QrLoginManager(on_login_success=_upsert_account_from_auth)


def main() -> int:
    ap = argparse.ArgumentParser(description=APP_NAME)
    ap.add_argument("--port", type=int, default=8393)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--config", required=True)
    args = ap.parse_args()

    init_runtime(args.config)

    srv = ReusableThreadingHTTPServer((args.bind, args.port), Handler)
    shutting_down = threading.Event()

    def _on_signal(signum, _frame):
        if shutting_down.is_set():
            return
        shutting_down.set()
        logger.info("收到退出信号 (%s)，正在优雅停止服务…", signum)
        _stop_event.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    auto_thread = threading.Thread(target=auto_loop, daemon=True)
    auto_thread.start()

    # 启动后对缺少昵称或连续天数的存量有效账号做一次静默资料补齐
    for acc_item in (load_cfg().get("accounts") or []):
        if acc_item.get("valid") is not False and acc_item.get("id"):
            if not acc_item.get("nickname") or (acc_item.get("last_sign_status") == "ok" and not acc_item.get("days")):
                _profile_refresh_async(acc_item["id"])

    logger.info("%s v%s 已启动：http://%s:%d", APP_NAME, APP_VERSION, args.bind, args.port)
    print("%s v%s 已启动: http://%s:%d" % (APP_NAME, APP_VERSION, args.bind, args.port), flush=True)

    try:
        srv.serve_forever(poll_interval=0.5)
    finally:
        _stop_event.set()
        if _qr_manager is not None:
            try:
                _qr_manager.shutdown()
            except Exception:
                pass
        try:
            srv.server_close()
        except Exception:
            pass
        logger.info("服务已安全退出")
        for h in list(logger.handlers):
            try:
                h.flush()
                h.close()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
