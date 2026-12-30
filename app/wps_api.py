#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WPS 签到与多渠道积分福利业务层 - 纯 Python 标准库，零第三方依赖。

核心能力（全部直连 WPS 官方域名，无第三方中转，严守「只增不耗」与零风控绕过原则）：
  1. 任务中心基础签到（RSA + AES-CBC 本地加密）与日常任务（按 task_event 精准分流）
  2. 任务中心免费抽奖（严格仅免费 times > 0 执行，单轮上限 20 次）
  3. 天天领福利（tiance 动态发现入口 + 兜底，含 7 天碎片打卡领会员、会员试用瓜分报名、独立免费抽奖）
  4. WPS 灵犀每日签到领智点（官方无任务/活动下线时静默跳过）
  5. 只读验活与资产查询（page_info + user_stat + month_info）
"""
import base64
import copy
import datetime
import json
import re
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

import wps_crypto

UA = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0'
)

BASE_ACT = 'https://personal-act.wps.cn'
BASE_BUS = 'https://personal-bus.wps.cn'
TIANCE_MARKET_URL = 'https://tiance.wps.cn/dce/exec/api/market/activity'
LINGXI_BASES = ('https://lingxi.wps.cn', 'https://lingxi.kdocs.cn')

# 任务中心默认活动入口（支持从 page_info 动态提取组件编号，以下仅作为兜底）
ACTIVITY = 'HD2025031821201822'
PAGE = 'YM2025040908558269'
FILTER_PARAMS = {
    'cs_from': 'web_vipcenter_banner_inpublic',
    'mk_key': '4b9deqIfqNO3KCZrgH17WPH1kdzMoKUEvya',
    'position': 'pc_aty_ban3_kaixue_test_b',
}
CU = {
    'activity_number': ACTIVITY,
    'page_number': PAGE,
    'component_number': 'ZJ2025040709458367',
    'component_node_id': 'FN1744160180RthG',
    'filter_params': FILTER_PARAMS,
}
CU_LOTTERY = dict(CU)
CU_LOTTERY['component_number'] = 'ZJ2025092916516585'
CU_LOTTERY['component_node_id'] = 'FN1762345949vdR1'

# 天天领福利动态入口探测渠道及兜底入口
TIANCE_BENEFIT_CHANNELS = (
    {'channel_code': 'AUTOPCHYZXYYHD3737', 'platform': 8, 'version': '0.0.0.0'},
    {
        'channel_code': 'HYGW5004,GWHD5002',
        'version': '',
        'platform': 8,
        'device': 1,
        'hdid': '',
        'filter_info': {},
    },
)
BENEFIT_FALLBACK_PORTALS = (
    {
        'activity_number': 'HD2025031721339450',
        'page_number': 'YM2025041115554241',
        'filter_params': {},
        'title': '天天领福利',
    },
    {
        'activity_number': 'HD2025031721339450',
        'page_number': 'YM2025031721331326',
        'filter_params': {},
        'title': '天天领福利',
    },
)
BENEFIT_TARGET_POSITIONS = {
    'pc_vip_fuli', 'pc_nvc_fuli', 'ad_ucsty_flzx', 'pc_fuli', 'fuli_center',
}
BENEFIT_TARGET_TITLES = ('天天领福利', '福利中心', '每日领福利')

# 统一 4 项任务配置默认值（与全局契约严格一致）
DEFAULT_TASKS_CONFIG: Dict[str, bool] = {
    'sign_and_tasks': True,
    'task_lottery': True,
    'daily_benefits': True,
    'lingxi_checkin': True,
}

# 安全上限与过滤策略
MAX_LOTTERY_DRAWS = 20

# 明确不可/不应由自动化执行的 task_event
SKIP_EVENTS = {
    'trade',             # 付费消费/开会员
    'invite',            # 邀请好友助力
    'auth',              # 学生认证等实名认证
    'exchange_traffic',  # 跳苏宁/微博/喜马拉雅等第三方拉新广告
}
# 保守跳过需要客户端原生回调/推送授权的事件，避免日志大面积无效报错
CONSERVATIVE_SKIP_EVENTS = {
    'desktop_install',   # 添加桌面小组件
    'desktop_visit',     # 从桌面小组件来访
    'subscribe',         # 客户端/小程序消息订阅弹窗
}
# 标题关键词双保险（防止活动后台缺失或更改 task_event）
SKIP_KEYWORDS = (
    '消费', '邀请', '微博', '苏宁易购', '喜马拉雅', '开通会员',
    '学生认证', '完善生日', '桌面小组件', '小组件',
)

AUTH_ERROR_KEYWORDS = (
    'usernotlogin', 'named cookie not present', 'err userid', 'not login',
    'userunauthorized', 'unauthorized', 'token expired', 'session expired',
    'invalid session', '未登录', '登录失效', '登录已过期', '登录态已失效',
)
RISK_ERROR_KEYWORDS = (
    'captcha', 'checkcode', 'geetest', 'slider', 'risk_block', 'risk control',
    'verify_code', 'need_verify', 'security verify',
    '验证码', '滑块', '风控', '安全验证', '人机验证', '操作过于频繁', '行为异常',
)
BROKEN_SERIES_KEYWORDS = (
    'not in series records', 'series expired', 'series invalid', '断签',
)


class WpsError(Exception):
    """WPS API 基础异常。"""


class WpsAuthError(WpsError):
    """登录态失效或 Cookie 校验未通过。"""


class WpsNetworkError(WpsError):
    """网络抖动或上游 5xx 临时错误。"""


class WpsRiskError(WpsError):
    """触发官方风控或验证码，必须立即中止，严禁绕过。"""


def normalize_tasks_config(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, bool]:
    """将任务开关配置规范化为标准 4 项布尔字典。"""
    out = dict(DEFAULT_TASKS_CONFIG)
    if isinstance(cfg, dict):
        for k in DEFAULT_TASKS_CONFIG:
            if k in cfg and cfg[k] is not None:
                out[k] = bool(cfg[k])
    return out


def _safe_int(value: Any, default: Optional[int] = 0) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _parse_cookie_pairs(cookie: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not cookie:
        return out
    for part in str(cookie).split(';'):
        part = part.strip()
        if '=' not in part:
            continue
        k, v = part.split('=', 1)
        k = k.strip()
        v = v.strip()
        if k:
            out[k] = v
    return out


def _is_auth_error_text(text: Any) -> bool:
    low = str(text or '').lower()
    return any(k in low for k in AUTH_ERROR_KEYWORDS)


def _is_risk_error_text(text: Any) -> bool:
    low = str(text or '').lower()
    return any(k in low for k in RISK_ERROR_KEYWORDS)


def _is_broken_series_text(text: Any) -> bool:
    low = str(text or '').lower()
    return any(k in low for k in BROKEN_SERIES_KEYWORDS)


def _extract_error_msg(payload: Any, fallback: str = '未知错误') -> str:
    if not isinstance(payload, dict):
        return str(payload or fallback)[:160]
    parts = []
    for key in ('ext_msg', 'reason', 'msg', 'message', 'hint', 'error'):
        val = payload.get(key)
        if val and str(val).strip() and str(val).strip() not in parts:
            parts.append(str(val).strip())
    return ' / '.join(parts) if parts else fallback


def _is_free_lottery_session(session: Dict[str, Any]) -> bool:
    """严守只增不耗原则：任何显式标明消耗积分/费用/点数的抽奖场次一律拒绝。"""
    if not isinstance(session, dict):
        return False
    for key in (
        'cost_integral', 'need_integral', 'consume_integral',
        'integral_cost', 'cost_points', 'cost_money', 'price',
    ):
        val = _safe_int(session.get(key), 0)
        if val and val > 0:
            return False
    cost_type = str(session.get('cost_type') or session.get('consume_type') or '').lower()
    if cost_type in ('integral', 'point', 'points', 'money', 'coin', 'rice'):
        return False
    return True


def _merge_rewards(rewards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """按 (name, source) 聚合奖励条目，保留首次出现顺序。"""
    agg: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []
    for item in rewards:
        if not isinstance(item, dict):
            continue
        name = str(item.get('name') or '').strip()
        if not name:
            continue
        source = str(item.get('source') or '')
        rtype = str(item.get('type') or '')
        cnt = _safe_int(item.get('count'), 1) or 1
        key = (name, source)
        if key not in agg:
            agg[key] = {'name': name, 'type': rtype, 'count': 0, 'source': source}
            order.append(key)
        agg[key]['count'] += cnt
        if not agg[key]['type'] and rtype:
            agg[key]['type'] = rtype
    return [agg[k] for k in order]


class WpsClient:
    """WPS 单账号业务客户端（支持纯标准库重试退避、多渠道任务与结构化返回）。"""

    def __init__(
        self,
        cookie: str,
        user_id: Optional[int] = None,
        csrf: Optional[str] = None,
        *,
        timeout: int = 20,
        max_retries: int = 2,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ):
        ck = _parse_cookie_pairs(cookie)
        resolved_uid = user_id
        if resolved_uid is None and ck.get('uid') and ck['uid'].isdigit():
            resolved_uid = int(ck['uid'])
        elif resolved_uid is not None:
            resolved_uid = int(resolved_uid)

        resolved_csrf = csrf or ck.get('act_csrf_token') or ck.get('csrf')
        if not resolved_csrf:
            # Double-Submit CSRF Token 可本地安全生成并同步进 Cookie 头
            resolved_csrf = secrets.token_hex(16)
            ck['act_csrf_token'] = resolved_csrf
            cookie = '; '.join('%s=%s' % (k, v) for k, v in ck.items())

        self.cookie = cookie
        self.cookies = ck
        self.user_id = resolved_uid
        self.csrf = resolved_csrf
        self.timeout = max(5, int(timeout))
        self.max_retries = max(0, int(max_retries))
        self._sleep_fn = sleep_fn or time.sleep

        self.logs: List[str] = []
        self.prizes: List[Dict[str, Any]] = []
        self.rewards: List[Dict[str, Any]] = []
        self.final_integral: Optional[int] = None

    # ------------------------------------------------------------ 基础请求 ---

    def _sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep_fn(seconds)

    def _jitter_sleep(self, low: float = 2.0, high: float = 4.0) -> None:
        span_ms = max(0, int((high - low) * 1000))
        extra = (secrets.randbelow(span_ms + 1) / 1000.0) if span_ms > 0 else 0.0
        self._sleep(low + extra)

    def _headers(
        self,
        extra: Optional[Dict[str, str]] = None,
        json_body: bool = False,
        origin: str = BASE_ACT,
        referer: Optional[str] = None,
    ) -> Dict[str, str]:
        h = {
            'accept': 'application/json, text/plain, */*',
            'user-agent': UA,
            'cookie': self.cookie,
            'origin': origin,
            'referer': referer or (origin + '/'),
            'accept-language': 'zh-CN,zh;q=0.9',
        }
        if json_body:
            h['content-type'] = 'application/json'
        if extra:
            h.update(extra)
        return h

    def _request(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, str]:
        """执行 HTTP 请求，对网络抖动、超时与 5xx/429 执行有限退避重试。"""
        full_url = url
        if params:
            sep = '&' if '?' in full_url else '?'
            full_url = full_url + sep + urllib.parse.urlencode(params)
        data = (
            json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            if body is not None
            else None
        )

        last_err: Optional[Exception] = None
        total_attempts = self.max_retries + 1
        for attempt in range(total_attempts):
            req = urllib.request.Request(full_url, data=data, headers=headers or {}, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode('utf-8', errors='replace')
                    return resp.status, raw
            except urllib.error.HTTPError as e:
                try:
                    raw = e.read().decode('utf-8', errors='replace')
                except Exception:
                    raw = ''
                # 5xx / 429 属于临时上游故障，允许退避重试；4xx 直接返回
                if e.code in (429, 500, 502, 503, 504) and attempt + 1 < total_attempts:
                    backoff = (1.0 * (2 ** attempt)) + (secrets.randbelow(400) / 1000.0)
                    self._sleep(backoff)
                    continue
                return e.code, raw
            except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as e:
                last_err = e
                if attempt + 1 < total_attempts:
                    backoff = (1.0 * (2 ** attempt)) + (secrets.randbelow(400) / 1000.0)
                    self._sleep(backoff)
                    continue
                raise WpsNetworkError('网络请求失败: %s' % e)
            except Exception as e:
                raise WpsNetworkError('网络请求异常: %s' % e)

        raise WpsNetworkError('网络请求重试耗尽: %s' % last_err)

    def _json(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        *,
        origin: str = BASE_ACT,
        referer: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        req_headers = self._headers(
            headers,
            json_body=(body is not None),
            origin=origin,
            referer=referer,
        )
        st, raw = self._request(method, url, body, req_headers, params)
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return st, parsed
            return st, {'result': 'ok' if 200 <= st < 300 else 'error', 'data': parsed}
        except Exception:
            return st, {'result': 'error', 'msg': raw[:200], 'http_status': st}

    def _log(self, msg: str) -> None:
        self.logs.append(msg)

    # ------------------------------------------------------------ 只读查询 ---

    def fetch_rubik_page(
        self,
        activity_number: str,
        page_number: str,
        filter_params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """拉取任意 personal-act.wps.cn Rubik 活动页原始 page_info 响应。"""
        fp = filter_params if isinstance(filter_params, dict) else {}
        params = {
            'activity_number': activity_number,
            'page_number': page_number,
            'filter_params': json.dumps(fp, separators=(',', ':'), ensure_ascii=False),
        }
        referer = '%s/rubik2/portal/%s/%s' % (BASE_ACT, activity_number, page_number)
        st, data = self._json(
            'GET',
            BASE_ACT + '/activity-rubik/activity/page_info',
            params=params,
            referer=referer,
        )
        if st in (401, 403):
            raise WpsAuthError('活动页鉴权失败（HTTP %d）' % st)
        if data.get('result') != 'ok':
            msg = _extract_error_msg(data, '获取页面信息失败')
            if _is_auth_error_text(msg):
                raise WpsAuthError(msg)
            if _is_risk_error_text(msg):
                raise WpsRiskError(msg)
            raise WpsError('获取页面信息失败: %s' % msg)
        return data

    def page_info(self) -> Dict[str, Any]:
        """读取任务中心页面资产、任务列表与动态组件编号。"""
        d = self.fetch_rubik_page(ACTIVITY, PAGE, FILTER_PARAMS)
        out: Dict[str, Any] = {
            'integral': None,
            'tasks': [],
            'lottery': 0,
            'lottery_session_id': 2,
            'lottery_is_free': True,
            'nickname': '',
            'badge': None,
            'badge_count': 0,
            'days': 0,
            'server_time': 0,
            'sub_ts': 0,
            'task_cu': copy.deepcopy(CU),
            'lottery_cu': copy.deepcopy(CU_LOTTERY),
        }
        for item in d.get('data') or []:
            if not isinstance(item, dict):
                continue
            if item.get('task_center_user_info'):
                tcu = item['task_center_user_info']
                out['integral'] = _safe_int(tcu.get('integral'), out['integral'])
                badge = tcu.get('badge_info')
                out['badge'] = badge
                if isinstance(badge, dict):
                    out['badge_count'] = _safe_int(badge.get('total'), 0) or 0
                out['days'] = _safe_int(tcu.get('total_effect_days'), 0) or 0
                out['nickname'] = str(tcu.get('nickname') or tcu.get('user_name') or '').strip()
            if item.get('integral_waterfall') and out['integral'] is None:
                out['integral'] = _safe_int(item['integral_waterfall'].get('user_integral'), None)
            if item.get('task_center'):
                out['tasks'] = item['task_center'].get('task_list') or []
                if item.get('number') and item.get('component_node_id'):
                    out['task_cu'] = {
                        'activity_number': ACTIVITY,
                        'page_number': PAGE,
                        'component_number': item['number'],
                        'component_node_id': item['component_node_id'],
                        'filter_params': FILTER_PARAMS,
                    }
            if item.get('server_time'):
                out['server_time'] = _safe_int(item.get('server_time'), 0) or 0
            sub = item.get('subscribe')
            if isinstance(sub, dict) and sub.get('timestamp'):
                out['sub_ts'] = _safe_int(sub.get('timestamp'), 0) or 0
            if item.get('type') == 45 and item.get('lottery_v2'):
                if item.get('number') and item.get('component_node_id'):
                    out['lottery_cu'] = {
                        'activity_number': ACTIVITY,
                        'page_number': PAGE,
                        'component_number': item['number'],
                        'component_node_id': item['component_node_id'],
                        'filter_params': FILTER_PARAMS,
                    }
                sessions = item['lottery_v2'].get('lottery_list') or []
                chosen = None
                for s in sessions:
                    if isinstance(s, dict) and s.get('session_id') == 2:
                        chosen = s
                        break
                if chosen is None:
                    for s in sessions:
                        if isinstance(s, dict) and s.get('session_status') == 'IN_PROGRESS':
                            chosen = s
                            break
                if chosen is not None:
                    out['lottery_session_id'] = chosen.get('session_id', 2)
                    out['lottery_is_free'] = _is_free_lottery_session(chosen)
                    out['lottery'] = _safe_int(chosen.get('times'), 0) or 0
        return out

    @staticmethod
    def _pick_active_cycle_days(cycles: Any) -> int:
        """按官方 SignInPanel nt(cumulative_cycles) 语义选取当前周期的累计签到天数。"""
        if isinstance(cycles, dict):
            return _safe_int(cycles.get('current_days'), 0) or 0
        if not isinstance(cycles, list) or not cycles:
            return 0
        valid_items = [c for c in cycles if isinstance(c, dict)]
        if not valid_items:
            return 0
        now_ts = int(time.time())
        chosen = None
        for c in valid_items:
            tr = c.get('time_range')
            if isinstance(tr, list) and len(tr) >= 2:
                st_ts = _safe_int(tr[0], 0) or 0
                ed_ts = _safe_int(tr[1], 0) or 0
                if st_ts <= now_ts <= ed_ts:
                    chosen = c
                    break
        if chosen is None:
            upcoming = []
            for c in valid_items:
                tr = c.get('time_range')
                ed_ts = (_safe_int(tr[1], 0) or 0) if (isinstance(tr, list) and len(tr) >= 2) else 0
                st_ts = (_safe_int(tr[0], 0) or 0) if (isinstance(tr, list) and len(tr) >= 1) else 0
                if ed_ts >= now_ts:
                    upcoming.append((st_ts, c))
            if upcoming:
                upcoming.sort(key=lambda x: x[0])
                chosen = upcoming[0][1]
            else:
                chosen = valid_items[0]
        return _safe_int(chosen.get('current_days'), 0) or 0

    def get_user_stat(self) -> Dict[str, Any]:
        """只读查询 personal-bus.wps.cn/sign_in/v1/user_stat（对齐官方 channel 参数与 cumulative_cycles 结构）。"""
        try:
            st, d = self._json(
                'GET',
                BASE_BUS + '/sign_in/v1/user_stat',
                params={'channel': ''},
                origin=BASE_ACT,
            )
        except WpsError as e:
            return {'ok': False, 'auth_failed': False, 'error': str(e), 'data': {}}

        msg = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(msg):
            return {'ok': False, 'auth_failed': True, 'error': msg or ('HTTP %d' % st), 'data': {}}
        if d.get('result') == 'ok' or d.get('code') == 1000000:
            payload = d.get('data') if isinstance(d.get('data'), dict) else {}
            signed = bool(
                payload.get('has_signed')
                or payload.get('has_sign')
                or payload.get('is_sign')
                or payload.get('signed')
                or payload.get('today_signed')
            )
            days = (
                _safe_int(payload.get('continuous_days'), 0)
                or _safe_int(payload.get('continue_days'), 0)
                or _safe_int(payload.get('total_days'), 0)
                or _safe_int(payload.get('sign_days'), 0)
                or self._pick_active_cycle_days(payload.get('cumulative_cycles'))
                or self._pick_active_cycle_days(payload.get('cumulative_progress'))
                or 0
            )
            return {
                'ok': True,
                'auth_failed': False,
                'signed': signed,
                'days': days,
                'data': payload,
            }
        return {'ok': False, 'auth_failed': False, 'error': msg or '查询失败', 'data': {}}

    def get_month_info(self, month: Optional[str] = None) -> Dict[str, Any]:
        """只读查询 personal-bus.wps.cn/sign_in/v1/month_info（官方参数 year_month=YYYYMM&channel=），提取连续签到天数。"""
        now_dt = datetime.datetime.now()
        ym = (month or now_dt.strftime('%Y%m')).replace('-', '')
        try:
            st, d = self._json(
                'GET',
                BASE_BUS + '/sign_in/v1/month_info',
                params={'year_month': ym, 'channel': ''},
                origin=BASE_ACT,
            )
        except WpsError as e:
            return {'ok': False, 'auth_failed': False, 'month': ym, 'signed': False, 'days': 0, 'error': str(e), 'data': {}}

        msg = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(msg):
            return {'ok': False, 'auth_failed': True, 'month': ym, 'signed': False, 'days': 0, 'error': msg or ('HTTP %d' % st), 'data': {}}
        if d.get('result') == 'ok' or d.get('code') == 1000000:
            payload = d.get('data') if isinstance(d.get('data'), dict) else {}
            info_list = payload.get('info') if isinstance(payload.get('info'), list) else []
            by_date: Dict[int, Dict[str, Any]] = {}
            for item in info_list:
                if not isinstance(item, dict):
                    continue
                dt_num = _safe_int(str(item.get('date') or '').replace('-', ''), 0) or 0
                if dt_num >= 19700101:
                    by_date[dt_num] = item

            today_num = int(now_dt.strftime('%Y%m%d'))
            yest_num = int((now_dt - datetime.timedelta(days=1)).strftime('%Y%m%d'))
            today_rec = by_date.get(today_num) or {}
            yest_rec = by_date.get(yest_num) or {}
            signed_today = bool(today_rec.get('has_sign') or today_rec.get('has_signed'))

            def _streak_ending_at(anchor_dt: datetime.datetime, anchor_rec: Dict[str, Any]) -> int:
                c_val = _safe_int(anchor_rec.get('continuous'), 0) or 0
                if c_val > 0:
                    return c_val
                cnt = 0
                cur = anchor_dt
                for _ in range(45):
                    rec = by_date.get(int(cur.strftime('%Y%m%d')))
                    if rec and (rec.get('has_sign') or rec.get('has_signed')):
                        cnt += 1
                        cur -= datetime.timedelta(days=1)
                    else:
                        break
                return max(1, cnt)

            streak_days = 0
            if signed_today:
                streak_days = _streak_ending_at(now_dt, today_rec)
            elif yest_rec and (yest_rec.get('has_sign') or yest_rec.get('has_signed')):
                streak_days = _streak_ending_at(now_dt - datetime.timedelta(days=1), yest_rec)

            return {
                'ok': True,
                'auth_failed': False,
                'month': ym,
                'signed': signed_today,
                'days': streak_days,
                'data': payload,
            }
        return {'ok': False, 'auth_failed': False, 'month': ym, 'signed': False, 'days': 0, 'error': msg or '查询失败', 'data': {}}

    def get_profile(self) -> Dict[str, Any]:
        """只读检测账号登录态，不会签到、不会产生任何写操作。

        联合使用 page_info、user_stat 与 month_info 只读接口：
          - 修复 badge 字典非空（如 {"total": 0}）误判为有效的问题；
          - 若 user_stat 明确返回未登录则强制判定为失效；
          - 优先采用 month_info 中的真实连续签到天数（回退 page_info / user_stat）。
        """
        page = self.page_info()
        stat = self.get_user_stat()
        month = self.get_month_info() if not stat.get('auth_failed') else {'ok': False}

        integral = page.get('integral')
        badge_count = page.get('badge_count') or 0
        days = (
            (month.get('days') if month.get('ok') else 0)
            or page.get('days')
            or (stat.get('days') if stat.get('ok') else 0)
            or 0
        )
        server_time = page.get('server_time') or 0
        sub_ts = page.get('sub_ts') or 0

        if stat.get('auth_failed'):
            valid = False
            reason = '登录态已失效（%s），请重新扫码或更新 Cookie' % (stat.get('error') or '未登录')
        else:
            ts_ok = bool(sub_ts)
            data_ok = bool(integral) or bool(badge_count) or bool(days)
            stat_ok = bool(stat.get('ok'))
            valid = ts_ok or data_ok or stat_ok
            reason = '' if valid else '登录态已失效：接口返回游客数据，请重新扫码或更新 Cookie'

        signed_today: Optional[bool] = None
        if stat.get('ok') or month.get('ok'):
            signed_today = bool(
                (stat.get('signed') if stat.get('ok') else False)
                or (month.get('signed') if month.get('ok') else False)
            )

        return {
            'uid': self.user_id,
            'integral': integral,
            'badge_count': badge_count,
            'days': days,
            'nickname': page.get('nickname') or '',
            'tasks': len(page.get('tasks') or []),
            'lottery': page.get('lottery') or 0,
            'server_time': server_time,
            'signed_today': signed_today,
            'valid': valid,
            'reason': reason,
            'sign_msg': '',
        }

    # ------------------------------------------------------------ 基础签到 ---

    def get_public_key(self) -> str:
        st, d = self._json('GET', BASE_BUS + '/sign_in/v1/encrypt/key')
        if d.get('code') != 1000000 or not d.get('data'):
            msg = _extract_error_msg(d, '获取加密密钥失败')
            if _is_risk_error_text(msg):
                raise WpsRiskError(msg)
            raise WpsError('获取加密密钥失败: %s' % msg)
        return base64.b64decode(d['data']).decode('utf-8', errors='replace')

    def sign_in(self) -> Dict[str, Any]:
        """任务中心每日基础签到（本地 RSA + AES-CBC 加密，无第三方依赖）。"""
        if not self.user_id:
            msg = '缺少有效 uid，无法执行签到'
            self._log(msg)
            return {
                'ok': False, 'already_signed': False, 'auth_failed': True,
                'risk_blocked': False, 'msg': msg, 'rewards': [],
            }

        pem = self.get_public_key()
        token, extra = wps_crypto.build_sign_params(pem, self.user_id, platform=8)
        body = {
            'encrypt': True,
            'extra': extra,
            'pay_origin': 'ad_ucs_rwzx sign',
            'channel': '',
        }
        st, d = self._json('POST', BASE_BUS + '/sign_in/v1/sign_in', body, {'token': token})

        if d.get('result') == 'ok' or d.get('code') == 1000000:
            raw_rewards = (d.get('data') or {}).get('rewards') or []
            rewards = []
            names = []
            for r in raw_rewards:
                if not isinstance(r, dict):
                    continue
                rname = str(r.get('reward_name') or r.get('name') or '').strip()
                if rname:
                    names.append(rname)
                    rewards.append({
                        'name': rname,
                        'type': str(r.get('reward_type') or r.get('type') or 'integral'),
                        'count': _safe_int(r.get('num') or r.get('count'), 1) or 1,
                        'source': 'sign_in',
                    })
            msg = '签到成功：%s' % ('、'.join(names) if names else '已到账')
            self._log(msg)
            return {
                'ok': True, 'already_signed': False, 'auth_failed': False,
                'risk_blocked': False, 'msg': msg, 'rewards': rewards,
            }

        err_msg = _extract_error_msg(d, '未知错误')
        if 'has sign' in err_msg.lower() or '已签到' in err_msg:
            msg = '今天已签到'
            self._log(msg)
            return {
                'ok': True, 'already_signed': True, 'auth_failed': False,
                'risk_blocked': False, 'msg': msg, 'rewards': [],
            }
        if st in (401, 403) or _is_auth_error_text(err_msg):
            msg = '登录态已失效（%s），请重新扫码或更新 Cookie' % err_msg
            self._log(msg)
            return {
                'ok': False, 'already_signed': False, 'auth_failed': True,
                'risk_blocked': False, 'msg': msg, 'rewards': [],
            }
        if _is_risk_error_text(err_msg):
            msg = '签到触发官方安全校验/风控（%s），已自动停止' % err_msg
            self._log(msg)
            return {
                'ok': False, 'already_signed': False, 'auth_failed': False,
                'risk_blocked': True, 'msg': msg, 'rewards': [],
            }
        msg = '签到失败：%s' % err_msg
        self._log(msg)
        return {
            'ok': False, 'already_signed': False, 'auth_failed': False,
            'risk_blocked': False, 'msg': msg, 'rewards': [],
        }

    # -------------------------------------------------------- 任务中心任务 ---

    def _component_action(
        self,
        body: Dict[str, Any],
        csrf: bool = True,
        referer: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        headers = {'x-act-csrf-token': self.csrf} if csrf and self.csrf else {}
        return self._json(
            'POST',
            BASE_ACT + '/activity-rubik/activity/component_action',
            body,
            headers,
            referer=referer,
        )

    def _do_task_reward(self, task_id: Any, task_cu: Dict[str, Any]) -> Tuple[bool, str]:
        body = {
            'component_uniq_number': task_cu,
            'component_type': 35,
            'component_action': 'task_center.reward',
            'task_center': {'task_id': task_id},
        }
        st, d = self._component_action(body)
        if st in (401, 403):
            return False, '登录态失效(HTTP %d)' % st
        if d.get('result') != 'ok':
            return False, _extract_error_msg(d, '领奖接口失败')
        tc = (d.get('data') or {}).get('task_center') or {}
        if tc.get('success'):
            return True, ''
        return False, _extract_error_msg(tc, '奖励领取未成功')

    def _finish_simple_task(self, task_id: Any, title: str, task_cu: Dict[str, Any]) -> Dict[str, Any]:
        body = {
            'component_uniq_number': task_cu,
            'component_type': 35,
            'component_action': 'task_center.finish',
            'task_center': {'task_id': task_id},
        }
        st, d = self._component_action(body)
        err = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(err):
            self._log('任务 [%s] 认证失效：%s' % (title, err or ('HTTP %d' % st)))
            return {'ok': False, 'auth_failed': True, 'risk_blocked': False}
        if _is_risk_error_text(err):
            self._log('任务 [%s] 触发风控校验（%s），停止后续任务' % (title, err))
            return {'ok': False, 'auth_failed': False, 'risk_blocked': True}

        tc = (d.get('data') or {}).get('task_center') or {}
        tc_reason = _extract_error_msg(tc, '')
        if _is_risk_error_text(tc_reason):
            self._log('任务 [%s] 触发风控校验（%s），停止后续任务' % (title, tc_reason))
            return {'ok': False, 'auth_failed': False, 'risk_blocked': True}

        if d.get('result') == 'ok' and tc.get('success'):
            rew_ok, rew_err = self._do_task_reward(task_id, task_cu)
            if rew_ok:
                self._log('任务 [%s] 完成并领奖' % title)
                return {'ok': True, 'auth_failed': False, 'risk_blocked': False}
            self._log('任务 [%s] 已完成但领奖失败：%s' % (title, rew_err))
            return {'ok': False, 'auth_failed': _is_auth_error_text(rew_err), 'risk_blocked': False}

        reason = tc_reason or err or '未满足完成条件'
        self._log('任务 [%s] 未完成：%s' % (title, reason))
        return {'ok': False, 'auth_failed': _is_auth_error_text(reason), 'risk_blocked': False}

    @staticmethod
    def _resolve_browse_wait_seconds(task_info_data: Dict[str, Any], title: str) -> int:
        """优先读取官方 task_info 返回的停留时长，其次解析标题秒数，兜底 12s。"""
        for key in ('duration', 'browse_time', 'wait_time', 'stay_time', 'need_time', 'view_time'):
            sec = _safe_int(task_info_data.get(key), None)
            if sec is not None and sec > 0:
                # 兼容毫秒格式（如 10000ms）
                if sec >= 1000:
                    sec = (sec + 999) // 1000
                return max(5, min(35, sec + 2))
        m = re.search(r'(\d+)\s*(?:s|秒)', title or '', re.I)
        if m:
            sec = int(m.group(1))
            if 3 <= sec <= 30:
                return min(35, sec + 2)
        return 12

    def _finish_browse_task(self, task_id: Any, title: str, task_cu: Dict[str, Any]) -> Dict[str, Any]:
        body = {
            'component_uniq_number': task_cu,
            'component_type': 35,
            'component_action': 'task_center.start',
            'task_center': {'task_id': task_id},
        }
        st, d = self._component_action(body)
        err = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(err):
            self._log('浏览任务 [%s] 启动认证失效' % title)
            return {'ok': False, 'auth_failed': True, 'risk_blocked': False}
        if _is_risk_error_text(err):
            self._log('浏览任务 [%s] 触发风控校验，停止后续任务' % title)
            return {'ok': False, 'auth_failed': False, 'risk_blocked': True}

        tc = (d.get('data') or {}).get('task_center') or {}
        token = tc.get('token')
        if not token:
            self._log('浏览任务 [%s] 启动失败：%s' % (title, _extract_error_msg(tc, err or '无 token')))
            return {'ok': False, 'auth_failed': False, 'risk_blocked': False}

        start_ms = int(time.time() * 1000)
        st_ti, ti = self._json(
            'GET',
            BASE_ACT + '/activity-rubik/user/task_center/task_info',
            params={'batch_tag': start_ms, 'token': token},
        )
        if st_ti in (401, 403) or _is_auth_error_text(_extract_error_msg(ti, '')):
            self._log('浏览任务 [%s] 获取详情认证失效' % title)
            return {'ok': False, 'auth_failed': True, 'risk_blocked': False}
        if ti.get('result') != 'ok':
            self._log('浏览任务 [%s] 获取详情失败：%s' % (title, _extract_error_msg(ti)))
            return {'ok': False, 'auth_failed': False, 'risk_blocked': False}

        ti_data = ti.get('data') if isinstance(ti.get('data'), dict) else {}
        batch_tag = start_ms + (_safe_int(ti_data.get('start_at'), 0) or 0)
        wait_sec = self._resolve_browse_wait_seconds(ti_data, title)
        self._sleep(wait_sec)

        st_fr, fr = self._json(
            'POST',
            BASE_ACT + '/activity-rubik/user/task_center/task_finish',
            {'batch_tag': batch_tag, 'token': token},
            {'x-act-csrf-token': self.csrf},
        )
        fr_err = _extract_error_msg(fr, '')
        if st_fr in (401, 403) or _is_auth_error_text(fr_err):
            self._log('浏览任务 [%s] 完成接口认证失效' % title)
            return {'ok': False, 'auth_failed': True, 'risk_blocked': False}
        if _is_risk_error_text(fr_err):
            self._log('浏览任务 [%s] 触发风控校验，停止后续任务' % title)
            return {'ok': False, 'auth_failed': False, 'risk_blocked': True}

        if fr.get('result') == 'ok':
            rew_ok, rew_err = self._do_task_reward(task_id, task_cu)
            if rew_ok:
                self._log('浏览任务 [%s] 完成并领奖（停留 %ds）' % (title, wait_sec))
                return {'ok': True, 'auth_failed': False, 'risk_blocked': False}
            self._log('浏览任务 [%s] 已完成但领奖失败：%s' % (title, rew_err))
            return {'ok': False, 'auth_failed': _is_auth_error_text(rew_err), 'risk_blocked': False}

        self._log('浏览任务 [%s] 完成失败：%s' % (title, fr_err))
        return {'ok': False, 'auth_failed': False, 'risk_blocked': False}

    def run_tasks(self, tasks: List[Dict[str, Any]], task_cu: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """执行任务中心日常任务，按 task_event 精准过滤，任务间 2~4s 随机抖动。"""
        cu = task_cu or copy.deepcopy(CU)
        stats = {
            'completed': 0,
            'rewarded': 0,
            'skipped': 0,
            'failed': 0,
            'auth_failed': False,
            'risk_blocked': False,
        }
        executed_any = False

        for t in tasks or []:
            if not isinstance(t, dict):
                continue
            tid = t.get('task_id')
            title = str(t.get('title') or ('任务#%s' % tid)).strip()
            status = t.get('task_status')
            event = str(t.get('task_event') or '').strip().lower()

            if status == 2:
                continue

            # 1 = 已完成待领奖：直接补领（即使是曾手动完成的特殊任务也应补领）
            if status == 1:
                if executed_any:
                    self._jitter_sleep(2.0, 4.0)
                executed_any = True
                rew_ok, rew_err = self._do_task_reward(tid, cu)
                if rew_ok:
                    stats['rewarded'] += 1
                    self._log('任务 [%s] 补领奖励成功' % title)
                else:
                    stats['failed'] += 1
                    self._log('任务 [%s] 补领奖励失败：%s' % (title, rew_err))
                    if _is_auth_error_text(rew_err):
                        stats['auth_failed'] = True
                        break
                    if _is_risk_error_text(rew_err):
                        stats['risk_blocked'] = True
                        break
                continue

            # 精准事件过滤 + 保守跳过 + 关键词双保险
            if event in SKIP_EVENTS or event in CONSERVATIVE_SKIP_EVENTS:
                stats['skipped'] += 1
                self._log('跳过任务 [%s]（事件类型 %s）' % (title, event))
                continue
            if any(kw in title for kw in SKIP_KEYWORDS):
                stats['skipped'] += 1
                self._log('跳过任务 [%s]' % title)
                continue

            if executed_any:
                self._jitter_sleep(2.0, 4.0)
            executed_any = True

            if event == 'browse' or '浏览' in title:
                res = self._finish_browse_task(tid, title, cu)
            else:
                res = self._finish_simple_task(tid, title, cu)

            if res.get('ok'):
                stats['completed'] += 1
            else:
                stats['failed'] += 1
            if res.get('auth_failed'):
                stats['auth_failed'] = True
                break
            if res.get('risk_blocked'):
                stats['risk_blocked'] = True
                break

        return stats

    # ------------------------------------------------------------ 免费抽奖 ---

    def lottery(
        self,
        times: int,
        *,
        lottery_cu: Optional[Dict[str, Any]] = None,
        session_id: Any = 2,
        source: str = 'task_lottery',
        max_draws: int = MAX_LOTTERY_DRAWS,
        referer: Optional[str] = None,
    ) -> Dict[str, Any]:
        """执行免费抽奖（严守单轮上限 max_draws，遇风控/失效立即终止）。"""
        cu = lottery_cu or copy.deepcopy(CU_LOTTERY)
        plan = min(max(0, _safe_int(times, 0) or 0), max(1, int(max_draws)))
        got = 0
        raw_rewards: List[Dict[str, Any]] = []
        auth_failed = False
        risk_blocked = False

        for i in range(plan):
            if i > 0:
                self._jitter_sleep(1.5, 3.0)
            body = {
                'component_uniq_number': cu,
                'component_type': 45,
                'component_action': 'lottery_v2.exec',
                'lottery_v2': {'session_id': session_id},
            }
            st, d = self._component_action(body, referer=referer)
            err = _extract_error_msg(d, '')
            if st in (401, 403) or _is_auth_error_text(err):
                self._log('抽奖认证失效：%s' % (err or ('HTTP %d' % st)))
                auth_failed = True
                break
            if _is_risk_error_text(err):
                self._log('抽奖触发风控校验（%s），已自动停止' % err)
                risk_blocked = True
                break
            if d.get('result') == 'ok':
                lv = (d.get('data') or {}).get('lottery_v2') or {}
                name = str(
                    lv.get('reward_name')
                    or lv.get('reward_name_show')
                    or lv.get('reward_title')
                    or '谢谢参与'
                ).strip()
                rtype = str(lv.get('reward_type') or lv.get('type') or '')
                raw_rewards.append({'name': name, 'type': rtype, 'count': 1, 'source': source})
                self._log('第%d次抽奖：%s' % (i + 1, name))
                got += 1
            else:
                self._log('抽奖停止：%s' % (err or '未知错误'))
                break

        prizes = _merge_rewards(raw_rewards)
        if source == 'task_lottery':
            self.prizes = prizes
        return {
            'ok': not auth_failed and not risk_blocked,
            'draws': got,
            'prizes': prizes,
            'auth_failed': auth_failed,
            'risk_blocked': risk_blocked,
        }

    # ---------------------------------------------------------- 天天领福利 ---

    @staticmethod
    def _parse_portal_link(link: str) -> Optional[Dict[str, Any]]:
        if not link or 'personal-act.wps.cn/rubik2/portal/' not in link:
            return None
        try:
            parsed = urllib.parse.urlparse(link)
            m = re.search(r'/rubik2/portal/(HD\d+)/(YM\d+)', parsed.path)
            if not m:
                return None
            qs = urllib.parse.parse_qs(parsed.query)
            fp = {k: v[0] for k, v in qs.items() if v}
            return {
                'activity_number': m.group(1),
                'page_number': m.group(2),
                'filter_params': fp,
                'position': fp.get('position', ''),
                'link': link,
            }
        except Exception:
            return None

    def _collect_portal_candidates(self, node: Any, out: List[Dict[str, str]]) -> None:
        if isinstance(node, dict):
            link = node.get('link') or node.get('url') or node.get('jump_url')
            if isinstance(link, str) and 'personal-act.wps.cn/rubik2/portal/' in link:
                title = str(
                    node.get('title') or node.get('name') or node.get('module_title') or ''
                ).strip()
                out.append({'link': link, 'title': title})
            for val in node.values():
                self._collect_portal_candidates(val, out)
        elif isinstance(node, list):
            for item in node:
                self._collect_portal_candidates(item, out)

    def discover_daily_benefits_portal(self) -> List[Dict[str, Any]]:
        """优先通过 tiance.wps.cn 动态发现「天天领福利」入口，失败回退兜底入口列表。"""
        candidates: List[Dict[str, Any]] = []
        seen = set()

        for payload in TIANCE_BENEFIT_CHANNELS:
            try:
                st, d = self._json(
                    'POST',
                    TIANCE_MARKET_URL,
                    body=payload,
                    origin='https://vip.wps.cn',
                    referer='https://vip.wps.cn/',
                )
                if st != 200 or d.get('result') not in ('ok', None):
                    continue
                raw_links: List[Dict[str, str]] = []
                self._collect_portal_candidates(d.get('data'), raw_links)
                for item in raw_links:
                    portal = self._parse_portal_link(item['link'])
                    if not portal:
                        continue
                    key = (portal['activity_number'], portal['page_number'])
                    if key in seen:
                        continue
                    seen.add(key)
                    portal['title'] = item.get('title') or ''
                    candidates.append(portal)
            except WpsError:
                continue

        # 按精确 position -> position 含 fuli -> 标题含福利排序
        def _rank(p: Dict[str, Any]) -> int:
            pos = str(p.get('position') or '').lower()
            title = str(p.get('title') or '')
            if pos in BENEFIT_TARGET_POSITIONS:
                return 0
            if 'fuli' in pos or 'flzx' in pos:
                return 1
            if any(t in title for t in BENEFIT_TARGET_TITLES) or '福利' in title:
                return 2
            return 9

        matched = [p for p in candidates if _rank(p) < 9]
        matched.sort(key=_rank)

        for fb in BENEFIT_FALLBACK_PORTALS:
            key = (fb['activity_number'], fb['page_number'])
            if key not in seen:
                seen.add(key)
                matched.append(copy.deepcopy(fb))
        return matched

    @staticmethod
    def _resolve_fragment_sign_date(item: Dict[str, Any], sign_records: List[Dict[str, Any]]) -> str:
        srv_ts = _safe_int(item.get('server_time'), 0) or 0
        if srv_ts > 10_000_000_000:
            srv_ts //= 1000
        if srv_ts > 0:
            return datetime.datetime.fromtimestamp(srv_ts).strftime('%Y-%m-%d')
        today = datetime.datetime.now().strftime('%Y-%m-%d')
        for rec in sign_records:
            if isinstance(rec, dict) and rec.get('sign_date') == today:
                return today
        return today

    def _run_benefit_fragment_collect(
        self,
        portal: Dict[str, Any],
        page_data: Dict[str, Any],
        referer: str,
    ) -> Dict[str, Any]:
        """天天领福利 · 7 天碎片打卡领会员 + 满 7 天领奖。"""
        res: Dict[str, Any] = {
            'found': False, 'ok': True, 'signed_now': False, 'received_7th': False,
            'signed_days': 0, 'rewards': [], 'auth_failed': False, 'risk_blocked': False,
            'msg': '',
        }
        target_item = None
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            fc = item.get('fragment_collect')
            if isinstance(fc, dict) and (item.get('type') == 42 or fc.get('sign_records')):
                target_item = item
                break
        if target_item is None:
            res['msg'] = '页面未包含碎片打卡模块'
            return res

        res['found'] = True
        fc = target_item.get('fragment_collect') or {}
        records = fc.get('sign_records') or []
        sign_date = self._resolve_fragment_sign_date(target_item, records)
        today_rec = next(
            (r for r in records if isinstance(r, dict) and r.get('sign_date') == sign_date),
            {},
        )
        signed_days = sum(
            1 for r in records if isinstance(r, dict) and r.get('sign_status') == 'signed'
        )
        series_id = str(fc.get('sign_series_id') or '')
        is_signed = (today_rec.get('sign_status') == 'signed')
        res['signed_days'] = signed_days

        cu = {
            'activity_number': portal['activity_number'],
            'page_number': portal['page_number'],
            'component_number': target_item.get('number') or '',
            'component_node_id': target_item.get('component_node_id') or '',
            'filter_params': portal.get('filter_params') or {},
        }

        if is_signed:
            self._log('天天领福利·打卡免费领会员：今日已打卡（累计 %d/7 天）' % signed_days)
            res['msg'] = '今日已打卡（%d/7）' % signed_days
        else:
            def _do_sign(s_date: str, s_id: str, is_new: bool) -> Tuple[int, Dict[str, Any]]:
                body = {
                    'component_uniq_number': cu,
                    'component_type': 42,
                    'component_action': 'fragment_collect.sign_in',
                    'fragment_collect': {
                        'sign_date': s_date,
                        'series_id': s_id,
                        'is_new_sign_series': is_new,
                    },
                }
                return self._component_action(body, referer=referer)

            st, d = _do_sign(sign_date, series_id, not bool(series_id))
            err = _extract_error_msg(d, '')
            # 旧 series 断签过期时按页面“重新开始”语义自动重启一次
            if d.get('result') != 'ok' and _is_broken_series_text(err):
                self._log('天天领福利·检测到旧打卡周期已断签，尝试开启新周期打卡')
                self._jitter_sleep(1.0, 2.0)
                st, d = _do_sign('', series_id, True)
                err = _extract_error_msg(d, '')

            if st in (401, 403) or _is_auth_error_text(err):
                res['ok'] = False
                res['auth_failed'] = True
                res['msg'] = '认证失效'
                self._log('天天领福利·打卡认证失效：%s' % err)
                return res
            if _is_risk_error_text(err):
                res['ok'] = False
                res['risk_blocked'] = True
                res['msg'] = '触发风控'
                self._log('天天领福利·打卡触发风控校验（%s），已停止' % err)
                return res
            if d.get('result') == 'ok':
                res['signed_now'] = True
                fc_resp = (d.get('data') or {}).get('fragment_collect') or {}
                if fc_resp.get('sign_series_id'):
                    series_id = str(fc_resp['sign_series_id'])
                signed_days = min(7, signed_days + 1)
                res['signed_days'] = signed_days
                res['msg'] = '打卡成功（%d/7）' % signed_days
                self._log('天天领福利·打卡免费领会员：打卡成功（累计 %d/7 天）' % signed_days)
            else:
                res['ok'] = False
                res['msg'] = err or '打卡失败'
                self._log('天天领福利·打卡失败：%s' % res['msg'])
                return res

        # 满 7 天自动尝试领取第 7 天会员奖励
        already_received = bool(fc.get('has_received') or fc.get('reward_received'))
        if signed_days >= 7 and series_id and not already_received:
            self._jitter_sleep(1.0, 2.0)
            recv_body = {
                'component_uniq_number': cu,
                'component_type': 42,
                'component_action': 'fragment_collect.receive',
                'fragment_collect': {'series_id': series_id},
            }
            st_r, d_r = self._component_action(recv_body, referer=referer)
            err_r = _extract_error_msg(d_r, '')
            if st_r in (401, 403) or _is_auth_error_text(err_r):
                res['auth_failed'] = True
                return res
            if _is_risk_error_text(err_r):
                res['risk_blocked'] = True
                self._log('天天领福利·满7天领奖触发风控，已停止')
                return res
            if d_r.get('result') == 'ok':
                res['received_7th'] = True
                res['rewards'].append({
                    'name': '打卡满7天会员奖励',
                    'type': 'vip',
                    'count': 1,
                    'source': 'daily_benefits',
                })
                self._log('天天领福利·满7天奖励领取成功')
            else:
                self._log('天天领福利·满7天领奖提示：%s' % (err_r or '未满足条件'))

        return res

    def _run_benefit_divide_prize(
        self,
        portal: Dict[str, Any],
        page_data: Dict[str, Any],
        referer: str,
    ) -> Dict[str, Any]:
        """天天领福利 · 会员免费试用 / 瓜分大奖报名（divide_prize.sign_up）。"""
        res: Dict[str, Any] = {
            'found': False, 'ok': True, 'joined': 0, 'titles': [],
            'auth_failed': False, 'risk_blocked': False, 'msg': '',
        }
        target_item = None
        fallback_item = None
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            dp = item.get('divide_prize')
            if not isinstance(dp, dict):
                continue
            details = dp.get('divide_prize_details') or []
            if not details:
                continue
            if fallback_item is None:
                fallback_item = item
            if any('会员' in str(x.get('title') or '') for x in details if isinstance(x, dict)):
                target_item = item
                break
        target_item = target_item or fallback_item
        if target_item is None:
            res['msg'] = '页面未包含会员试用瓜分模块'
            return res

        res['found'] = True
        dp = target_item.get('divide_prize') or {}
        if dp.get('join_reach_limit'):
            res['msg'] = '今日报名次数已达上限'
            self._log('天天领福利·会员试用瓜分：%s' % res['msg'])
            return res

        remain = _safe_int(dp.get('remain_times'), None)
        details = [x for x in (dp.get('divide_prize_details') or []) if isinstance(x, dict)]
        candidates = [
            x for x in details
            if not x.get('has_join')
            and (_safe_int(x.get('stock'), 1) or 0) > 0
            and x.get('session_id')
            and x.get('cycle_id')
        ]
        # 优先选择含“会员”的瓜分场次
        candidates.sort(key=lambda x: 0 if '会员' in str(x.get('title') or '') else 1)

        if remain is not None and remain <= 0:
            res['msg'] = '今日无剩余报名次数'
            self._log('天天领福利·会员试用瓜分：%s' % res['msg'])
            return res
        if not candidates:
            res['msg'] = '今日可报场次已全部报名'
            self._log('天天领福利·会员试用瓜分：%s' % res['msg'])
            return res

        limit = min(len(candidates), remain if remain is not None else 3, 5)
        cu = {
            'activity_number': portal['activity_number'],
            'page_number': portal['page_number'],
            'component_number': target_item.get('number') or '',
            'component_node_id': target_item.get('component_node_id') or '',
            'filter_params': {},
        }

        for idx, cand in enumerate(candidates[:limit]):
            if idx > 0:
                self._jitter_sleep(1.5, 3.0)
            title = str(cand.get('title') or '会员免费试用').strip()
            body = {
                'component_uniq_number': cu,
                'component_type': 32,
                'component_action': 'divide_prize.sign_up',
                'divide_prize': {
                    'cycle_id': cand['cycle_id'],
                    'session_id': cand['session_id'],
                },
            }
            st, d = self._component_action(body, referer=referer)
            err = _extract_error_msg(d, '')
            if st in (401, 403) or _is_auth_error_text(err):
                res['ok'] = False
                res['auth_failed'] = True
                res['msg'] = '认证失效'
                self._log('天天领福利·瓜分报名认证失效')
                break
            if _is_risk_error_text(err):
                res['ok'] = False
                res['risk_blocked'] = True
                res['msg'] = '触发风控'
                self._log('天天领福利·瓜分报名触发风控（%s），已停止' % err)
                break
            if d.get('result') == 'ok':
                res['joined'] += 1
                res['titles'].append(title)
                self._log('天天领福利·瓜分报名成功：[%s]' % title)
            else:
                self._log('天天领福利·瓜分报名 [%s] 提示：%s' % (title, err or '未成功'))

        if not res['msg']:
            res['msg'] = ('成功报名 %d 项' % res['joined']) if res['joined'] else '无可报名场次'
        return res

    def _run_benefit_lottery(
        self,
        portal: Dict[str, Any],
        page_data: Dict[str, Any],
        referer: str,
    ) -> Dict[str, Any]:
        """天天领福利 · 独立免费大转盘抽奖（严守仅免费且 times > 0）。"""
        res: Dict[str, Any] = {
            'found': False, 'ok': True, 'draws': 0, 'prizes': [],
            'auth_failed': False, 'risk_blocked': False, 'msg': '',
        }
        chosen_item = None
        chosen_session = None
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            lv = item.get('lottery_v2')
            if not isinstance(lv, dict):
                continue
            sessions = [s for s in (lv.get('lottery_list') or []) if isinstance(s, dict)]
            for s in sessions:
                if s.get('session_status') == 'IN_PROGRESS' and _is_free_lottery_session(s):
                    chosen_item = item
                    chosen_session = s
                    break
            if chosen_item is not None:
                break

        if chosen_item is None or chosen_session is None:
            res['msg'] = '未找到进行中的免费抽奖场次'
            return res

        res['found'] = True
        times = _safe_int(chosen_session.get('times'), 0) or 0
        if times <= 0:
            res['msg'] = '天天抽奖无剩余免费次数'
            self._log('天天领福利·天天抽奖：无剩余免费次数')
            return res

        cu = {
            'activity_number': portal['activity_number'],
            'page_number': portal['page_number'],
            'component_number': chosen_item.get('number') or '',
            'component_node_id': chosen_item.get('component_node_id') or '',
            'filter_params': portal.get('filter_params') or {},
        }
        self._log('天天领福利·开始免费抽奖（剩余 %d 次）' % times)
        lot = self.lottery(
            times,
            lottery_cu=cu,
            session_id=chosen_session.get('session_id'),
            source='daily_benefits',
            max_draws=MAX_LOTTERY_DRAWS,
            referer=referer,
        )
        res['ok'] = lot['ok']
        res['draws'] = lot['draws']
        res['prizes'] = lot['prizes']
        res['auth_failed'] = lot['auth_failed']
        res['risk_blocked'] = lot['risk_blocked']
        res['msg'] = '抽奖 %d 次' % lot['draws']
        return res

    def run_daily_benefits(self) -> Dict[str, Any]:
        """执行「天天领福利」完整流程（3 子模块独立隔离容错）。"""
        summary: Dict[str, Any] = {
            'ok': True,
            'skipped': False,
            'auth_failed': False,
            'risk_blocked': False,
            'portal': '',
            'rewards': [],
            'fragment': {},
            'divide_prize': {},
            'lottery': {},
            'msg': '',
        }
        portals = self.discover_daily_benefits_portal()
        selected_portal = None
        page_data = None
        last_err = ''

        for portal in portals:
            try:
                data = self.fetch_rubik_page(
                    portal['activity_number'],
                    portal['page_number'],
                    portal.get('filter_params'),
                )
                # 确认页面至少包含一个目标福利组件
                items = data.get('data') or []
                has_benefit = any(
                    isinstance(it, dict)
                    and (it.get('fragment_collect') or it.get('divide_prize') or it.get('lottery_v2'))
                    for it in items
                )
                if has_benefit:
                    selected_portal = portal
                    page_data = data
                    break
            except WpsAuthError as e:
                summary['ok'] = False
                summary['auth_failed'] = True
                summary['msg'] = str(e)
                self._log('天天领福利·登录态失效：%s' % e)
                return summary
            except WpsRiskError as e:
                summary['ok'] = False
                summary['risk_blocked'] = True
                summary['msg'] = str(e)
                self._log('天天领福利·触发风控：%s' % e)
                return summary
            except WpsError as e:
                last_err = str(e)
                continue

        if selected_portal is None or page_data is None:
            summary['skipped'] = True
            summary['msg'] = '未找到可用福利入口%s' % (('（%s）' % last_err) if last_err else '')
            self._log('天天领福利·%s，已跳过' % summary['msg'])
            return summary

        summary['portal'] = '%s/%s' % (
            selected_portal['activity_number'],
            selected_portal['page_number'],
        )
        referer = '%s/rubik2/portal/%s' % (BASE_ACT, summary['portal'])
        self._log('天天领福利·已命中入口 %s' % summary['portal'])

        # 子模块 1：7 天打卡免费领会员
        try:
            frag = self._run_benefit_fragment_collect(selected_portal, page_data, referer)
            summary['fragment'] = frag
            summary['rewards'].extend(frag.get('rewards') or [])
            if frag.get('auth_failed'):
                summary['auth_failed'] = True
                summary['ok'] = False
                return summary
            if frag.get('risk_blocked'):
                summary['risk_blocked'] = True
        except WpsError as e:
            summary['fragment'] = {'ok': False, 'msg': str(e)}
            self._log('天天领福利·打卡异常（已隔离）：%s' % e)

        # 子模块 2：会员免费试用瓜分报名
        if not summary['risk_blocked']:
            try:
                self._jitter_sleep(1.0, 2.0)
                dp = self._run_benefit_divide_prize(selected_portal, page_data, referer)
                summary['divide_prize'] = dp
                if dp.get('auth_failed'):
                    summary['auth_failed'] = True
                    summary['ok'] = False
                    return summary
                if dp.get('risk_blocked'):
                    summary['risk_blocked'] = True
            except WpsError as e:
                summary['divide_prize'] = {'ok': False, 'msg': str(e)}
                self._log('天天领福利·瓜分报名异常（已隔离）：%s' % e)

        # 子模块 3：天天免费抽奖（若刚打卡则刷新一次页面获取新增次数）
        if not summary['risk_blocked']:
            try:
                lot_page = page_data
                if (summary.get('fragment') or {}).get('signed_now'):
                    self._jitter_sleep(1.0, 2.0)
                    lot_page = self.fetch_rubik_page(
                        selected_portal['activity_number'],
                        selected_portal['page_number'],
                        selected_portal.get('filter_params'),
                    )
                lot = self._run_benefit_lottery(selected_portal, lot_page, referer)
                summary['lottery'] = lot
                summary['rewards'].extend(lot.get('prizes') or [])
                if lot.get('auth_failed'):
                    summary['auth_failed'] = True
                    summary['ok'] = False
                    return summary
                if lot.get('risk_blocked'):
                    summary['risk_blocked'] = True
            except WpsError as e:
                summary['lottery'] = {'ok': False, 'msg': str(e)}
                self._log('天天领福利·抽奖异常（已隔离）：%s' % e)

        summary['rewards'] = _merge_rewards(summary['rewards'])
        parts = []
        if (summary.get('fragment') or {}).get('found'):
            frag_msg = str(summary['fragment'].get('msg') or '').strip()
            if frag_msg:
                parts.append(frag_msg if ('打卡' in frag_msg) else ('打卡：%s' % frag_msg))
        if (summary.get('divide_prize') or {}).get('joined'):
            parts.append('试用报名%d项' % summary['divide_prize']['joined'])
        if (summary.get('lottery') or {}).get('draws'):
            parts.append('福利抽奖%d次' % summary['lottery']['draws'])
        summary['msg'] = '，'.join(parts) if parts else '今日已处理'
        return summary

    # ------------------------------------------------------------ WPS 灵犀 ---

    def _lingxi_get_balance(self, base: str) -> Optional[int]:
        try:
            st, d = self._json(
                'GET',
                base + '/api/public/v1/credits/balance',
                origin=base,
                referer=base + '/',
            )
            if st != 200:
                return None
            data = d.get('data') if isinstance(d.get('data'), dict) else d
            if isinstance(data, dict):
                for key in ('balance', 'total_balance', 'credits', 'available', 'total', 'amount'):
                    val = _safe_int(data.get(key), None)
                    if val is not None:
                        return val
        except WpsError:
            pass
        return None

    def run_lingxi_checkin(self) -> Dict[str, Any]:
        """WPS 灵犀每日签到领智点（活动下线/无任务/404 时静默跳过不报故障）。"""
        res: Dict[str, Any] = {
            'ok': True,
            'skipped': False,
            'signed': False,
            'already_signed': False,
            'credits': None,
            'risk_blocked': False,
            'msg': '',
        }
        chosen_base = None
        tasks_payload = None
        unauth_seen = False

        for base in LINGXI_BASES:
            try:
                st, d = self._json(
                    'GET',
                    base + '/api/public/v1/tasks',
                    origin=base,
                    referer=base + '/',
                )
            except WpsError as e:
                res['msg'] = '网络异常（%s）' % e
                continue

            if st in (404, 410):
                continue
            err = _extract_error_msg(d, '')
            if st in (401, 403) or _is_auth_error_text(err):
                unauth_seen = True
                continue
            if _is_risk_error_text(err):
                res['risk_blocked'] = True
                res['msg'] = '触发风控校验'
                self._log('WPS 灵犀·触发风控校验（%s），已跳过' % err)
                return res
            if st == 200:
                chosen_base = base
                tasks_payload = d
                break

        if chosen_base is None or tasks_payload is None:
            res['skipped'] = True
            if unauth_seen:
                res['msg'] = '灵犀未授权或会话不可用，已跳过'
            else:
                res['msg'] = '灵犀任务接口暂不可用，已静默跳过'
            self._log('WPS 灵犀·%s' % res['msg'])
            return res

        # 兼容 tasks 在根或 data.tasks 下
        raw_tasks = tasks_payload.get('tasks')
        if raw_tasks is None and isinstance(tasks_payload.get('data'), dict):
            raw_tasks = tasks_payload['data'].get('tasks')
        if raw_tasks is None and isinstance(tasks_payload.get('data'), list):
            raw_tasks = tasks_payload['data']
        raw_tasks = raw_tasks if isinstance(raw_tasks, list) else []

        checkin_task = None
        for t in raw_tasks:
            if isinstance(t, dict) and t.get('task_key') == 'daily_check_in':
                checkin_task = t
                break

        if checkin_task is None:
            res['skipped'] = True
            res['credits'] = self._lingxi_get_balance(chosen_base)
            res['msg'] = '当前账号无每日签到活动，已静默跳过'
            self._log('WPS 灵犀·%s' % res['msg'])
            return res

        today = datetime.datetime.now().strftime('%Y-%m-%d')
        task_status = str(checkin_task.get('status') or '').lower()
        extra = checkin_task.get('extra') if isinstance(checkin_task.get('extra'), dict) else {}
        days_list = extra.get('check_in_days') if isinstance(extra.get('check_in_days'), list) else []

        claim_date = None
        already = task_status in ('claimed', 'completed', 'done')
        if not already and days_list:
            for day_item in days_list:
                if not isinstance(day_item, dict):
                    continue
                d_str = str(day_item.get('date') or '')
                d_st = str(day_item.get('status') or '').lower()
                if d_st == 'available':
                    claim_date = d_str or today
                    break
                if d_str == today and d_st in ('claimed', 'completed', 'done'):
                    already = True
        if not already and claim_date is None:
            claim_date = today

        if already:
            res['already_signed'] = True
            res['signed'] = True
            res['credits'] = self._lingxi_get_balance(chosen_base)
            res['msg'] = '今日已签到'
            self._log(
                'WPS 灵犀·今日已签到%s'
                % (('（智点余额 %s）' % res['credits']) if res['credits'] is not None else '')
            )
            return res

        try:
            st_c, d_c = self._json(
                'POST',
                chosen_base + '/api/public/v1/tasks/daily_check_in/claim',
                body={},
                params={'date': claim_date},
                origin=chosen_base,
                referer=chosen_base + '/',
            )
        except WpsError as e:
            res['ok'] = False
            res['msg'] = '领取请求异常：%s' % e
            self._log('WPS 灵犀·%s' % res['msg'])
            return res

        err_c = _extract_error_msg(d_c, '')
        if st_c in (404, 410):
            res['skipped'] = True
            res['msg'] = '签到入口已下线，已静默跳过'
            self._log('WPS 灵犀·%s' % res['msg'])
            return res
        if _is_risk_error_text(err_c):
            res['risk_blocked'] = True
            res['msg'] = '领取触发风控'
            self._log('WPS 灵犀·领取触发风控校验（%s），已停止' % err_c)
            return res

        c_status = str(
            d_c.get('status')
            or ((d_c.get('data') or {}).get('status') if isinstance(d_c.get('data'), dict) else '')
            or ''
        ).lower()
        if st_c == 200 and (
            d_c.get('result') == 'ok'
            or d_c.get('code') in (0, 200, 1000000)
            or c_status in ('claimed', 'completed', 'done')
        ):
            res['signed'] = True
            res['credits'] = self._lingxi_get_balance(chosen_base)
            res['msg'] = '签到领智点成功'
            self._log(
                'WPS 灵犀·签到领智点成功%s'
                % (('（智点余额 %s）' % res['credits']) if res['credits'] is not None else '')
            )
        elif 'already' in err_c.lower() or 'claimed' in err_c.lower() or '已领取' in err_c or '已签到' in err_c:
            res['signed'] = True
            res['already_signed'] = True
            res['credits'] = self._lingxi_get_balance(chosen_base)
            res['msg'] = '今日已签到'
            self._log('WPS 灵犀·今日已签到')
        else:
            res['ok'] = False
            res['msg'] = err_c or ('HTTP %d' % st_c)
            self._log('WPS 灵犀·签到未成功：%s' % res['msg'])
        return res

    # ------------------------------------------------------------ 主流程 ---

    def run_all(self, tasks_config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """执行完整多模块签到与福利流程，返回严格遵循全局契约的结构化字典。"""
        cfg = normalize_tasks_config(tasks_config)
        self.logs = []
        self.prizes = []
        self.rewards = []
        self.final_integral = None

        if not any(cfg.values()):
            msg = '未开启任何每日积分任务，请至少开启 1 项任务后再执行签到'
            self._log(msg)
            return {
                'status': 'transient_error',
                'ok': False,
                'auth_failed': False,
                'error_msg': msg,
                'integral': None,
                'before_integral': None,
                'delta': None,
                'days': 0,
                'nickname': '',
                'lingxi_credits': None,
                'rewards': [],
                'prizes': [],
                'summary': msg,
                'logs': list(self.logs),
                'module_results': {},
            }

        all_rewards: List[Dict[str, Any]] = []
        module_results: Dict[str, Any] = {}
        before_integral: Optional[int] = None
        after_integral: Optional[int] = None
        days = 0
        nickname = ''
        lingxi_credits: Optional[int] = None

        auth_failed = False
        transient_error = False
        error_msgs: List[str] = []

        need_task_center = cfg['sign_and_tasks'] or cfg['task_lottery']
        page: Optional[Dict[str, Any]] = None

        # 1. 拉取任务中心初始状态（含只读 user_stat 辅助连续天数）
        if need_task_center:
            try:
                page = self.page_info()
                before_integral = page.get('integral')
                after_integral = before_integral
                days = page.get('days') or 0
                nickname = page.get('nickname') or ''
                self._log(
                    '当前积分：%s，任务数：%d，免费抽奖次数：%d'
                    % (before_integral, len(page.get('tasks') or []), page.get('lottery') or 0)
                )
            except WpsAuthError as e:
                auth_failed = True
                error_msgs.append(str(e))
                self._log('任务中心登录态失效：%s' % e)
            except WpsRiskError as e:
                transient_error = True
                error_msgs.append(str(e))
                self._log('任务中心触发风控校验：%s' % e)
            except WpsError as e:
                transient_error = True
                error_msgs.append(str(e))
                self._log('读取任务中心异常：%s' % e)

            # 只读 user_stat 容错补充连续天数（绝不阻断）
            if not auth_failed and page is not None:
                stat = self.get_user_stat()
                if stat.get('ok') and stat.get('days') and not days:
                    days = stat['days']
                elif stat.get('auth_failed') and not page.get('sub_ts') and not before_integral:
                    auth_failed = True
                    error_msgs.append('Cookie 已失效，请重新扫码')
                    self._log('登录态检测失效（%s）' % stat.get('error'))

        # 2. 模块一：基础签到 + 日常任务
        sign_res: Dict[str, Any] = {'enabled': cfg['sign_and_tasks']}
        if cfg['sign_and_tasks'] and not auth_failed and page is not None:
            self._sleep(1.0)
            try:
                s_out = self.sign_in()
                sign_res['sign_in'] = s_out
                all_rewards.extend(s_out.get('rewards') or [])
                if s_out.get('auth_failed'):
                    auth_failed = True
                    error_msgs.append(s_out.get('msg') or '登录态失效')
                elif not s_out.get('ok'):
                    transient_error = True
                    error_msgs.append(s_out.get('msg') or '签到失败')
            except WpsAuthError as e:
                auth_failed = True
                error_msgs.append(str(e))
                self._log('签到认证失效：%s' % e)
            except WpsError as e:
                transient_error = True
                error_msgs.append(str(e))
                self._log('签到执行异常：%s' % e)

            if not auth_failed and not (sign_res.get('sign_in') or {}).get('risk_blocked'):
                tasks = page.get('tasks') or []
                if tasks:
                    self._sleep(1.0)
                    try:
                        t_out = self.run_tasks(tasks, task_cu=page.get('task_cu'))
                        sign_res['tasks'] = t_out
                        if t_out.get('auth_failed'):
                            auth_failed = True
                            error_msgs.append('任务执行期间登录态失效')
                    except WpsError as e:
                        sign_res['tasks'] = {'error': str(e)}
                        self._log('日常任务异常（已隔离）：%s' % e)
            module_results['sign_and_tasks'] = sign_res
        elif cfg['sign_and_tasks']:
            sign_res['skipped'] = True
            module_results['sign_and_tasks'] = sign_res

        # 3. 模块二：任务中心免费抽奖
        lot_res: Dict[str, Any] = {'enabled': cfg['task_lottery']}
        if cfg['task_lottery'] and not auth_failed and page is not None:
            try:
                # 签到与任务完成后刷新页面，确保拿到最新发放的免费抽奖次数
                if cfg['sign_and_tasks']:
                    self._sleep(1.0)
                    page = self.page_info()
                    after_integral = page.get('integral', after_integral)
                    if page.get('nickname'):
                        nickname = page['nickname']
                    if page.get('days'):
                        days = page['days']

                if not page.get('lottery_is_free', True):
                    self._log('任务中心抽奖场次疑似消耗积分，已按安全原则跳过')
                    lot_res.update({'ok': True, 'draws': 0, 'skipped': True})
                elif page.get('lottery', 0) > 0:
                    self._log('开始任务中心免费抽奖（剩余 %d 次）' % page['lottery'])
                    l_out = self.lottery(
                        page['lottery'],
                        lottery_cu=page.get('lottery_cu'),
                        session_id=page.get('lottery_session_id', 2),
                        source='task_lottery',
                        max_draws=MAX_LOTTERY_DRAWS,
                    )
                    lot_res.update(l_out)
                    all_rewards.extend(l_out.get('prizes') or [])
                    if l_out.get('auth_failed'):
                        auth_failed = True
                        error_msgs.append('抽奖期间登录态失效')
                    else:
                        self._log('任务中心抽奖完成：共 %d 次' % l_out['draws'])
                else:
                    lot_res.update({'ok': True, 'draws': 0})
            except WpsAuthError as e:
                auth_failed = True
                error_msgs.append(str(e))
                self._log('抽奖刷新认证失效：%s' % e)
            except WpsError as e:
                lot_res['error'] = str(e)
                self._log('任务中心抽奖异常（已隔离）：%s' % e)
            module_results['task_lottery'] = lot_res
        elif cfg['task_lottery']:
            lot_res['skipped'] = True
            module_results['task_lottery'] = lot_res

        # 4. 模块三：天天领福利（打卡领会员 + 试用瓜分 + 独立免费抽奖）
        if cfg['daily_benefits'] and not auth_failed:
            self._jitter_sleep(1.0, 2.0)
            try:
                db_out = self.run_daily_benefits()
                module_results['daily_benefits'] = db_out
                all_rewards.extend(db_out.get('rewards') or [])
                if db_out.get('auth_failed'):
                    auth_failed = True
                    error_msgs.append(db_out.get('msg') or '天天领福利认证失效')
            except WpsError as e:
                module_results['daily_benefits'] = {'ok': False, 'error': str(e)}
                self._log('天天领福利异常（已隔离）：%s' % e)
        else:
            module_results['daily_benefits'] = {'enabled': cfg['daily_benefits'], 'skipped': True}

        # 5. 模块四：WPS 灵犀每日签到领智点（严格隔离，下线/无任务静默跳过）
        if cfg['lingxi_checkin'] and not auth_failed:
            self._jitter_sleep(0.8, 1.8)
            try:
                lx_out = self.run_lingxi_checkin()
                module_results['lingxi_checkin'] = lx_out
                if lx_out.get('credits') is not None:
                    lingxi_credits = lx_out['credits']
            except WpsError as e:
                module_results['lingxi_checkin'] = {'ok': False, 'skipped': True, 'error': str(e)}
                self._log('WPS 灵犀异常（已隔离）：%s' % e)
        else:
            module_results['lingxi_checkin'] = {'enabled': cfg['lingxi_checkin'], 'skipped': True}

        # 6. 最终资产与连续签到天数回读（仅在未认证失效且开启了任务中心模块时）
        if need_task_center and not auth_failed and page is not None:
            try:
                final = self.page_info()
                if final.get('integral') is not None:
                    after_integral = final['integral']
                if final.get('nickname'):
                    nickname = final['nickname']
                if final.get('days'):
                    days = final['days']
                self._log('最终积分：%s' % after_integral)
            except WpsError:
                pass
            m_info = self.get_month_info()
            if m_info.get('ok') and m_info.get('days'):
                days = m_info['days']
            elif not days:
                st_info = self.get_user_stat()
                if st_info.get('ok') and st_info.get('days'):
                    days = st_info['days']

        # 7. 汇总三态、增量与人话摘要
        merged_rewards = _merge_rewards(all_rewards)
        self.rewards = merged_rewards
        self.prizes = merged_rewards
        self.final_integral = after_integral

        delta = (
            (after_integral - before_integral)
            if (after_integral is not None and before_integral is not None)
            else None
        )

        if auth_failed:
            status = 'auth_failed'
            err_msg = error_msgs[0] if error_msgs else 'Cookie 已失效，请重新扫码'
        elif transient_error:
            status = 'transient_error'
            err_msg = error_msgs[0] if error_msgs else '网络或上游服务临时异常，请稍后重试'
        else:
            status = 'ok'
            err_msg = ''

        summary = self._build_summary(
            status=status,
            err_msg=err_msg,
            module_results=module_results,
            integral=after_integral,
            delta=delta,
            lingxi_credits=lingxi_credits,
            rewards=merged_rewards,
        )

        return {
            'status': status,
            'ok': status == 'ok',
            'auth_failed': status == 'auth_failed',
            'error_msg': err_msg,
            'integral': after_integral,
            'before_integral': before_integral,
            'delta': delta,
            'days': days,
            'nickname': nickname,
            'lingxi_credits': lingxi_credits,
            'rewards': merged_rewards,
            'prizes': merged_rewards,
            'summary': summary,
            'logs': list(self.logs),
            'module_results': module_results,
        }

    @staticmethod
    def _build_summary(
        *,
        status: str,
        err_msg: str,
        module_results: Dict[str, Any],
        integral: Optional[int],
        delta: Optional[int],
        lingxi_credits: Optional[int],
        rewards: List[Dict[str, Any]],
    ) -> str:
        if status == 'auth_failed':
            return '登录已失效：%s' % err_msg
        if status == 'transient_error':
            return '执行未完成：%s' % err_msg

        parts: List[str] = []
        st = module_results.get('sign_and_tasks') or {}
        si = st.get('sign_in') or {}
        if si.get('ok'):
            parts.append('今日已签' if si.get('already_signed') else '签到成功')
        tk = st.get('tasks') or {}
        done_tasks = (tk.get('completed') or 0) + (tk.get('rewarded') or 0)
        if done_tasks > 0:
            parts.append('任务 %d 项' % done_tasks)

        lot = module_results.get('task_lottery') or {}
        if lot.get('draws'):
            parts.append('抽奖 %d 次' % lot['draws'])

        db = module_results.get('daily_benefits') or {}
        if db and not db.get('skipped') and db.get('msg'):
            parts.append('福利：%s' % db['msg'])

        lx = module_results.get('lingxi_checkin') or {}
        if lx.get('signed') and not lx.get('skipped'):
            lx_str = '灵犀已签'
            if lingxi_credits is not None:
                lx_str += '（智点 %d）' % lingxi_credits
            parts.append(lx_str)

        if integral is not None:
            if delta is not None and delta > 0:
                parts.append('积分 +%d（现 %d）' % (delta, integral))
            else:
                parts.append('当前积分 %d' % integral)

        non_thanks = [r for r in rewards if '谢谢参与' not in r.get('name', '')]
        if non_thanks and not parts:
            parts.append('获得 %d 项奖励' % len(non_thanks))

        return '，'.join(parts) if parts else '执行完成'
