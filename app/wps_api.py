#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WPS 签到与多渠道积分福利业务层 - 纯 Python 标准库，零第三方依赖。

核心能力（全部直连 WPS 官方域名，无第三方中转，严守「只增不耗」与零风控绕过原则）：
  1. 任务中心基础签到（RSA + AES-CBC 本地加密）与双端日常任务（H5 + PC 独有任务补全，按 task_event 精准分流，完成后二次补领待领奖励）
  2. 任务中心免费抽奖（严格仅免费 times > 0 执行，单轮上限 20 次）
  3. 天天领福利（tiance 动态发现 + 跨页组件聚合，含 7 天碎片打卡领会员、会员试用瓜分报名、独立免费抽奖，以及可选 10:00 后顺手免费权益）
  4. WPS 灵犀每日签到领智点（兼容旧版 tasks 与新版 growth_plan，活动下线时静默跳过）
  5. 只读验活与资产查询（page_info + user_stat + month_info + 积分商城只读月底过期积分检测）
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
BASE_STORE = 'https://le.wps.cn'
BASE_VAS = 'https://vas.wps.cn'
TIANCE_MARKET_URL = 'https://tiance.wps.cn/dce/exec/api/market/activity'
LINGXI_BASES = ('https://lingxi.wps.cn', 'https://lingxi.kdocs.cn')

# 官方积分商城纯积分 WPS 会员类目与会员资格映射（对齐官方 common-exchange-dialog-pc）
VIP_GOODS_CATE_ID = '43'
VIP_SKU_PRIORITY = ('vip_365', 'vip_pro_plus', 'vip_pro', 'vip_ai', '40', '20', '12')
VIP_QUALIFYING_SKUS = ('vip_365', 'vip_pro_plus', 'vip_pro', 'vip_ai', '40', '20')
VIP_SKU_NAMES = {
    'vip_365': 'WPS 365 会员',
    'vip_pro_plus': 'WPS 大会员',
    'vip_pro': 'WPS 超级会员',
    'vip_ai': 'WPS AI 会员',
    '40': 'WPS 超级会员',
    '20': 'WPS 会员',
    '12': '稻壳会员',
}

# 任务中心默认活动入口（支持从 page_info 动态提取组件编号，以下仅作为兜底）
ACTIVITY = 'HD2025031821201822'
PAGE = 'YM2025040908558269'
PAGE_PC = 'YM2025031821202008'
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

# 官方积分商城（纯只读查询月底过期积分与兑换指引入口，绝不执行任何消耗积分操作）
POINTS_MALL_DEFAULT_URL = 'https://personal-act.wps.cn/rubik2/portal/HD2025091109421588/YM2025091109420092'
POINTS_MALL_FALLBACK_PORTALS = (
    {
        'activity_number': 'HD2025091109421588',
        'page_number': 'YM2025091109420092',
        'filter_params': {},
        'title': '积分商城',
    },
    {
        'activity_number': 'HD2025091109421588',
        'page_number': 'YM2025091121369865',
        'filter_params': {},
        'title': '积分商城',
    },
)
POINTS_MALL_TARGET_TITLES = ('积分商城', '积分兑换', '积分好礼')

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

# 统一 5 项任务配置默认值（第 5 项限时免费权益默认关闭，由用户按需开启）
DEFAULT_TASKS_CONFIG: Dict[str, bool] = {
    'sign_and_tasks': True,
    'task_lottery': True,
    'daily_benefits': True,
    'lingxi_checkin': True,
    'daily_privilege_select': False,
}

# 安全上限与过滤策略
MAX_LOTTERY_DRAWS = 20
_MAX_API_RESP_BYTES = 4 * 1024 * 1024
_OFFICIAL_WPS_HOST_SUFFIXES = ('wps.cn', 'kdocs.cn')


def is_official_wps_https_url(url: Any) -> bool:
    """校验请求或重定向目标是否严格属于 WPS / 金山文档官方 HTTPS 域名（防跨站重定向泄露 Cookie）。"""
    u = str(url or '').strip()
    if not u or any(ch in u for ch in ('\r', '\n', '\x00')):
        return False
    try:
        parsed = urllib.parse.urlsplit(u)
    except ValueError:
        return False
    if parsed.scheme.lower() != 'https':
        return False
    if parsed.username or parsed.password:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or '').strip().lower().rstrip('.')
    if not host:
        return False
    return any(host == sfx or host.endswith('.' + sfx) for sfx in _OFFICIAL_WPS_HOST_SUFFIXES)


class _SafeWpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """仅允许在官方 .wps.cn / .kdocs.cn HTTPS 域名内重定向，严禁跨站或降级 HTTP 带出 Cookie。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, str(newurl or ''))
        if not is_official_wps_https_url(resolved):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                '已拦截非官方或非 HTTPS 重定向目标: %s' % resolved[:120],
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)

# 明确不可/不应由自动化执行的 task_event
SKIP_EVENTS = {
    'trade',             # 付费消费/开会员
    'combo',             # 组合消费任务（如在任务中心完成任意消费）
    'invite',            # 邀请好友助力
    'auth',              # 学生认证等实名认证
    'exchange_traffic',  # 跳苏宁/微博/喜马拉雅等第三方拉新广告
    'weibo_share',       # 发微博推荐等三方社交外链
}
# 保守跳过需要客户端原生回调/推送授权/功能实操的事件，避免日志大面积无效报错
CONSERVATIVE_SKIP_EVENTS = {
    'desktop_install',   # 添加桌面小组件
    'desktop_visit',     # 从桌面小组件来访
    'subscribe',         # 需微信 OAuth 订阅授权回调 open_id，纯服务端无法触发
    'func_exp',          # 需在客户端实际执行 PDF 转换/合并文档等功能体验
}
# 标题关键词双保险（防止活动后台缺失或更改 task_event）
SKIP_KEYWORDS = (
    '消费', '邀请', '微博', '苏宁易购', '喜马拉雅', '开通会员',
    '学生认证', '教师认证', '完善生日', '桌面小组件', '小组件',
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
    """将任务开关配置规范化为标准布尔字典。"""
    out = dict(DEFAULT_TASKS_CONFIG)
    if isinstance(cfg, dict):
        for k in DEFAULT_TASKS_CONFIG:
            if k in cfg and cfg[k] is not None:
                out[k] = bool(cfg[k])
    return out


def is_safe_wps_portal_url(url: Any) -> bool:
    """校验链接是否为合法的 WPS 官方 Rubik 活动页 HTTPS 地址。"""
    u = str(url or '').strip()
    if not u:
        return False
    try:
        parsed = urllib.parse.urlsplit(u)
    except ValueError:
        return False
    if parsed.scheme.lower() != 'https':
        return False
    if (parsed.hostname or '').lower() != 'personal-act.wps.cn':
        return False
    return bool(re.match(r'^/rubik2/portal/HD\d+/YM\d+/?$', parsed.path or ''))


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
        self._opener = urllib.request.build_opener(_SafeWpsRedirectHandler())

        self.logs: List[str] = []
        self.prizes: List[Dict[str, Any]] = []
        self.rewards: List[Dict[str, Any]] = []
        self.final_integral: Optional[int] = None
        self._tiance_links_cache: Optional[List[Dict[str, str]]] = None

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

        if not is_official_wps_https_url(full_url):
            raise WpsError('拒绝请求非 WPS 官方 HTTPS 接口: %s' % str(full_url)[:120])

        last_err: Optional[Exception] = None
        total_attempts = self.max_retries + 1
        for attempt in range(total_attempts):
            req = urllib.request.Request(full_url, data=data, headers=headers or {}, method=method)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    buf = resp.read(_MAX_API_RESP_BYTES + 1)
                    if len(buf) > _MAX_API_RESP_BYTES:
                        raise WpsNetworkError('上游响应体积超过 4MB 安全上限')
                    raw = buf.decode('utf-8', errors='replace')
                    return resp.status, raw
            except urllib.error.HTTPError as e:
                try:
                    raw = e.read(65536).decode('utf-8', errors='replace')
                except Exception:
                    raw = ''
                if 300 <= e.code < 400:
                    raise WpsError('请求遭遇非法跨站重定向（HTTP %d）：%s' % (e.code, e.reason or ''))
                # 5xx / 429 属于临时上游故障，允许退避重试；4xx 直接返回
                if e.code in (429, 500, 502, 503, 504) and attempt + 1 < total_attempts:
                    backoff = (1.0 * (2 ** attempt)) + (secrets.randbelow(400) / 1000.0)
                    self._sleep(backoff)
                    continue
                return e.code, raw
            except WpsError:
                raise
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

    def page_info(
        self,
        *,
        activity_number: str = ACTIVITY,
        page_number: str = PAGE,
        filter_params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """读取任务中心页面资产、任务列表与动态组件编号（默认 H5 页，可指定 PC 页）。"""
        fp = FILTER_PARAMS if (filter_params is None and page_number == PAGE) else (filter_params or {})
        d = self.fetch_rubik_page(activity_number, page_number, fp)
        default_task_cu = copy.deepcopy(CU) if page_number == PAGE else {
            'activity_number': activity_number,
            'page_number': page_number,
            'component_number': '',
            'component_node_id': '',
            'filter_params': fp,
        }
        default_lot_cu = copy.deepcopy(CU_LOTTERY) if page_number == PAGE else {
            'activity_number': activity_number,
            'page_number': page_number,
            'component_number': '',
            'component_node_id': '',
            'filter_params': fp,
        }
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
            'task_cu': default_task_cu,
            'lottery_cu': default_lot_cu,
            'page_number': page_number,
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
                        'activity_number': activity_number,
                        'page_number': page_number,
                        'component_number': item['number'],
                        'component_node_id': item['component_node_id'],
                        'filter_params': fp,
                    }
            if item.get('server_time'):
                out['server_time'] = _safe_int(item.get('server_time'), 0) or 0
            sub = item.get('subscribe')
            if isinstance(sub, dict) and sub.get('timestamp'):
                out['sub_ts'] = _safe_int(sub.get('timestamp'), 0) or 0
            if item.get('type') == 45 and item.get('lottery_v2'):
                if item.get('number') and item.get('component_node_id'):
                    out['lottery_cu'] = {
                        'activity_number': activity_number,
                        'page_number': page_number,
                        'component_number': item['number'],
                        'component_node_id': item['component_node_id'],
                        'filter_params': fp,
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

        month_expire: Optional[int] = None
        mall_url = POINTS_MALL_DEFAULT_URL
        vip_info: Dict[str, Any] = {}
        frag_info: Dict[str, Any] = {}
        if valid:
            mall = self.get_points_mall_info()
            if mall.get('ok'):
                month_expire = mall.get('month_expire')
                if is_safe_wps_portal_url(mall.get('mall_url')):
                    mall_url = mall['mall_url']
                if integral is None and mall.get('user_integral') is not None:
                    integral = mall['user_integral']
            vip_info = self.get_vip_status()
            frag_info = self.get_fragment_progress()

        return {
            'uid': self.user_id,
            'integral': integral,
            'month_expire': month_expire,
            'mall_url': mall_url,
            'vip_status': vip_info if vip_info.get('ok') else None,
            'fragment_progress': frag_info if frag_info.get('found') else None,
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

    # ------------------------------------------------------ 官方积分商城（只读）---

    def _fetch_tiance_raw_links(self) -> List[Dict[str, str]]:
        """实例级缓存 tiance.wps.cn 活动入口候选列表，避免积分商城与天天领福利重复请求。"""
        if self._tiance_links_cache is not None:
            return list(self._tiance_links_cache)
        raw_links: List[Dict[str, str]] = []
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
                self._collect_portal_candidates(d.get('data'), raw_links)
            except WpsError:
                continue
        self._tiance_links_cache = raw_links
        return list(raw_links)

    def discover_points_mall_portal(self) -> List[Dict[str, Any]]:
        """只读通过 tiance.wps.cn 动态发现官方「积分商城」入口，失败回退官方默认入口。"""
        candidates: List[Dict[str, Any]] = []
        seen = set()

        for item in self._fetch_tiance_raw_links():
            portal = self._parse_portal_link(item['link'])
            if not portal:
                continue
            title = str(item.get('title') or '').strip()
            pos = str(portal.get('position') or '').lower()
            is_mall = (
                any(t in title for t in POINTS_MALL_TARGET_TITLES)
                or ('integral' in pos)
                or ('jf_mall' in pos)
            )
            if not is_mall:
                continue
            key = (portal['activity_number'], portal['page_number'])
            if key in seen:
                continue
            seen.add(key)
            portal['title'] = title or '积分商城'
            candidates.append(portal)

        for fb in POINTS_MALL_FALLBACK_PORTALS:
            key = (fb['activity_number'], fb['page_number'])
            if key not in seen:
                seen.add(key)
                candidates.append(copy.deepcopy(fb))
        return candidates

    def get_points_mall_info(self) -> Dict[str, Any]:
        """纯只读查询官方积分商城：提取 month_expire、安全直达链接与动态组件信息。

        严守「只增不耗」：只读 GET page_info 的 integral_waterfall，绝不触发付费抽奖或秒杀兑换。
        """
        out: Dict[str, Any] = {
            'ok': False,
            'month_expire': None,
            'user_integral': None,
            'mall_url': POINTS_MALL_DEFAULT_URL,
            'portal': '',
            'waterfall_cu': None,
            'exchange_params': {
                'channel': 'pc_welfare',
                'source': 'pc_store',
                'integral_source': 'store',
            },
        }
        portals = self.discover_points_mall_portal()
        for portal in portals[:2]:
            act = portal.get('activity_number') or ''
            pg = portal.get('page_number') or ''
            if not act or not pg:
                continue
            try:
                data = self.fetch_rubik_page(act, pg, portal.get('filter_params') or {})
            except WpsError:
                continue
            for item in data.get('data') or []:
                if not isinstance(item, dict):
                    continue
                iw = item.get('integral_waterfall')
                if not isinstance(iw, dict):
                    continue
                clean_url = '%s/rubik2/portal/%s/%s' % (BASE_ACT, act, pg)
                out['ok'] = True
                out['portal'] = '%s/%s' % (act, pg)
                if is_safe_wps_portal_url(clean_url):
                    out['mall_url'] = clean_url
                me = _safe_int(iw.get('month_expire'), None)
                if me is not None and me >= 0:
                    out['month_expire'] = me
                ui = _safe_int(iw.get('user_integral'), None)
                if ui is not None and ui >= 0:
                    out['user_integral'] = ui
                if item.get('number') and item.get('component_node_id'):
                    out['waterfall_cu'] = {
                        'activity_number': act,
                        'page_number': pg,
                        'component_number': item['number'],
                        'component_node_id': item['component_node_id'],
                        'filter_params': portal.get('filter_params') or {},
                    }
                ep = ((iw.get('strategy_config') or {}).get('exchange_params')) or {}
                if isinstance(ep, dict):
                    out['exchange_params'] = {
                        'channel': str(ep.get('channel') or 'pc_welfare'),
                        'source': str(ep.get('source') or 'pc_store'),
                        'integral_source': str(ep.get('integral_source') or 'store'),
                    }
                return out
        return out

    def get_vip_status(self) -> Dict[str, Any]:
        """纯只读查询 WPS 官方当前有效会员态（对齐 ksovas list_merchandise 逻辑）。"""
        out: Dict[str, Any] = {
            'ok': False,
            'is_vip': False,
            'sku_key': '',
            'vip_name': '',
            'expire_time': 0,
            'expire_date': '',
            'remain_days': 0,
            'error': '',
        }
        try:
            st, d = self._json(
                'GET',
                BASE_VAS + '/query/api/v1/list_merchandise',
                params={'scope': 'web-vip', 'group_id': '0'},
                origin=BASE_ACT,
                referer=BASE_ACT + '/',
            )
        except WpsError as e:
            out['error'] = str(e)
            return out

        if st in (401, 403):
            out['error'] = '未登录或会话已失效'
            return out
        if st != 200:
            out['error'] = _extract_error_msg(d, 'HTTP %d' % st)
            return out

        payload = d.get('data') if isinstance(d.get('data'), dict) else d
        merchandises = payload.get('merchandises')
        if not isinstance(merchandises, list):
            if d.get('result') not in ('ok', None) and d.get('code') not in (0, 200, 1000000, None):
                out['error'] = _extract_error_msg(d, '查询会员态失败')
                return out
            merchandises = []

        srv_ts = _safe_int(payload.get('server_time') or d.get('server_time'), 0) or int(time.time())
        if srv_ts > 10_000_000_000:
            srv_ts //= 1000

        enabled = []
        for m in merchandises:
            if not isinstance(m, dict):
                continue
            sk = str(m.get('sku_key') or '').strip()
            if sk not in VIP_SKU_PRIORITY:
                continue
            eff = _safe_int(m.get('effect_time'), 0) or 0
            exp = _safe_int(m.get('expire_time'), 0) or 0
            if eff > 10_000_000_000:
                eff //= 1000
            if exp > 10_000_000_000:
                exp //= 1000
            if eff <= srv_ts <= exp:
                enabled.append((sk, exp))

        out['ok'] = True
        chosen_sk = ''
        chosen_exp = 0
        for sk_pref in VIP_SKU_PRIORITY:
            matches = [exp for sk, exp in enabled if sk == sk_pref]
            if matches:
                chosen_sk = sk_pref
                chosen_exp = max(matches)
                break

        if chosen_sk:
            out['sku_key'] = chosen_sk
            out['vip_name'] = VIP_SKU_NAMES.get(chosen_sk, 'WPS 会员')
            out['is_vip'] = chosen_sk in VIP_QUALIFYING_SKUS
            out['expire_time'] = chosen_exp
            if chosen_exp > 0:
                out['expire_date'] = datetime.datetime.fromtimestamp(chosen_exp).strftime('%Y-%m-%d')
                out['remain_days'] = max(1, int((chosen_exp - srv_ts + 86399) // 86400))
        else:
            out['vip_name'] = '非会员'
            out['is_vip'] = False
        return out

    def check_exchange_need_sms(self) -> Dict[str, Any]:
        """纯只读探测官方兑换前是否需要阿里云滑块与短信验证（le.wps.cn/store/v1/exchange/need_sms）。"""
        out: Dict[str, Any] = {'ok': False, 'need_sms': None, 'msg': ''}
        try:
            st, d = self._json(
                'GET',
                BASE_STORE + '/store/v1/exchange/need_sms',
                origin=BASE_ACT,
                referer=BASE_ACT + '/',
            )
        except WpsError as e:
            out['msg'] = str(e)
            return out

        if st in (401, 403):
            out['msg'] = '未登录或会话已失效'
            return out
        if st == 200 and (d.get('result') == 'ok' or 'data' in d):
            out['ok'] = True
            out['need_sms'] = bool(d.get('data'))
            out['msg'] = '需要官方滑块/短信安全校验' if out['need_sms'] else '免短信验证（支持软件内直兑）'
            return out
        out['msg'] = _extract_error_msg(d, 'HTTP %d' % st)
        return out

    def fetch_vip_exchange_goods(self, channel: str = 'pc_welfare') -> Dict[str, Any]:
        """纯只读拉取官方积分商城「会员专享」纯积分 0 元 WPS 会员商品列表。"""
        out: Dict[str, Any] = {'ok': False, 'goods': [], 'msg': ''}
        try:
            st, d = self._json(
                'GET',
                BASE_STORE + '/store/v1/goods/list',
                params={
                    'offset': '0',
                    'limit': '30',
                    'channel': channel or 'pc_welfare',
                    'cate_id': VIP_GOODS_CATE_ID,
                },
                origin=BASE_ACT,
                referer=BASE_ACT + '/',
            )
        except WpsError as e:
            out['msg'] = str(e)
            return out

        if st != 200 or d.get('result') != 'ok':
            out['msg'] = _extract_error_msg(d, '拉取会员商品列表失败')
            return out

        raw_list = ((d.get('data') or {}).get('list')) or []
        goods = []
        for g in raw_list:
            if not isinstance(g, dict):
                continue
            cost_money = g.get('cost_money') or 0
            try:
                if float(cost_money) > 0:
                    continue
            except (TypeError, ValueError):
                continue
            gtype = str(g.get('goods_type') or '').strip().lower()
            origin_tag = str(g.get('meta_origin') or '').strip().lower()
            name = str(g.get('name') or '').strip()
            if gtype != 'new_privilege' or (origin_tag != 'wps' and 'WPS' not in name.upper()):
                continue
            gid = _safe_int(g.get('goods_id'), 0) or 0
            cost_rice = _safe_int(g.get('cost_rice'), 0) or 0
            quota = _safe_int(g.get('quota'), 0) or 0
            if gid <= 0 or cost_rice <= 0 or not name:
                continue
            goods.append({
                'goods_id': gid,
                'name': name,
                'subject': str(g.get('subject') or name).strip(),
                'cost_rice': cost_rice,
                'cost_money': 0,
                'quota': max(0, quota),
                'stock': max(0, _safe_int(g.get('stock'), 0) or 0),
                'member_limit': str(g.get('member_limit') or '').strip(),
                'goods_type': gtype,
                'meta_origin': origin_tag or 'wps',
            })
        goods.sort(key=lambda x: (x['cost_rice'], x['goods_id']))
        out['ok'] = True
        out['goods'] = goods
        return out

    @staticmethod
    def _extract_fragment_progress_from_page(page_data: Dict[str, Any]) -> Dict[str, Any]:
        """从天天领福利 page_data 中只读解析 7 天打卡领临时会员进度。"""
        out: Dict[str, Any] = {
            'found': False,
            'signed_days': 0,
            'target_days': 7,
            'remaining_days': 7,
            'today_signed': False,
            'can_receive': False,
            'received': False,
            'reward_name': '免费临时会员',
        }
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            fc = item.get('fragment_collect')
            if not isinstance(fc, dict) or not (item.get('type') == 42 or fc.get('sign_records')):
                continue
            records = [r for r in (fc.get('sign_records') or []) if isinstance(r, dict)]
            target_days = len(records) if 3 <= len(records) <= 14 else 7
            signed_days = sum(1 for r in records if r.get('sign_status') == 'signed')
            sign_date = WpsClient._resolve_fragment_sign_date(item, records)
            today_rec = next((r for r in records if r.get('sign_date') == sign_date), {})
            today_signed = (today_rec.get('sign_status') == 'signed')
            received = bool(fc.get('has_received') or fc.get('reward_received'))
            reward_name = ''
            for r in records:
                cand = str(r.get('reward_title') or r.get('reward_name') or '').strip()
                if cand and (r.get('has_big_prize') or '会员' in cand):
                    reward_name = cand
                    if '会员' in cand:
                        break
            if not reward_name or '会员' not in reward_name:
                reward_name = '免费临时会员'
            out.update({
                'found': True,
                'signed_days': signed_days,
                'target_days': target_days,
                'remaining_days': max(0, target_days - signed_days),
                'today_signed': today_signed,
                'can_receive': bool(signed_days >= target_days and not received),
                'received': received,
                'reward_name': reward_name or '免费临时会员',
            })
            return out
        return out

    def get_fragment_progress(self) -> Dict[str, Any]:
        """纯只读探测天天领福利 7 天打卡领临时会员进度（用于展示还差几天获临时会员）。"""
        portals = self.discover_daily_benefits_portal()
        for portal in portals[:2]:
            try:
                data = self.fetch_rubik_page(
                    portal['activity_number'],
                    portal['page_number'],
                    portal.get('filter_params'),
                )
            except WpsError:
                continue
            prog = self._extract_fragment_progress_from_page(data)
            if prog.get('found'):
                return prog
        return {
            'found': False,
            'signed_days': 0,
            'target_days': 7,
            'remaining_days': 7,
            'today_signed': False,
            'can_receive': False,
            'received': False,
            'reward_name': '免费临时会员',
        }

    def get_vip_mall_overview(self) -> Dict[str, Any]:
        """纯只读聚合软件内「WPS 会员兑换中心」所需全部实时状态（绝不扣积分）。"""
        mall = self.get_points_mall_info()
        ep = mall.get('exchange_params') or {}
        channel = str(ep.get('channel') or 'pc_welfare')
        goods_res = self.fetch_vip_exchange_goods(channel=channel)
        vip = self.get_vip_status()
        sms = self.check_exchange_need_sms()
        frag = self.get_fragment_progress()

        integral = mall.get('user_integral')
        if integral is None:
            try:
                pg = self.page_info()
                integral = pg.get('integral')
            except WpsError:
                pass

        is_vip = bool(vip.get('is_vip')) if vip.get('ok') else None
        need_sms = sms.get('need_sms') if sms.get('ok') else None
        enriched_goods = []
        for g in (goods_res.get('goods') or []):
            item = dict(g)
            need_member = bool(item.get('member_limit'))
            quota = item['quota']
            cost = item['cost_rice']
            can_direct = True
            reason = ''
            if quota <= 0:
                can_direct = False
                reason = '今日已兑完'
            elif integral is not None and integral < cost:
                can_direct = False
                reason = '还差 %d 积分' % (cost - integral)
            elif need_member and is_vip is False:
                can_direct = False
                reason = '需有效 WPS 会员身份'
            elif need_sms is True:
                can_direct = False
                reason = '需官方滑块/短信验证'
            item['can_exchange_now'] = can_direct
            item['disabled_reason'] = reason
            enriched_goods.append(item)

        return {
            'ok': bool(mall.get('ok') or goods_res.get('ok')),
            'integral': integral,
            'month_expire': mall.get('month_expire'),
            'mall_url': mall.get('mall_url') or POINTS_MALL_DEFAULT_URL,
            'vip_status': vip,
            'need_sms': need_sms,
            'need_sms_checked': bool(sms.get('ok')),
            'need_sms_msg': sms.get('msg') or '',
            'fragment_progress': frag,
            'goods': enriched_goods,
            'goods_ok': bool(goods_res.get('ok')),
            'goods_msg': goods_res.get('msg') or '',
        }

    def exchange_vip_goods(self, goods_id: int) -> Dict[str, Any]:
        """用户手动二次确认后执行的纯积分 0 元 WPS 会员直兑（5 重安全校验，绝不自动调用）。"""
        gid = _safe_int(goods_id, 0) or 0
        if gid <= 0:
            return {'ok': False, 'need_sms': False, 'need_official_page': False, 'msg': '无效的商品编号'}

        # 1. 拉取官方商城页动态组件编号与当前积分
        mall = self.get_points_mall_info()
        mall_url = mall.get('mall_url') or POINTS_MALL_DEFAULT_URL
        wf_cu = mall.get('waterfall_cu')
        ep = mall.get('exchange_params') or {'channel': 'pc_welfare', 'source': 'pc_store', 'integral_source': 'store'}
        if not mall.get('ok') or not wf_cu:
            return {
                'ok': False, 'need_sms': False, 'need_official_page': True, 'mall_url': mall_url,
                'msg': '未能获取官方积分商城兑换组件信息，请点击下方按钮前往官方商城兑换',
            }

        # 2. 校验目标商品：仅允许纯积分 0 元 WPS 官方会员商品且库存 > 0
        goods_res = self.fetch_vip_exchange_goods(channel=ep.get('channel') or 'pc_welfare')
        if not goods_res.get('ok'):
            return {
                'ok': False, 'need_sms': False, 'need_official_page': True, 'mall_url': mall_url,
                'msg': '拉取官方会员商品列表失败：%s' % (goods_res.get('msg') or '请稍后重试'),
            }
        target = next((g for g in (goods_res.get('goods') or []) if g['goods_id'] == gid), None)
        if target is None:
            return {
                'ok': False, 'need_sms': False, 'need_official_page': True, 'mall_url': mall_url,
                'msg': '仅支持软件内直兑 WPS 官方纯积分（0 元）会员商品；该商品不在直兑白名单内，请前往官方商城操作',
            }
        if target['quota'] <= 0:
            return {
                'ok': False, 'need_sms': False, 'need_official_page': False, 'mall_url': mall_url,
                'msg': '「%s」今日额度已兑完，请明天再试或选择其他档位' % target['name'],
            }
        cur_integral = mall.get('user_integral')
        if cur_integral is not None and cur_integral < target['cost_rice']:
            return {
                'ok': False, 'need_sms': False, 'need_official_page': False, 'mall_url': mall_url,
                'msg': '积分不足：兑换「%s」需 %d 积分，当前仅 %d 积分' % (target['name'], target['cost_rice'], cur_integral),
            }

        # 3. 校验当前是否满足 member_limit 会员身份门槛
        vip = self.get_vip_status()
        if target.get('member_limit') and vip.get('ok') and not vip.get('is_vip'):
            frag = self.get_fragment_progress()
            hint = ''
            if frag.get('found') and frag.get('remaining_days', 0) > 0:
                hint = '（天天领福利再打卡 %d 天即可免费领临时会员，领到有效期内再来 0 元续期）' % frag['remaining_days']
            return {
                'ok': False, 'need_sms': False, 'need_official_page': True, 'mall_url': mall_url,
                'msg': '当前账号为非会员，无法纯积分 0 元兑换「会员专享」档位%s；也可前往官方商城查看「1元起兑」' % hint,
            }

        # 4. 兑换前强制探测 need_sms：若官方要求阿里云滑块+短信验证，严禁绕过，直接引导官网
        sms = self.check_exchange_need_sms()
        if not sms.get('ok') or sms.get('need_sms') is not False:
            return {
                'ok': False,
                'need_sms': True,
                'need_official_page': True,
                'mall_url': mall_url,
                'msg': 'WPS 官方触发了资产安全核验（需完成阿里云智能滑块与手机短信验证码），本助手不绕过任何安全验证，请点击下方按钮前往 WPS 官方商城完成兑换',
            }

        # 5. 单次调用官方 integral_waterfall.exchange
        body = {
            'component_uniq_number': wf_cu,
            'component_type': 30,
            'component_action': 'integral_waterfall.exchange',
            'integral_waterfall': {
                'goods_id': gid,
                'num': 1,
                'channel': ep.get('channel') or 'pc_welfare',
                'source': ep.get('source') or 'pc_store',
                'integral_source': ep.get('integral_source') or 'store',
                'extra': {},
            },
        }
        st, d = self._component_action(body, referer=mall_url)
        err = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(err):
            return {
                'ok': False, 'auth_failed': True, 'need_sms': False, 'need_official_page': False,
                'mall_url': mall_url, 'msg': '登录态已失效，请重新扫码后再兑换',
            }
        if _is_risk_error_text(err):
            return {
                'ok': False, 'need_sms': True, 'need_official_page': True, 'mall_url': mall_url,
                'msg': '触发官方安全风控校验（%s），请前往 WPS 官方商城完成兑换' % err,
            }

        iw_resp = (d.get('data') or {}).get('integral_waterfall') or {}
        iw_status = iw_resp.get('status')
        iw_pay = iw_resp.get('iw_pay_extra') or {}
        if d.get('result') == 'ok' and iw_status == 0:
            if isinstance(iw_pay, dict) and iw_pay.get('bus_id'):
                return {
                    'ok': False, 'need_sms': False, 'need_official_page': True, 'mall_url': mall_url,
                    'msg': '该商品需调起官方收银台支付，请前往 WPS 官方商城完成操作',
                }
            # 兑换成功：刷新最新积分、月底过期积分与会员到期日
            after_mall = self.get_points_mall_info()
            after_vip = self.get_vip_status()
            new_int = after_mall.get('user_integral')
            if new_int is None and cur_integral is not None:
                new_int = max(0, cur_integral - target['cost_rice'])
            return {
                'ok': True,
                'need_sms': False,
                'need_official_page': False,
                'mall_url': mall_url,
                'goods_id': gid,
                'goods_name': target['name'],
                'cost_rice': target['cost_rice'],
                'integral': new_int,
                'month_expire': after_mall.get('month_expire'),
                'vip_status': after_vip if after_vip.get('ok') else None,
                'msg': '兑换成功！已消耗 %d 积分兑换「%s」%s' % (
                    target['cost_rice'],
                    target['name'],
                    ('，会员有效期至 %s' % after_vip['expire_date']) if after_vip.get('expire_date') else '，请刷新查看会员时长',
                ),
            }

        reason = str(iw_resp.get('reason') or err or '兑换未成功').strip()
        need_sms_err = any(k in reason.lower() for k in ('sms', '短信', '验证', 'captcha', '滑块', '风控'))
        return {
            'ok': False,
            'need_sms': need_sms_err,
            'need_official_page': True,
            'mall_url': mall_url,
            'msg': '兑换未完成：%s%s' % (reason, '（建议前往 WPS 官方商城操作）' if need_sms_err else ''),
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

    def claim_pending_task_rewards(
        self,
        tasks: List[Dict[str, Any]],
        task_cu: Optional[Dict[str, Any]] = None,
        *,
        prefix: str = '二次复检',
    ) -> Dict[str, Any]:
        """任务完成后补领所有延迟变为 task_status == 1（待领奖）的奖励。"""
        cu = task_cu or copy.deepcopy(CU)
        out = {'rewarded': 0, 'failed': 0, 'auth_failed': False, 'risk_blocked': False}
        first = True
        for t in tasks or []:
            if not isinstance(t, dict) or t.get('task_status') != 1:
                continue
            tid = t.get('task_id')
            title = str(t.get('title') or ('任务#%s' % tid)).strip()
            if not first:
                self._jitter_sleep(1.0, 2.0)
            first = False
            rew_ok, rew_err = self._do_task_reward(tid, cu)
            if rew_ok:
                out['rewarded'] += 1
                self._log('%s：任务 [%s] 补领奖励成功' % (prefix, title))
            else:
                out['failed'] += 1
                self._log('%s：任务 [%s] 补领失败：%s' % (prefix, title, rew_err))
                if _is_auth_error_text(rew_err):
                    out['auth_failed'] = True
                    break
                if _is_risk_error_text(rew_err):
                    out['risk_blocked'] = True
                    break
        return out

    def run_pc_extra_tasks(self, seen_task_ids: Optional[set] = None) -> Dict[str, Any]:
        """拉取 PC 版任务中心，补做 H5 页未包含的安全免费任务（如体验 AI/图片转文字等）。"""
        seen = set(seen_task_ids or ())
        out: Dict[str, Any] = {
            'completed': 0,
            'rewarded': 0,
            'skipped': 0,
            'failed': 0,
            'candidates': 0,
            'auth_failed': False,
            'risk_blocked': False,
        }
        try:
            pc_page = self.page_info(page_number=PAGE_PC, filter_params={})
        except WpsAuthError as e:
            out['auth_failed'] = True
            self._log('PC 任务中心认证失效：%s' % e)
            return out
        except WpsRiskError as e:
            out['risk_blocked'] = True
            self._log('PC 任务中心触发风控：%s' % e)
            return out
        except WpsError as e:
            self._log('PC 任务中心补充探测跳过（已隔离）：%s' % e)
            return out

        pc_tasks = [
            t for t in (pc_page.get('tasks') or [])
            if isinstance(t, dict) and t.get('task_id') not in seen
        ]
        out['candidates'] = len(pc_tasks)
        if not pc_tasks:
            return out

        pc_cu = pc_page.get('task_cu') or {}
        if not pc_cu.get('component_number') or not pc_cu.get('component_node_id'):
            return out

        self._log('PC 任务中心·发现 %d 项独有任务，开始安全筛选执行' % len(pc_tasks))
        stats = self.run_tasks(pc_tasks, task_cu=pc_cu)
        out.update(stats)
        return out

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

        for item in self._fetch_tiance_raw_links():
            portal = self._parse_portal_link(item['link'])
            if not portal:
                continue
            key = (portal['activity_number'], portal['page_number'])
            if key in seen:
                continue
            seen.add(key)
            portal['title'] = item.get('title') or ''
            candidates.append(portal)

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
            'signed_days': 0, 'target_days': 7, 'remaining_days': 7,
            'reward_name': '免费临时会员', 'rewards': [],
            'auth_failed': False, 'risk_blocked': False, 'msg': '',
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
        records = [r for r in (fc.get('sign_records') or []) if isinstance(r, dict)]
        target_days = len(records) if 3 <= len(records) <= 14 else 7
        sign_date = self._resolve_fragment_sign_date(target_item, records)
        today_rec = next(
            (r for r in records if r.get('sign_date') == sign_date),
            {},
        )
        signed_days = sum(
            1 for r in records if r.get('sign_status') == 'signed'
        )
        series_id = str(fc.get('sign_series_id') or '')
        is_signed = (today_rec.get('sign_status') == 'signed')
        res['signed_days'] = signed_days
        res['target_days'] = target_days
        res['remaining_days'] = max(0, target_days - signed_days)
        for r in records:
            cand = str(r.get('reward_title') or r.get('reward_name') or '').strip()
            if cand and (r.get('has_big_prize') or '会员' in cand):
                res['reward_name'] = cand
                if '会员' in cand:
                    break
        if '会员' not in str(res.get('reward_name') or ''):
            res['reward_name'] = '免费临时会员'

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
                signed_days = min(target_days, signed_days + 1)
                res['signed_days'] = signed_days
                res['remaining_days'] = max(0, target_days - signed_days)
                res['msg'] = '打卡成功（%d/%d）' % (signed_days, target_days)
                self._log('天天领福利·打卡免费领会员：打卡成功（累计 %d/%d 天）' % (signed_days, target_days))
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

    def _run_benefit_privilege_select(
        self,
        portal: Dict[str, Any],
        page_data: Dict[str, Any],
        referer: str,
    ) -> Dict[str, Any]:
        """天天领福利 · 10:00 后顺手免费权益（1 小时超级会员 / 1 积分，零消耗、不抢购）。"""
        res: Dict[str, Any] = {
            'found': False, 'ok': True, 'received': False, 'already_received': False,
            'rewards': [], 'auth_failed': False, 'risk_blocked': False, 'msg': '',
        }
        target_item = None
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            ps = item.get('privilege_select')
            if isinstance(ps, dict) and (ps.get('privilege_select_details') or item.get('type') == 31):
                target_item = item
                break
        if target_item is None:
            res['msg'] = '页面未包含限时免费权益模块'
            return res

        res['found'] = True
        if target_item.get('risk_block'):
            res['risk_blocked'] = True
            res['msg'] = '触发风控，已跳过'
            self._log('天天领福利·限时免费权益：检测到风控标记，已跳过')
            return res

        ps = target_item.get('privilege_select') or {}
        details = [x for x in (ps.get('privilege_select_details') or []) if isinstance(x, dict)]
        if any(x.get('has_select') for x in details):
            res['already_received'] = True
            res['msg'] = '今日已领取限时权益'
            self._log('天天领福利·限时免费权益：今日已领取')
            return res
        if ps.get('select_reach_limit'):
            res['already_received'] = True
            res['msg'] = '今日领取次数已达上限'
            self._log('天天领福利·限时免费权益：今日领取次数已达上限')
            return res

        # 仅保留零消耗 WPS 原生免费权益（跳过 coupon 满减优惠券等营销项）
        safe_items = []
        for x in details:
            ptype = str(x.get('privilege_type') or '').strip().lower()
            title = str(x.get('title') or '').strip()
            if ptype != 'rubik_reward':
                continue
            if any(k in title for k in ('优惠券', '满减', '折扣', '抵扣', '立减')):
                continue
            if x.get('privilege_id') is None or x.get('group_id') is None:
                continue
            safe_items.append(x)

        if not safe_items:
            res['msg'] = '当前无 WPS 原生免费权益项'
            return res

        # 优先尝试超级会员时长，其次积分
        safe_items.sort(key=lambda x: 0 if '会员' in str(x.get('title') or '') else 1)

        now_hour = datetime.datetime.now().hour
        min_refresh_hour = min(
            (_safe_int(x.get('daily_stock_refresh_hour'), 10) or 10) for x in safe_items
        )
        in_stock = [x for x in safe_items if x.get('has_stock') is True]
        if not in_stock:
            if now_hour < min_refresh_hour:
                res['msg'] = '尚未到 %02d:00 每日放量时间，已跳过' % min_refresh_hour
            else:
                res['msg'] = '今日限量免费权益已抢光'
            self._log('天天领福利·限时免费权益：%s' % res['msg'])
            return res

        chosen = in_stock[0]
        title = str(chosen.get('title') or '限时免费权益').strip()
        cu = {
            'activity_number': portal['activity_number'],
            'page_number': portal['page_number'],
            'component_number': target_item.get('number') or '',
            'component_node_id': target_item.get('component_node_id') or '',
            'filter_params': portal.get('filter_params') or {},
        }
        body = {
            'component_uniq_number': cu,
            'component_type': 31,
            'component_action': 'privilege_select.exec',
            'privilege_select': {
                'group_id': chosen['group_id'],
                'privilege_id': chosen['privilege_id'],
            },
        }
        st, d = self._component_action(body, referer=referer)
        err = _extract_error_msg(d, '')
        if st in (401, 403) or _is_auth_error_text(err):
            res['ok'] = False
            res['auth_failed'] = True
            res['msg'] = '认证失效'
            self._log('天天领福利·限时免费权益认证失效')
            return res
        if _is_risk_error_text(err):
            res['ok'] = False
            res['risk_blocked'] = True
            res['msg'] = '触发风控'
            self._log('天天领福利·限时免费权益触发风控（%s），已停止' % err)
            return res

        ps_resp = (d.get('data') or {}).get('privilege_select') or {}
        if d.get('result') == 'ok' and ps_resp.get('success'):
            res['received'] = True
            res['msg'] = '已领「%s」' % title
            res['rewards'].append({
                'name': title,
                'type': 'vip' if '会员' in title else 'integral',
                'count': 1,
                'source': 'daily_benefits',
            })
            self._log('天天领福利·限时免费权益领取成功：%s' % title)
        else:
            res['msg'] = err or '本次未领到（可能已被领完或暂不满足条件）'
            self._log('天天领福利·限时免费权益 [%s] 提示：%s' % (title, res['msg']))
        return res

    @staticmethod
    def _page_has_component(page_data: Dict[str, Any], kind: str) -> bool:
        for item in page_data.get('data') or []:
            if not isinstance(item, dict):
                continue
            if kind == 'fragment_collect':
                fc = item.get('fragment_collect')
                if isinstance(fc, dict) and (item.get('type') == 42 or fc.get('sign_records')):
                    return True
            elif kind == 'divide_prize':
                dp = item.get('divide_prize')
                if isinstance(dp, dict) and (dp.get('divide_prize_details') or []):
                    return True
            elif kind == 'lottery_v2':
                lv = item.get('lottery_v2')
                if isinstance(lv, dict):
                    for s in (lv.get('lottery_list') or []):
                        if isinstance(s, dict) and s.get('session_status') == 'IN_PROGRESS' and _is_free_lottery_session(s):
                            return True
            elif kind == 'privilege_select':
                ps = item.get('privilege_select')
                if isinstance(ps, dict) and (ps.get('privilege_select_details') or item.get('type') == 31):
                    return True
        return False

    def run_daily_benefits(
        self,
        *,
        run_core: bool = True,
        enable_privilege_select: bool = False,
    ) -> Dict[str, Any]:
        """执行「天天领福利」完整流程（跨页组件聚合 + 各子模块独立隔离容错）。"""
        summary: Dict[str, Any] = {
            'ok': True,
            'skipped': False,
            'auth_failed': False,
            'risk_blocked': False,
            'portal': '',
            'portals': [],
            'rewards': [],
            'fragment': {},
            'divide_prize': {},
            'lottery': {},
            'privilege_select': {},
            'msg': '',
        }
        portals = self.discover_daily_benefits_portal()
        slots: Dict[str, Optional[Tuple[Dict[str, Any], Dict[str, Any]]]] = {
            'fragment_collect': None,
            'divide_prize': None,
            'lottery_v2': None,
            'privilege_select': None,
        }
        needed_kinds = []
        if run_core:
            needed_kinds.extend(['fragment_collect', 'divide_prize', 'lottery_v2'])
        if enable_privilege_select:
            needed_kinds.append('privilege_select')

        last_err = ''
        for portal in portals[:3]:
            try:
                data = self.fetch_rubik_page(
                    portal['activity_number'],
                    portal['page_number'],
                    portal.get('filter_params'),
                )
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

            matched_any = False
            for kind in needed_kinds:
                if slots[kind] is None and self._page_has_component(data, kind):
                    slots[kind] = (portal, data)
                    matched_any = True
            if matched_any:
                pid_str = '%s/%s' % (portal['activity_number'], portal['page_number'])
                if pid_str not in summary['portals']:
                    summary['portals'].append(pid_str)
            if all(slots[k] is not None for k in needed_kinds):
                break

        if not summary['portals']:
            summary['skipped'] = True
            summary['msg'] = '未找到可用福利入口%s' % (('（%s）' % last_err) if last_err else '')
            self._log('天天领福利·%s，已跳过' % summary['msg'])
            return summary

        summary['portal'] = summary['portals'][0]
        self._log('天天领福利·已聚合入口 %s' % ' + '.join(summary['portals']))

        def _referer_for(p: Dict[str, Any]) -> str:
            return '%s/rubik2/portal/%s/%s' % (BASE_ACT, p['activity_number'], p['page_number'])

        # 子模块 1：7 天打卡免费领会员
        if run_core and slots['fragment_collect'] is not None:
            p_fc, d_fc = slots['fragment_collect']
            try:
                frag = self._run_benefit_fragment_collect(p_fc, d_fc, _referer_for(p_fc))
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
        if run_core and not summary['risk_blocked'] and slots['divide_prize'] is not None:
            p_dp, d_dp = slots['divide_prize']
            try:
                self._jitter_sleep(1.0, 2.0)
                dp = self._run_benefit_divide_prize(p_dp, d_dp, _referer_for(p_dp))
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
        if run_core and not summary['risk_blocked'] and slots['lottery_v2'] is not None:
            p_lt, d_lt = slots['lottery_v2']
            try:
                lot_page = d_lt
                if (summary.get('fragment') or {}).get('signed_now'):
                    self._jitter_sleep(1.0, 2.0)
                    lot_page = self.fetch_rubik_page(
                        p_lt['activity_number'],
                        p_lt['page_number'],
                        p_lt.get('filter_params'),
                    )
                lot = self._run_benefit_lottery(p_lt, lot_page, _referer_for(p_lt))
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

        # 子模块 4（可选、默认关闭）：10:00 后顺手领取免费限时权益
        if enable_privilege_select and not summary['risk_blocked'] and slots['privilege_select'] is not None:
            p_ps, d_ps = slots['privilege_select']
            try:
                self._jitter_sleep(0.8, 1.6)
                ps_out = self._run_benefit_privilege_select(p_ps, d_ps, _referer_for(p_ps))
                summary['privilege_select'] = ps_out
                summary['rewards'].extend(ps_out.get('rewards') or [])
                if ps_out.get('auth_failed'):
                    summary['auth_failed'] = True
                    summary['ok'] = False
                    return summary
                if ps_out.get('risk_blocked'):
                    summary['risk_blocked'] = True
            except WpsError as e:
                summary['privilege_select'] = {'ok': False, 'msg': str(e)}
                self._log('天天领福利·限时权益异常（已隔离）：%s' % e)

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
        if (summary.get('privilege_select') or {}).get('received'):
            parts.append(str(summary['privilege_select'].get('msg') or '已领限时权益'))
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

    def _lingxi_probe_growth_plan(self, base: str) -> Optional[Tuple[Dict[str, Any], str]]:
        """兼容 WPS 灵犀新版 growth_plan 灰度账号，只读查询每日登录领智点状态。"""
        for scope in ('lingxi_client', 'wps_lingxi'):
            try:
                st, d = self._json(
                    'GET',
                    base + '/api/public/v1/growth_plan',
                    params={'include': 'login_reward', 'entry_scope': scope},
                    origin=base,
                    referer=base + '/',
                )
            except WpsError:
                continue
            if st != 200 or d.get('result') != 'ok':
                continue
            data = d.get('data') if isinstance(d.get('data'), dict) else {}
            login_rewards = data.get('login_reward')
            if not isinstance(login_rewards, list):
                continue
            for item in login_rewards:
                if isinstance(item, dict) and item.get('task_key') == 'daily_check_in':
                    return item, scope
        return None

    def run_lingxi_checkin(self) -> Dict[str, Any]:
        """WPS 灵犀每日签到领智点（兼容旧版 tasks 与新版 growth_plan，不可用时静默跳过）。"""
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

        checkin_task = None
        entry_scope = ''
        if chosen_base is not None and tasks_payload is not None:
            raw_tasks = tasks_payload.get('tasks')
            if raw_tasks is None and isinstance(tasks_payload.get('data'), dict):
                raw_tasks = tasks_payload['data'].get('tasks')
            if raw_tasks is None and isinstance(tasks_payload.get('data'), list):
                raw_tasks = tasks_payload['data']
            raw_tasks = raw_tasks if isinstance(raw_tasks, list) else []
            for t in raw_tasks:
                if isinstance(t, dict) and t.get('task_key') == 'daily_check_in':
                    checkin_task = t
                    break

        # 若旧版 tasks 未命中 daily_check_in，回退探测新版 growth_plan 每日登录奖励
        if checkin_task is None:
            probe_bases = [chosen_base] if chosen_base else list(LINGXI_BASES)
            for base in probe_bases:
                gp = self._lingxi_probe_growth_plan(base)
                if gp is not None:
                    checkin_task, entry_scope = gp
                    chosen_base = base
                    break

        if chosen_base is None:
            res['skipped'] = True
            if unauth_seen:
                res['msg'] = '灵犀未授权或会话不可用，已跳过'
            else:
                res['msg'] = '灵犀任务接口暂不可用，已静默跳过'
            self._log('WPS 灵犀·%s' % res['msg'])
            return res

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
                if d_st in ('available', 'claimable'):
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

        claim_params: Dict[str, Any] = {'date': claim_date}
        if entry_scope == 'wps_lingxi':
            claim_params['entry_scope'] = 'wps_lingxi'
        try:
            st_c, d_c = self._json(
                'POST',
                chosen_base + '/api/public/v1/tasks/daily_check_in/claim',
                body={},
                params=claim_params,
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
                'month_expire': None,
                'mall_url': POINTS_MALL_DEFAULT_URL,
                'vip_status': None,
                'received_7th_vip': False,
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
        month_expire: Optional[int] = None
        mall_url = POINTS_MALL_DEFAULT_URL
        vip_status: Optional[Dict[str, Any]] = None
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
                seen_tids = {
                    t.get('task_id') for t in tasks if isinstance(t, dict) and t.get('task_id') is not None
                }
                t_out: Dict[str, Any] = {'completed': 0, 'rewarded': 0, 'skipped': 0, 'failed': 0}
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

                # 补做 PC 版任务中心独有的安全免费任务（如体验 AI/图片转文字等）
                if not auth_failed and not t_out.get('risk_blocked'):
                    self._jitter_sleep(0.8, 1.5)
                    pc_out = self.run_pc_extra_tasks(seen_tids)
                    sign_res['pc_tasks'] = pc_out
                    if pc_out.get('auth_failed'):
                        auth_failed = True
                        error_msgs.append('PC 任务中心执行期间登录态失效')
                    else:
                        t_out['completed'] = (t_out.get('completed') or 0) + (pc_out.get('completed') or 0)
                        t_out['rewarded'] = (t_out.get('rewarded') or 0) + (pc_out.get('rewarded') or 0)
                        if isinstance(sign_res.get('tasks'), dict):
                            sign_res['tasks']['completed'] = t_out['completed']
                            sign_res['tasks']['rewarded'] = t_out['rewarded']

                # 二次复检待领奖励：刷新一次 H5 任务中心并补领所有延迟变为 task_status == 1 的奖励
                if not auth_failed and not t_out.get('risk_blocked') and not (sign_res.get('pc_tasks') or {}).get('risk_blocked'):
                    try:
                        self._sleep(1.2)
                        refreshed = self.page_info()
                        page = refreshed
                        if refreshed.get('integral') is not None:
                            after_integral = refreshed['integral']
                        recheck = self.claim_pending_task_rewards(
                            refreshed.get('tasks') or [],
                            task_cu=refreshed.get('task_cu'),
                            prefix='任务后复检',
                        )
                        sign_res['recheck'] = recheck
                        if recheck.get('auth_failed'):
                            auth_failed = True
                            error_msgs.append('任务补领期间登录态失效')
                        elif recheck.get('rewarded'):
                            t_out['rewarded'] = (t_out.get('rewarded') or 0) + recheck['rewarded']
                            if isinstance(sign_res.get('tasks'), dict):
                                sign_res['tasks']['rewarded'] = t_out['rewarded']
                    except WpsAuthError as e:
                        auth_failed = True
                        error_msgs.append(str(e))
                    except WpsError:
                        pass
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

        # 4. 模块三：天天领福利（跨页聚合：打卡领会员 + 试用瓜分 + 独立免费抽奖 + 可选限时免费权益）
        want_benefits_core = bool(cfg['daily_benefits'])
        want_priv_select = bool(cfg.get('daily_privilege_select'))
        if (want_benefits_core or want_priv_select) and not auth_failed:
            self._jitter_sleep(1.0, 2.0)
            try:
                db_out = self.run_daily_benefits(
                    run_core=want_benefits_core,
                    enable_privilege_select=want_priv_select,
                )
                module_results['daily_benefits'] = db_out
                all_rewards.extend(db_out.get('rewards') or [])
                if db_out.get('auth_failed'):
                    auth_failed = True
                    error_msgs.append(db_out.get('msg') or '天天领福利认证失效')
            except WpsError as e:
                module_results['daily_benefits'] = {'ok': False, 'error': str(e)}
                self._log('天天领福利异常（已隔离）：%s' % e)
        else:
            module_results['daily_benefits'] = {'enabled': False, 'skipped': True}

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

        # 6. 最终资产、月底过期积分与连续签到天数回读（只读隔离，绝不阻断）
        if not auth_failed:
            if need_task_center and page is not None:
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

            try:
                mall = self.get_points_mall_info()
                if mall.get('ok'):
                    month_expire = mall.get('month_expire')
                    if is_safe_wps_portal_url(mall.get('mall_url')):
                        mall_url = mall['mall_url']
                    if after_integral is None and mall.get('user_integral') is not None:
                        after_integral = mall['user_integral']
                    if month_expire and month_expire > 0:
                        self._log('积分过期预警：本月底将过期 %d 积分，建议及时前往官方积分商城兑换 WPS 会员时长' % month_expire)
            except Exception:
                pass

            try:
                vs = self.get_vip_status()
                if vs.get('ok'):
                    vip_status = vs
            except Exception:
                pass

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

        frag_mod = ((module_results.get('daily_benefits') or {}).get('fragment') or {})
        received_7th_vip = bool(isinstance(frag_mod, dict) and frag_mod.get('received_7th'))

        return {
            'status': status,
            'ok': status == 'ok',
            'auth_failed': status == 'auth_failed',
            'error_msg': err_msg,
            'integral': after_integral,
            'before_integral': before_integral,
            'delta': delta,
            'month_expire': month_expire,
            'mall_url': mall_url,
            'vip_status': vip_status,
            'received_7th_vip': received_7th_vip,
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
