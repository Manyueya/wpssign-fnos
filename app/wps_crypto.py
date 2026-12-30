#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WPS 签到加密原语 - 纯 Python 标准库实现（零第三方依赖）。

依据个人活动页 SignInPanel 组件 (rubik_v2_components_prod/sign-in-panel-h5) 前端逻辑复刻：
  - 完整 ASN.1 DER 解析：同时兼容 PKCS#1 (BEGIN RSA PUBLIC KEY) 与
    X.509 SPKI (BEGIN PUBLIC KEY)，支持 512/1024/2048/4096-bit 密钥。
  - 使用 secrets 提供密码学安全随机数（PKCS#1 v1.5 非零填充与 AES 密钥）。
  - 全部非法输入显式抛出 ValueError（不使用 assert）。
"""
import base64
import json
import secrets
import string
import time
from typing import Tuple

# RSA encryption OID: 1.2.840.113549.1.1.1 (DER encoded OBJECT IDENTIFIER)
_RSA_ENCRYPTION_OID_TLV = b'\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01'

# ---------------------------------------------------------------- ASN.1 DER ---


def _read_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    """解析单个 ASN.1 DER TLV，返回 (tag, value_bytes, next_offset)。"""
    n = len(data)
    if offset < 0 or offset + 2 > n:
        raise ValueError('ASN.1 DER 数据截断')
    tag = data[offset]
    # 本模块仅处理单字节通用标签（0x30/0x02/0x03/0x06/0x05 等）
    if (tag & 0x1F) == 0x1F:
        raise ValueError('不支持高标签编号的 ASN.1 结构: 0x%02x' % tag)

    first_len = data[offset + 1]
    pos = offset + 2
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError('ASN.1 DER 不允许不定长编码')
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or pos + num_octets > n:
            raise ValueError('ASN.1 DER 长度字段非法或越界')
        length = int.from_bytes(data[pos:pos + num_octets], 'big')
        pos += num_octets

    end = pos + length
    if end > n:
        raise ValueError('ASN.1 DER 内容长度越界（期望 %d，剩余 %d）' % (length, n - pos))
    return tag, data[pos:end], end


def _parse_der_positive_int(value: bytes) -> int:
    """将 DER INTEGER 的 value 字节解析为正整数。"""
    if not value:
        raise ValueError('RSA INTEGER 字段为空')
    if value[0] & 0x80:
        raise ValueError('RSA INTEGER 不能为负数')
    num = int.from_bytes(value, 'big')
    if num <= 0:
        raise ValueError('RSA INTEGER 必须为正数')
    return num


def _parse_pkcs1_der(der: bytes) -> Tuple[int, int]:
    """解析 PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }。"""
    tag, seq_val, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('无效的 PKCS#1 RSAPublicKey SEQUENCE')

    tag_n, val_n, pos = _read_tlv(seq_val, 0)
    if tag_n != 0x02:
        raise ValueError('期望 RSA modulus (INTEGER 0x02)，实际 0x%02x' % tag_n)

    tag_e, val_e, pos = _read_tlv(seq_val, pos)
    if tag_e != 0x02:
        raise ValueError('期望 RSA exponent (INTEGER 0x02)，实际 0x%02x' % tag_e)

    if pos != len(seq_val):
        raise ValueError('PKCS#1 RSAPublicKey 存在多余尾随字节')

    modulus = _parse_der_positive_int(val_n)
    exponent = _parse_der_positive_int(val_e)
    if modulus.bit_length() < 256:
        raise ValueError('RSA 模长过短: %d bits' % modulus.bit_length())
    if exponent < 3 or (exponent & 1) == 0:
        raise ValueError('RSA 公钥指数非法: %d' % exponent)
    return modulus, exponent


def _parse_spki_der(der: bytes) -> Tuple[int, int]:
    """解析 X.509 SubjectPublicKeyInfo (BEGIN PUBLIC KEY)。"""
    tag, seq_val, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('无效的 SPKI 外层 SEQUENCE')

    alg_tag, alg_val, pos = _read_tlv(seq_val, 0)
    if alg_tag != 0x30:
        raise ValueError('期望 SPKI AlgorithmIdentifier (0x30)，实际 0x%02x' % alg_tag)
    if not alg_val.startswith(_RSA_ENCRYPTION_OID_TLV):
        raise ValueError('SPKI 公钥算法不是 rsaEncryption')

    bit_tag, bit_val, pos = _read_tlv(seq_val, pos)
    if bit_tag != 0x03:
        raise ValueError('期望 SPKI subjectPublicKey (BIT STRING 0x03)，实际 0x%02x' % bit_tag)
    if pos != len(seq_val):
        raise ValueError('SPKI 结构存在多余尾随字节')
    if len(bit_val) < 2:
        raise ValueError('SPKI BIT STRING 内容过短')
    if bit_val[0] != 0x00:
        raise ValueError('SPKI BIT STRING 未使用位数必须为 0，实际 %d' % bit_val[0])

    return _parse_pkcs1_der(bit_val[1:])


def parse_rsa_pubkey(pem: str) -> Tuple[int, int]:
    """解析 PKCS#1 (RSA PUBLIC KEY) 或 SPKI (PUBLIC KEY) PEM/Base64，返回 (n, e)。"""
    if not isinstance(pem, str) or not pem.strip():
        raise ValueError('RSA 公钥为空')

    lines = [ln.strip() for ln in pem.strip().splitlines() if ln.strip()]
    header = lines[0] if lines else ''
    body = ''.join(ln for ln in lines if not ln.startswith('-----'))
    if not body:
        raise ValueError('RSA 公钥不包含有效 Base64 内容')

    try:
        der = base64.b64decode(body, validate=True)
    except Exception as exc:
        raise ValueError('RSA 公钥 Base64 解码失败: %s' % exc)

    if header == '-----BEGIN PUBLIC KEY-----':
        return _parse_spki_der(der)
    if header == '-----BEGIN RSA PUBLIC KEY-----':
        return _parse_pkcs1_der(der)

    # 无标准头或自定义头时按 DER 结构自动探测（先 SPKI 后 PKCS#1）
    try:
        return _parse_spki_der(der)
    except ValueError:
        return _parse_pkcs1_der(der)


# 兼容旧内部函数名
_parse_rsa_pubkey = parse_rsa_pubkey


def _nonzero_padding(length: int) -> bytes:
    """使用密码学安全随机源生成指定长度的非零字节串（PKCS#1 v1.5 填充）。"""
    if length < 0:
        raise ValueError('填充长度不能为负')
    out = bytearray()
    while len(out) < length:
        need = length - len(out)
        chunk = secrets.token_bytes(need + 16)
        out.extend(b for b in chunk if b != 0)
    return bytes(out[:length])


def rsa_pub_encrypt(pubkey_pem: str, plaintext: bytes) -> bytes:
    """用 PKCS#1 v1.5 填充执行 RSA 公钥加密，返回整块密文（长度等于模长字节数）。"""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError('RSA 明文必须为 bytes')
    plaintext = bytes(plaintext)
    n, e = parse_rsa_pubkey(pubkey_pem)
    k = (n.bit_length() + 7) // 8
    if len(plaintext) > k - 11:
        raise ValueError('RSA 明文过长（最多 %d 字节，实际 %d 字节）' % (k - 11, len(plaintext)))
    ps_len = k - 3 - len(plaintext)
    if ps_len < 8:
        raise ValueError('RSA PKCS#1 v1.5 填充字节不足 8 字节')
    ps = _nonzero_padding(ps_len)
    em = b'\x00\x02' + ps + b'\x00' + plaintext
    m = int.from_bytes(em, 'big')
    c = pow(m, e, n)
    return c.to_bytes(k, 'big')


# 兼容旧内部函数名
_pkcs1_v15_encrypt_block = rsa_pub_encrypt


# ------------------------------------------------------------ AES-256-CBC ---

_SBOX = None


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _aes_sbox() -> bytes:
    global _SBOX
    if _SBOX is None:
        p = q = 1
        box = [0] * 256
        while True:
            p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
            q ^= q << 1
            q ^= q << 2
            q ^= q << 4
            q &= 0xFF
            if q & 0x80:
                q ^= 0x09
            xformed = (
                q
                ^ ((q << 1) | (q >> 7))
                ^ ((q << 2) | (q >> 6))
                ^ ((q << 3) | (q >> 5))
                ^ ((q << 4) | (q >> 4))
            )
            box[p] = (xformed & 0xFF) ^ 0x63
            if p == 1:
                break
        box[0] = 0x63
        _SBOX = bytes(box)
    return _SBOX


def _aes_expand_key(key: bytes):
    """AES-256 密钥扩展 -> 15 个 128-bit 轮密钥。"""
    sbox = _aes_sbox()
    nk = 8
    nr = 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [sbox[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = [sbox[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _aes_encrypt_block(block: bytes, round_keys) -> bytes:
    sbox = _aes_sbox()
    s = [a ^ b for a, b in zip(block, round_keys[0])]
    for rnd in range(1, 15):
        s = [sbox[b] for b in s]
        for r in range(1, 4):
            row = s[r::4]
            row = row[r:] + row[:r]
            s[r::4] = row
        if rnd != 14:
            for c in range(4):
                col = s[4 * c:4 * c + 4]
                s[4 * c:4 * c + 4] = [
                    _xtime(col[0]) ^ _xtime(col[1]) ^ col[1] ^ col[2] ^ col[3],
                    col[0] ^ _xtime(col[1]) ^ _xtime(col[2]) ^ col[2] ^ col[3],
                    col[0] ^ col[1] ^ _xtime(col[2]) ^ _xtime(col[3]) ^ col[3],
                    _xtime(col[0]) ^ col[0] ^ col[1] ^ col[2] ^ _xtime(col[3]),
                ]
        s = [a ^ b for a, b in zip(s, round_keys[rnd])]
    return bytes(s)


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def aes256_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC + PKCS#7 加密（兼容 CryptoJS 默认行为）。"""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError('AES 明文必须为 bytes')
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError('AES-256 密钥长度必须为 32 字节')
    if not isinstance(iv, (bytes, bytearray)) or len(iv) != 16:
        raise ValueError('AES-CBC IV 长度必须为 16 字节')

    rk = _aes_expand_key(bytes(key))
    data = _pkcs7_pad(bytes(plaintext), 16)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), 16):
        blk = _xor_bytes(data[i:i + 16], prev)
        enc = _aes_encrypt_block(blk, rk)
        out += enc
        prev = enc
    return bytes(out)


# ---------------------------------------------------------------- 业务封装 ---


def gen_aes_key(length: int = 32) -> str:
    """复刻前端 Mi()：(length-10) 位密码学安全随机 [a-z0-9] + 固定 10 位秒级时间戳。"""
    if length < 16:
        raise ValueError('AES 密钥长度不能小于 16')
    alphabet = string.ascii_lowercase + string.digits
    prefix_len = length - 10
    prefix = ''.join(secrets.choice(alphabet) for _ in range(prefix_len))
    ts = ('%010d' % max(0, int(time.time())))[-10:]
    return prefix + ts


def build_sign_params(public_key_pem: str, user_id: int, platform: int = 8) -> Tuple[str, str]:
    """
    构造 WPS 官方签到接口所需的加密参数，返回 (token, extra)：
      - token : base64(RSA_PKCS1v15(aesKey))               -> 放请求头 token
      - extra : base64(AES_256_CBC({"user_id":..,"platform":..})) -> 放请求体 extra
    """
    aes_key = gen_aes_key(32)
    token = base64.b64encode(rsa_pub_encrypt(public_key_pem, aes_key.encode('ascii'))).decode('ascii')
    payload = json.dumps(
        {'user_id': int(user_id), 'platform': int(platform)},
        separators=(',', ':'),
        ensure_ascii=False,
    )
    extra = base64.b64encode(
        aes256_cbc_encrypt(
            payload.encode('utf-8'),
            aes_key.encode('ascii'),
            aes_key[:16].encode('ascii'),
        )
    ).decode('ascii')
    return token, extra
