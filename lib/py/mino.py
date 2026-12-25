# coding=utf-8
# -*- coding: utf-8 -*-

import sys
import json
import time
import hmac
import base64
import random
import hashlib

# requests / urllib3 采用惰性导入：某些内核（Chaquopy）首次 import 很慢，
# 放在模块顶层会让"加载接口"阶段超时，表现为接口加载不出来。
_REQ = None
_REQ_TRIED = False


def _get_requests():
    global _REQ, _REQ_TRIED
    if _REQ_TRIED:
        return _REQ
    _REQ_TRIED = True
    try:
        import requests
        try:
            import urllib3
            urllib3.disable_warnings()
        except Exception:
            pass
        _REQ = requests
    except Exception:
        _REQ = None
    return _REQ

# ----------------------------------------------------------------------------
# 常量
# ----------------------------------------------------------------------------
HOST = "http://43.248.128.122:578"
UA = "okhttp/4.12.0"
APP_VERSION = "1.0.13"
VERSION_CODE = "13"
DEVICE_RISK = "5"
APP_VERIFY_SIGN = "9D3F7BAD0E160DD63437A1D3267AE87C426700E376D505809E1055BBA42C15E9"
INFO_SIGN = "bwv/apisec/ecdh-signkey/v1"
INFO_BODY = "bwv/apisec/ecdh-bodykey/v1"

CLASS_IDS = ["1", "2", "3", "4", "20", "21", "22", "23"]
CLASS_NAMES = ["电影", "连续剧", "综艺", "动漫", "短剧", "少儿", "漫剧", "纪录片"]

SORT_KEYS = ["", "hits", "score"]
SORT_NAMES = ["默认", "最热", "评分"]
AREA_KEYS = ["", "内地", "中国香港", "中国台湾", "美国", "韩国", "日本", "英国", "法国", "泰国", "印度"]
LANG_KEYS = ["", "国语", "英语", "日语", "韩语", "粤语"]

ALL = "全部"
CTRL2 = "\x02"

EMPTY_DETAIL = {"list": []}


# ----------------------------------------------------------------------------
# 基础工具
# ----------------------------------------------------------------------------
def _trim(s):
    return "" if s is None else str(s).strip()


def sha256(data):
    return hashlib.sha256(data).digest()


def hmac_sha256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def hexs(b):
    return "".join("%02x" % (x & 0xFF) for x in b)


def hkdf(ikm, salt, info, length):
    prk = hmac_sha256(salt, ikm)
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([counter]))
        out += t
        counter += 1
        if counter > 255:
            break
    return out[:length]


def ub64(s):
    """url-safe base64 解码（对应 Java 的 ub64）"""
    if not s:
        return b""
    s = s.replace("-", "+").replace("_", "/")
    s = s.replace("\n", "").replace("\r", "").strip()
    while len(s) % 4 != 0:
        s += "="
    try:
        return base64.b64decode(s)
    except Exception:
        return b""


def b64(b):
    return base64.b64encode(b).decode("utf-8")


def b64json(s):
    try:
        return json.loads(ub64(s).decode("utf-8"))
    except Exception:
        return None


_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")


def pct(s):
    """和 Java 版一致的百分号编码（UTF-8 逐字节，只保留 A-Za-z0-9-_.~）"""
    if s is None:
        return ""
    out = []
    for b in s.encode("utf-8"):
        ch = chr(b)
        if ch in _UNRESERVED:
            out.append(ch)
        else:
            out.append("%%%02X" % b)
    return "".join(out)


def hex_rand(n):
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def pic(url):
    url = _trim(url)
    if not url:
        return ""
    if url.startswith("//"):
        return "https:" + url
    return url


def md5hex(s):
    return hashlib.md5(s.encode("utf-8")).hexdigest()


# ----------------------------------------------------------------------------
# ECDH（secp256r1 / prime256v1）——纯 Python，无需第三方库
# ----------------------------------------------------------------------------
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _inv(a, m):
    return pow(a, m - 2, m)


def _p_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + _A) * _inv(2 * y1 % _P, _P) % _P
    else:
        lam = (y2 - y1) * _inv((x2 - x1) % _P, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _p_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _p_add(result, addend)
        addend = _p_add(addend, addend)
        k >>= 1
    return result


def _to32(n):
    return n.to_bytes(32, "big")


def ec_keypair():
    priv = random.randint(1, _N - 1)
    pub = _p_mul(priv, (_GX, _GY))
    raw = b"\x04" + _to32(pub[0]) + _to32(pub[1])
    return priv, raw


def ecdh_secret(priv, server_raw):
    if len(server_raw) != 65 or server_raw[0] != 4:
        return None
    sx = int.from_bytes(server_raw[1:33], "big")
    sy = int.from_bytes(server_raw[33:65], "big")
    shared = _p_mul(priv, (sx, sy))
    if shared is None:
        return None
    return _to32(shared[0])


# ----------------------------------------------------------------------------
# AES-GCM 解密（优先 pycryptodome，回退纯 Python 实现）
# ----------------------------------------------------------------------------
_SBOX = None


def _build_sbox():
    global _SBOX
    if _SBOX is not None:
        return _SBOX
    p = q = 1
    sbox = [0] * 256
    while True:
        # p 乘以 3
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        p &= 0xFF
        # q 除以 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    _SBOX = sbox
    return sbox


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _aes_expand_key(key):
    sbox = _build_sbox()
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [sbox[b] for b in temp]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [sbox[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    flat = []
    for word in w:
        flat.extend(word)
    return flat, nr


def _aes_encrypt_block(rk, nr, block):
    sbox = _build_sbox()
    s = [block[i] ^ rk[i] for i in range(16)]
    for rnd in range(1, nr + 1):
        # SubBytes + ShiftRows
        s = [sbox[s[i]] for i in range(16)]
        s = [s[0], s[5], s[10], s[15],
             s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7],
             s[12], s[1], s[6], s[11]]
        if rnd != nr:
            # MixColumns
            out = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                out[4 * c + 0] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
                out[4 * c + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
                out[4 * c + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
                out[4 * c + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
            s = out
        s = [s[i] ^ rk[16 * rnd + i] for i in range(16)]
    return bytes(s)


def _gf_mul(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if len(blk) < 16:
            blk = blk + b"\x00" * (16 - len(blk))
        y = _gf_mul(y ^ int.from_bytes(blk, "big"), h)
    return y


def _aes_gcm_decrypt_py(key, iv, ciphertext):
    rk, nr = _aes_expand_key(key)
    if len(ciphertext) < 16:
        return None
    ct, tag = ciphertext[:-16], ciphertext[-16:]
    h = int.from_bytes(_aes_encrypt_block(rk, nr, b"\x00" * 16), "big")
    # J0 = IV || 0^31 || 1
    j0 = iv + b"\x00" * 3 + b"\x01"
    # 计算 tag
    s = _ghash(h, ct + b"\x00" * ((16 - len(ct) % 16) % 16) + (len(ct) * 8).to_bytes(16, "big"))
    tag_calc = (_aes_encrypt_block(rk, nr, j0)[:16])
    tag_calc = bytes(a ^ b for a, b in zip(tag_calc, s.to_bytes(16, "big")))
    if tag_calc != tag:
        return None
    # CTR 解密
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(ct), 16):
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
        ks = _aes_encrypt_block(rk, nr, counter.to_bytes(16, "big"))
        blk = ct[i:i + 16]
        out += bytes(a ^ b for a, b in zip(blk, ks))
    return bytes(out)


def aes_gcm_decrypt(key, iv, ciphertext):
    try:
        from Crypto.Cipher import AES  # pycryptodome
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
        return cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(iv, ciphertext, None)
    except Exception:
        pass
    try:
        return _aes_gcm_decrypt_py(key, iv, ciphertext)
    except Exception:
        return None


# ----------------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------------
def _http_urllib(url, method, body, headers, timeout):
    """没有 requests 时的标准库兜底实现"""
    try:
        import ssl
        import urllib.request
    except Exception:
        return None
    try:
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method=(method or "GET").upper())
        ctx = None
        if url.lower().startswith("https"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        try:
            return resp.read()
        finally:
            try:
                resp.close()
            except Exception:
                pass
    except Exception:
        err = sys.exc_info()[1]
        try:
            if hasattr(err, "read"):
                return err.read()
        except Exception:
            pass
        return None


def http(url, method="GET", body=None, headers=None, timeout=20):
    h = {"Accept": "*/*", "Connection": "close"}
    if headers:
        h.update(headers)
    req = _get_requests()
    if req is not None:
        try:
            r = req.request(method, url, data=body, headers=h, timeout=timeout, verify=False)
            return r.content
        except Exception:
            pass
    return _http_urllib(url, method, body, h, timeout)


# ----------------------------------------------------------------------------
# 爬虫主体
# ----------------------------------------------------------------------------
# 关键：com.fongmi 系内核（含小苹果/cxelva 这类 Chaquopy 壳）只认继承自
# base.spider.Spider 的 Spider 类，纯 object 的 Spider 会被静默忽略（分类为空）。
try:
    from base.spider import Spider as _BaseSpider
except Exception:  # 命令行调试、或没有 base 模块的壳

    class _BaseSpider(object):
        def __init__(self):
            self.extend = ""

        def init(self, extend=""):
            self.extend = extend


class Spider(_BaseSpider):
    def __init__(self):
        try:
            super(Spider, self).__init__()
        except Exception:
            pass
        self.host = HOST
        self.dev = ""
        self.sid = ""
        self.sk = None
        self.bk = None
        self.exp = 0
        self.pageSize = 20
        self.rotateDevice = 1
        self.autoFallback = 1

    # ---------------- 初始化 ----------------
    def init(self, extend=""):
        cfg = self._parse_cfg(extend)
        if cfg:
            base = _trim(cfg.get("base", ""))
            while base.endswith("/"):
                base = base[:-1]
            if base.startswith("http"):
                self.host = base
            dev = _trim(cfg.get("device_id", ""))
            if dev:
                self.dev = dev
            try:
                self.rotateDevice = int(cfg.get("rotate_device", 1))
            except Exception:
                pass
            try:
                self.autoFallback = int(cfg.get("auto_fallback", 1))
            except Exception:
                pass
            try:
                self.pageSize = max(5, int(cfg.get("page_size", 20)))
            except Exception:
                pass
        if not self.dev:
            self.dev = hex_rand(32)
        try:
            self.ensure()
        except Exception:
            pass
        return self

    @staticmethod
    def _parse_cfg(extend):
        if not extend:
            return None
        s = _trim(extend)
        if not s:
            return None
        try:
            if s.startswith("{"):
                return json.loads(s)
        except Exception:
            pass
        return {"base": s}

    # ---------------- 会话 ----------------
    def ensure(self):
        now = int(time.time() * 1000)
        if self.sid and now < self.exp and self.sk:
            return True
        if not self.dev:
            self.dev = hex_rand(32)
        try:
            priv, client_pub = ec_keypair()
            body = {
                "platform": "android",
                "version": APP_VERSION,
                "device_id": self.dev,
                "client_pub": b64(client_pub),
                "device_brand": "Xiaomi",
                "device_manufacturer": "Xiaomi",
                "device_model": "MI 8",
                "sig_src": "java",
                "so_version": 13,
            }
            headers = {"User-Agent": UA, "Content-Type": "application/json"}
            raw = http(self.host + "/api/v1/security/init", "POST",
                       json.dumps(body, separators=(",", ":")).encode("utf-8"), headers, 20)
            if not raw:
                return False
            res = json.loads(raw.decode("utf-8"))
            data = res.get("data") or {}
            sid = _trim(data.get("session_id"))
            server_pub = _trim(data.get("server_pub"))
            if not sid or not server_pub:
                return False
            secret = ecdh_secret(priv, ub64(server_pub))
            if not secret:
                return False
            salt = sid.encode("utf-8")
            self.sid = sid
            self.sk = hkdf(secret, salt, INFO_SIGN.encode("utf-8"), 32)
            self.bk = hkdf(secret, salt, INFO_BODY.encode("utf-8"), 32)
            try:
                expires = int(data.get("expires_in", 600))
            except Exception:
                expires = 600
            if expires <= 0:
                expires = 600
            self.exp = now + max(60, expires - 60) * 1000
            return True
        except Exception:
            return False

    def _norm_query(self, query):
        """按 key 字典序重排 query，用于签名与请求"""
        if not query:
            return ""
        parts = []
        for seg in query.split("&"):
            if not seg:
                continue
            idx = seg.find("=")
            key = seg[:idx] if idx >= 0 else seg
            parts.append((key, seg))
        parts.sort(key=lambda x: x[0])
        return "&".join(p[1] for p in parts)

    def api(self, path, query="", method="GET", body=None):
        result = {}
        attempt = 0
        while attempt < 2:
            if (not self.sid or int(time.time() * 1000) >= self.exp) and not self.ensure():
                return result
            try:
                ts = str(int(time.time()))
                nonce = hex_rand(32)
                body_bytes = (body or "").encode("utf-8")
                body_sha = hexs(sha256(body_bytes))
                q = self._norm_query(query)
                sign_src = "\n".join([
                    (method or "GET").upper(),
                    path,
                    q,
                    body_sha,
                    ts,
                    nonce,
                    self.dev,
                    self.sid,
                    APP_VERSION,
                ])
                sign = hexs(hmac_sha256(self.sk, sign_src.encode("utf-8")))
                headers = {
                    "User-Agent": UA,
                    "X-Session-Id": self.sid,
                    "X-Device-Id": self.dev,
                    "X-Version-Code": VERSION_CODE,
                    "X-Device-Risk": DEVICE_RISK,
                    "app-os": "android",
                    "app-api-verify-sign": APP_VERIFY_SIGN,
                    "X-App-Version": APP_VERSION,
                    "X-Timestamp": ts,
                    "X-Nonce": nonce,
                    "X-Sign": sign,
                    "X-Body-Sha256": body_sha,
                }
                if body_bytes:
                    headers["Content-Type"] = "application/json; charset=utf-8"
                url = self.host + path + ("?" + q if q else "")
                raw = http(url, method, body_bytes if body_bytes else None, headers, 20)
                if raw is None:
                    return result
                res = json.loads(raw.decode("utf-8"))
                code = res.get("code", -1)
                if code in (4600, 4601, 401) and attempt == 0:
                    self.exp = 0
                elif code == 4805 and attempt == 0:
                    self.dev = hex_rand(32)
                    self.exp = 0
                else:
                    data = res.get("data")
                    if isinstance(data, dict) and int(data.get("enc", 0) or 0) == 1:
                        payload = _trim(data.get("payload"))
                        if payload:
                            buf = ub64(payload)
                            if len(buf) > 28:
                                plain = aes_gcm_decrypt(self.bk, buf[:12], buf[12:])
                                if plain:
                                    res["data"] = json.loads(plain.decode("utf-8"))
                    return res
                attempt += 1
            except Exception:
                return result
        return result

    # ---------------- 列表项 ----------------
    def _vod(self, item):
        if not isinstance(item, dict):
            return None
        vid = _trim(item.get("vod_id"))
        name = _trim(item.get("vod_name"))
        if not vid or not name:
            return None
        remarks = _trim(item.get("vod_remarks"))
        if not remarks:
            tmp = []
            y = _trim(item.get("vod_year"))
            a = _trim(item.get("vod_area"))
            if y:
                tmp.append(y)
            if a:
                tmp.append(a)
            remarks = "·".join(tmp)
        if not remarks:
            score = _trim(item.get("vod_score"))
            if score:
                remarks = "评分" + score
        return {
            "vod_id": vid,
            "vod_name": name,
            "vod_pic": pic(item.get("vod_pic")),
            "vod_remarks": remarks,
        }

    def _list(self, arr):
        out = []
        if not arr:
            return out
        for it in arr:
            v = self._vod(it)
            if v:
                out.append(v)
        return out

    # ---------------- 首页 ----------------
    def homeContent(self, filter=False):
        classes = []
        for i, cid in enumerate(CLASS_IDS):
            classes.append({"type_id": cid, "type_name": CLASS_NAMES[i]})
        filters = {}
        if filter:
            for cid in CLASS_IDS:
                vals = []
                vals.append(self._filter("sort", "排序", self._opts(SORT_KEYS, SORT_NAMES)))
                vals.append(self._filter("area", "地区", self._opts(AREA_KEYS, AREA_KEYS)))
                vals.append(self._filter("year", "年份", self._year_opts()))
                vals.append(self._filter("lang", "语言", self._opts(LANG_KEYS, LANG_KEYS)))
                filters[cid] = vals
        return {"class": classes, "filters": filters}

    def homeVideoContent(self):
        try:
            q = "page=1&page_size=%d&type_id=2" % self.pageSize
            res = self.api("/api/v1/category/videos", q, "GET", "")
            data = res.get("data") or {}
            return {"list": self._list(data.get("videos"))}
        except Exception:
            return {"list": []}

    @staticmethod
    def _filter(key, name, values):
        return {"key": key, "name": name, "value": values}

    @staticmethod
    def _opts(keys, names):
        return [{"n": (names[i] or ALL), "v": keys[i]} for i in range(len(keys))]

    @staticmethod
    def _year_opts():
        opts = [{"n": ALL, "v": ""}]
        for y in range(2026, 2009, -1):
            opts.append({"n": str(y), "v": str(y)})
        return opts

    # ---------------- 分类 ----------------
    def categoryContent(self, tid, pg="1", filter=False, extend=None):
        try:
            p = int(_trim(pg) or "1")
        except Exception:
            p = 1
        try:
            q = "type_id=%s&page=%d&page_size=%d" % (pct(_trim(tid)), p, self.pageSize)
            if isinstance(extend, dict):
                for key in ("sort", "area", "year", "lang", "class"):
                    val = _trim(extend.get(key))
                    if val and val != ALL:
                        q += "&%s=%s" % (key, pct(val))
            res = self.api("/api/v1/category/videos", q, "GET", "")
            data = res.get("data") or {}
            videos = data.get("videos")
            pagination = data.get("pagination") or {}
            total_pages = int(pagination.get("total_pages", 0) or 0)
            if total_pages <= 0:
                total_pages = p if videos else p + 1
            return {
                "list": self._list(videos),
                "page": p,
                "pagecount": total_pages,
                "limit": self.pageSize,
                "total": int(pagination.get("total", 0) or 0),
            }
        except Exception:
            return {"list": [], "page": p, "pagecount": p, "limit": self.pageSize, "total": 0}

    # ---------------- 详情 ----------------
    def detailContent(self, ids):
        try:
            if not ids:
                return dict(EMPTY_DETAIL)
            vid = _trim(ids[0])
            if not vid:
                return dict(EMPTY_DETAIL)
            res = self.api("/api/v1/video/detail", "id=" + pct(vid), "GET", "")
            data = res.get("data") or {}
            info = data.get("vod_info")
            if not isinstance(info, dict):
                return dict(EMPTY_DETAIL)

            froms = []
            urls = []
            players = info.get("vod_url_with_player")
            if isinstance(players, list):
                for item in players:
                    if not isinstance(item, dict):
                        continue
                    code = _trim(item.get("code"))
                    name = _trim(item.get("name")) or code
                    url = _trim(item.get("url"))
                    if not url:
                        continue
                    parts = []
                    seen = set()
                    for seg in url.split("#"):
                        seg = _trim(seg)
                        if not seg:
                            continue
                        pos = seg.find("$")
                        if pos < 0:
                            continue
                        pname = _trim(seg[:pos])
                        purl = _trim(seg[pos + 1:])
                        if not pname or not purl or purl in seen:
                            continue
                        seen.add(purl)
                        parts.append(pname.replace("$", " ") + "$" + code + "|" + purl)
                    if parts:
                        froms.append(name.replace("$", " ").replace("#", " "))
                        urls.append("#".join(parts))
            if not froms:
                return dict(EMPTY_DETAIL)

            year = _trim(info.get("vod_year"))
            if len(year) > 4:
                year = year[:4]
            remarks = _trim(info.get("vod_remarks"))
            if not remarks:
                score = _trim(info.get("vod_score"))
                if score:
                    remarks = "评分" + score
            content = _trim(info.get("vod_content")) or _trim(info.get("vod_blurb"))
            type_name = _trim(info.get("vod_class")) or _trim(info.get("type_name"))

            vod = {
                "vod_id": _trim(info.get("vod_id")) or vid,
                "vod_name": _trim(info.get("vod_name")),
                "vod_pic": pic(info.get("vod_pic")),
                "type_name": type_name,
                "vod_year": year,
                "vod_area": _trim(info.get("vod_area")),
                "vod_actor": _trim(info.get("vod_actor")),
                "vod_director": _trim(info.get("vod_director")),
                "vod_remarks": remarks,
                "vod_content": content,
                "vod_play_from": "$$$".join(froms),
                "vod_play_url": "$$$".join(urls),
            }
            return {"list": [vod]}
        except Exception:
            return dict(EMPTY_DETAIL)

    # ---------------- 搜索 ----------------
    def searchContent(self, key, quick=False, pg="1"):
        try:
            p = int(_trim(pg) or "1")
        except Exception:
            p = 1
        try:
            q = "page=%d&wd=%s" % (p, pct(key or ""))
            res = self.api("/api/v1/search", q, "GET", "")
            data = res.get("data") or {}
            hits = data.get("hits")
            out = {"list": self._list(hits), "page": p}
            total_pages = int(data.get("total_pages", 0) or 0)
            if total_pages > 0:
                out["pagecount"] = total_pages
            return out
        except Exception:
            return {"list": [], "page": p}

    # ---------------- 播放 ----------------
    def playerContent(self, flag, pid, vipFlags=None):
        header = {"User-Agent": UA}
        token = _trim(pid)
        pos = token.rfind("|")
        if pos >= 0:
            token = _trim(token[pos + 1:])
        if not token:
            return {"parse": 1, "url": "", "header": header}
        try:
            ticket = self.ticket(token)
            if ticket:
                url, play = self.resolve(ticket)
                if url and url.startswith("http"):
                    return {"parse": 0, "url": url, "header": header}
                if play and play.startswith("http"):
                    return {"parse": 1, "url": play, "header": header}
            return {"parse": 1, "url": token, "header": header}
        except Exception:
            return {"parse": 1, "url": token, "header": header}

    def ticket(self, token):
        try:
            body = json.dumps({"token": token}, separators=(",", ":"))
            res = self.api("/api/v1/vod/ticket", "", "POST", body)
            if str(res.get("code")) == "1":
                data = res.get("data") or {}
                return _trim(data.get("ticket"))
            return ""
        except Exception:
            return ""

    def resolve(self, ticket):
        url = ""
        play = ""
        try:
            t = ticket
            idx = t.find(".")
            if idx > 0:
                t = t[:idx]
            obj = b64json(t)
            if not isinstance(obj, dict):
                return "", ""
            node = obj if (obj.get("url") or obj.get("parse_api")) else (obj.get("data") or {})
            url = _trim(node.get("url"))
            api_url = _trim(node.get("parse_api"))
            if "\x026" in api_url:
                api_url = api_url.replace("\x026", "&")
            api_url = api_url.replace(CTRL2, "")
            if not url:
                return "", ""
            candidates = []
            if api_url:
                if not api_url.startswith("http"):
                    api_url = self.host + api_url
                if "{md5}" in api_url:
                    candidates.append(api_url.replace("{md5}", md5hex(url)))
                    candidates.append(api_url.replace("{md5}", pct(url)))
                else:
                    candidates.append(api_url + pct(url))
            header = {"User-Agent": UA}
            for cand in candidates:
                for _ in range(2):
                    raw = http(cand, "GET", None, header, 25)
                    if not raw:
                        continue
                    text = _trim(raw.decode("utf-8", "ignore"))
                    if not text:
                        continue
                    if text.startswith("{"):
                        try:
                            jo = json.loads(text)
                            u = _trim(jo.get("url"))
                            if not u:
                                d = jo.get("data")
                                if isinstance(d, dict):
                                    u = _trim(d.get("url"))
                            if "http" in u:
                                return u, cand
                        except Exception:
                            pass
                    elif "http" in text:
                        return _trim(text.split("\n")[0]), cand
            if candidates:
                return "", candidates[0]
        except Exception:
            pass
        return "", play

    # ---------------- 其它 ----------------
    def isVideoFormat(self, url):
        if not url:
            return False
        u = url.split("?")[0]
        for ext in (".m3u8", ".mp4", ".flv", "cmecloud"):
            if ext in u:
                return True
        return False

    def manualVideoCheck(self):
        return False

    def getName(self):
        return "MiNO秒播4K"
