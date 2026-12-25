# -*- coding: utf-8 -*-
"""
天堂4K（Tiantang / 电影天堂 / com.dytiantang.one）—— Python 版 TVBox 爬虫
由 tt.jar 中的 com.github.catvod.spider.Tiantang 逆向转写。

协议要点：
  1. 首页/详情/播放走 protobuf：POST 到 /api/proto/v5/... ，body 由 secureBody() 用 protobuf 包起来
       field1 = (rand8 + aesEcbB64(query串 + 毫秒时间戳, dataKey))[:20]
       field2 = 同一串剩下的部分
       field3 = rand20
       field4 = varint 时间戳
       field5 = rand8
     服务端回包先用 pbParse 取 field3，再把 field3 当 protobuf 解析。
  2. 请求头带 publicParams：{"paramsData": aesCbcHex(设备信息JSON+签名, "ed5fdsgucxumegqa")}
     签名 sig = RSA/PKCS1(时间戳 + rand16 + 版本去点, publicKey 或动态公钥)
     sig2/sig3 = aesEcbB64(时间戳 + rand16, dataIv) 的前 8 位与剩余部分
  3. init 时先按 ext / site 找域名，再调 /api/v5/find/app/zone 拿动态公钥。

依赖：无第三方库（requests 有就用，AES/RSA/protobuf 全部纯 Python 实现）。
"""

import sys
import json
import time
import base64
import random
import hashlib

REQ = None
REQ_TRIED = False


def _get_requests():
    """惰性导入 requests：某些内核首次 import 很慢，会让"加载接口"阶段超时。"""
    global REQ, REQ_TRIED
    if REQ_TRIED:
        return REQ
    REQ_TRIED = True
    try:
        import requests

        try:
            import urllib3

            urllib3.disable_warnings()
        except Exception:
            pass
        REQ = requests
    except Exception:
        REQ = None
    return REQ


# ----------------------------------------------------------------------------
# 常量（取自 jar）
# ----------------------------------------------------------------------------
PUBLIC_KEY = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCduNEnfxGaLuQRk5ABzXHhPV43zi00sCHjLo8BYc+Wi6xX"
    "m2b4v0i28Sq4WlNCKhseft9fz8kO/qLr6/022o1RcuOU7e4GFL3U9WnNODwRBYSYWd+K8nqpI/tAUDmZEBGRWq"
    "jrc7x6aMl3A+xpnWkLbPCLsuhbuuUE3tv09oeOpwIDAQAB"
)
DATA_KEY = "D2KREWRIBVNAUJJYEDL4VFHOY2Q0PQ=="
DATA_IV = "OC1A06E197EF10CF3F6058CA7A803B5E"
COMMON_KEY = "ed5fdsgucxumegqa"
PKG = "com.dytiantang.one"
VERSION = "3.0.0.7"
APP_NAME = "电影天堂"
SITE = "https://dyttandroid04-1372779881.cos.ap-shanghai.myqcloud.com/app_dyttandroid.txt"
DEF_HOST = "http://122.228.193.199:30399"
RAND_CHARS = "1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# 线路打分用的实测表：[线路名, "宽x高"]
SK4_MEASURED = [
    ["超级无敌", "1280x720"],
    ["高清4k", "1280x720"],
    ["高清蓝光", "1920x1080"],
    ["真蓝光", "1920x1080"],
    ["蓝光4k", "1920x1080"],
    ["独家", "1920x806"],
    ["pan1", "1920x1080"],
    ["bba", "1920x1080"],
    ["zijianm3u8", "1920x1080"],
    ["nby", "1920x1080"],
    ["qsvip", "1920x1080"],
    ["co4k", "1920x1080"],
    ["自建4k", "1920x1080"],
]
SK4_DEAD_NAMES = ["nby", "qsvip"]


# ----------------------------------------------------------------------------
# AES（纯 Python，ECB / CBC + PKCS5）
# ----------------------------------------------------------------------------
_SBOX = None


def _build_sbox():
    global _SBOX
    if _SBOX is not None:
        return _SBOX
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        p &= 0xFF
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
        s = [sbox[s[i]] for i in range(16)]
        s = [s[0], s[5], s[10], s[15],
             s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7],
             s[12], s[1], s[6], s[11]]
        if rnd != nr:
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


def _pkcs5_pad(data):
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n


def _aes_ecb_encrypt(key, data):
    rk, nr = _aes_expand_key(key)
    data = _pkcs5_pad(data)
    out = bytearray()
    for i in range(0, len(data), 16):
        out.extend(_aes_encrypt_block(rk, nr, data[i:i + 16]))
    return bytes(out)


def _aes_cbc_encrypt(key, iv, data):
    rk, nr = _aes_expand_key(key)
    data = _pkcs5_pad(data)
    prev = list(iv[:16])
    out = bytearray()
    for i in range(0, len(data), 16):
        blk = [data[i + j] ^ prev[j] for j in range(16)]
        enc = _aes_encrypt_block(rk, nr, blk)
        out.extend(enc)
        prev = list(enc)
    return bytes(out)


def aes_ecb_b64(text, key_str):
    """AES/ECB/PKCS5 + Base64(NO_WRAP)；key 用字符串本身的 UTF-8 字节。"""
    try:
        key = key_str.encode("utf-8")
        if len(key) not in (16, 24, 32):
            return ""
        raw = _aes_ecb_encrypt(key, text.encode("utf-8"))
        return base64.b64encode(raw).decode("utf-8").replace("\n", "")
    except Exception:
        return ""


def aes_cbc_hex(text, key_str):
    """AES/CBC/PKCS5，key=iv=字符串 UTF-8 字节，输出小写 hex。"""
    try:
        key = key_str.encode("utf-8")
        if len(key) not in (16, 24, 32):
            return ""
        raw = _aes_cbc_encrypt(key, key, text.encode("utf-8"))
        return "".join("%02x" % b for b in raw)
    except Exception:
        return ""


# ----------------------------------------------------------------------------
# RSA（纯 Python，PKCS#1 v1.5 加密；公钥为 X.509 SubjectPublicKeyInfo）
# ----------------------------------------------------------------------------
def _der_read_len(b, i):
    n = b[i]
    i += 1
    if n < 0x80:
        return n, i
    cnt = n & 0x7F
    val = 0
    for _ in range(cnt):
        val = (val << 8) | b[i]
        i += 1
    return val, i


def _der_parse(b, i=0):
    """返回 (tag, 内容起点, 内容长度, 下一个元素的起点)"""
    tag = b[i]
    i += 1
    ln, i = _der_read_len(b, i)
    return tag, i, ln, i + ln


def rsa_pub_from_b64(b64key):
    """解析 X.509 SPKI，取出 (n, e)"""
    raw = base64.b64decode(b64key + "=" * (-len(b64key) % 4))
    tag, i, ln, nxt = _der_parse(raw, 0)          # SEQUENCE(SPKI)
    end = i + ln
    # AlgorithmIdentifier
    tag, j, ln2, nxt2 = _der_parse(raw, i)
    i = nxt2
    # BIT STRING
    tag, k, ln3, nxt3 = _der_parse(raw, i)
    inner = raw[k + 1: k + ln3]                    # 跳过 unused-bits 字节
    tag, m, ln4, nxt4 = _der_parse(inner, 0)       # SEQUENCE(RSAPublicKey)
    tag, p, ln5, nxt5 = _der_parse(inner, m)       # INTEGER n
    n = int.from_bytes(inner[p:p + ln5], "big")
    tag, q2, ln6, nxt6 = _der_parse(inner, nxt5)   # INTEGER e
    e = int.from_bytes(inner[q2:q2 + ln6], "big")
    return n, e


def rsa_encrypt(msg, b64key):
    """RSA/ECB/PKCS1Padding + Base64(NO_WRAP)，失败返回 ""。"""
    try:
        n, e = rsa_pub_from_b64(b64key)
        k = (n.bit_length() + 7) // 8
        data = msg.encode("utf-8")
        if len(data) > k - 11:
            return ""
        pad = bytearray()
        while len(pad) < k - len(data) - 3:
            b = random.randint(1, 255)
            pad.append(b)
        block = b"\x00\x02" + bytes(pad) + b"\x00" + data
        c = pow(int.from_bytes(block, "big"), e, n)
        return base64.b64encode(c.to_bytes(k, "big")).decode("utf-8")
    except Exception:
        return ""


# ----------------------------------------------------------------------------
# protobuf（wire format 最小实现）
# ----------------------------------------------------------------------------
def varint(n):
    out = bytearray()
    n &= 0xFFFFFFFFFFFFFFFF
    while n > 127:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def pb_bytes(field, data):
    data = data or b""
    return varint((field << 3) | 2) + varint(len(data)) + data


def pb_int(field, value):
    return varint(field << 3) + varint(int(value))


def pb_parse(data):
    """返回 {field: [bytes | int, ...]}，与 jar 里的 pbParse 一致。"""
    out = {}
    i = 0
    ln = len(data)
    while i < ln:
        key, i = _read_varint(data, i)
        if key is None:
            break
        field = key >> 3
        wt = key & 7
        if wt == 0:
            val, i = _read_varint(data, i)
            if val is None:
                break
            item = val
        elif wt == 1:
            item = data[i:i + 8]
            i += 8
        elif wt == 2:
            size, i = _read_varint(data, i)
            if size is None:
                break
            size = min(size, ln - i)
            item = data[i:i + size]
            i += size
        elif wt == 5:
            item = data[i:i + 4]
            i += 4
        else:
            break
        out.setdefault(field, []).append(item)
    return out


def _read_varint(data, i):
    shift = 0
    val = 0
    while i < len(data):
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, i
        shift += 7
        if shift > 70:
            return None, i
    return None, i


def pb_first_bytes(m, field):
    v = m.get(field)
    if not v:
        return b""
    item = v[0]
    return item if isinstance(item, (bytes, bytearray)) else b""


def pb_text(m, field):
    v = m.get(field)
    if not v:
        return ""
    item = v[0]
    if isinstance(item, (bytes, bytearray)):
        try:
            return item.decode("utf-8", "ignore")
        except Exception:
            return ""
    return str(item)


# ----------------------------------------------------------------------------
# 小工具
# ----------------------------------------------------------------------------
def b64e(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.b64encode(data).decode("utf-8")


def b64d(text):
    text = (text or "").strip()
    return base64.b64decode(text + "=" * (-len(text) % 4))


def rand_str(n):
    s = "".join(random.choice(RAND_CHARS) for _ in range(max(0, n - 1)))
    return s + "="


def now_ms():
    return int(time.time() * 1000)


def _http(url, method="GET", body=None, headers=None, timeout=18):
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
    try:
        import ssl
        import urllib.request

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        rq = urllib.request.Request(url, data=body, headers=h, method=method)
        with urllib.request.urlopen(rq, timeout=timeout, context=ctx) as resp:
            return resp.read()
    except Exception:
        return b""


# ----------------------------------------------------------------------------
# 爬虫主体
# ----------------------------------------------------------------------------
# 小苹果（com.fongmi 系）壳会把脚本复制到 cache/py 再加载，base 包在上两级目录，
# 不加这些路径 from base.spider import Spider 会失败，导致分类不出来。
try:
    for _p in ("..", "../..", "/sdcard/123/py", "/sdcard/123"):
        if _p not in sys.path:
            sys.path.append(_p)
except Exception:
    pass

try:  # com.fongmi 系内核只认继承 base.spider.Spider 的类
    from base.spider import Spider as _BaseSpider

    _BASE_OK = True
except Exception:  # 命令行调试 / 无 base 模块的壳
    _BASE_OK = False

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
        self.host = ""
        self.publicKey = PUBLIC_KEY
        self.dataKey = DATA_KEY
        self.dataIv = DATA_IV
        self.pkg = PKG
        self.version = VERSION
        self.site = SITE
        self.appName = APP_NAME
        self.dynamicKey = ""
        self.uuid = hashlib.md5(("%s-%s" % (time.time(), random.random())).encode()).hexdigest()
        self._ready = False

    # ---------------- 初始化 ----------------
    def init(self, extend=""):
        """init 里不发网络请求，保证壳的"加载接口"阶段不超时；域名在首次取数据时再确认。"""
        try:
            self.extend = extend
            cfg = {}
            if extend:
                if isinstance(extend, dict):
                    cfg = extend
                else:
                    s = str(extend).strip()
                    if s.startswith("{"):
                        try:
                            cfg = json.loads(s)
                        except Exception:
                            cfg = {}
                    elif s.startswith("http") and "/" in s:
                        cfg = {"host": s}
            if cfg:
                self.host = str(cfg.get("host") or self.host)
                self.publicKey = str(cfg.get("publicKey") or self.publicKey)
                self.dataKey = str(cfg.get("dataKey") or self.dataKey)
                self.dataIv = str(cfg.get("dataIv") or self.dataIv)
                self.pkg = str(cfg.get("pkg") or self.pkg)
                self.version = str(cfg.get("version") or self.version)
                self.site = str(cfg.get("site") or self.site)
                self.appName = str(cfg.get("appName") or self.appName)
            if self.host:
                while self.host.endswith("/"):
                    self.host = self.host[:-1]
            self._ready = True
        except Exception:
            self._log("init")
        return None

    def _prepare(self):
        """首次真正请求前确定 host：默认域名直接用，失败了再向 site 要域名。"""
        if self.host:
            return True
        self.host = DEF_HOST
        return True

    def _resolve_host(self):
        if not self.site:
            return ""
        try:
            txt = _http(self.site, timeout=8).decode("utf-8", "ignore")
            domain = (json.loads(txt) or {}).get("domain") or ""
            domain = str(domain)
            while domain.endswith("/"):
                domain = domain[:-1]
            return domain
        except Exception:
            return ""

    def _log(self, tag):
        """把异常写到 /sdcard/123/py/_tt_dbg.txt，方便在模拟器里排查；写不了就算了。"""
        try:
            import traceback

            tb = traceback.format_exc()
            with open("/sdcard/123/py/_tt_dbg.txt", "a") as f:
                f.write("[%s] base_ok=%s host=%s\n%s\n" % (tag, _BASE_OK, self.host, tb))
        except Exception:
            pass

    def load_dynamic_key(self):
        ts = now_ms()
        r1 = rand_str(16)
        # 注意：zone 接口的 RSA 明文只有 时间戳+随机串，不带版本号（与请求头签名不同）
        parts = [
            pb_int(1, ts),
            pb_bytes(2, rsa_encrypt("%d%s" % (ts, r1), self.publicKey).encode("utf-8")),
            pb_bytes(3, rand_str(16).encode("utf-8")),
            pb_bytes(4, r1.encode("utf-8")),
            pb_bytes(5, rand_str(16).encode("utf-8")),
        ]
        resp = self.post("/api/v5/find/app/zone", b"".join(parts))
        if not resp:
            return
        m = pb_parse(self.api_data(resp))
        key = pb_text(m, 2) + pb_text(m, 3) + pb_text(m, 4) + pb_text(m, 5)
        if key:
            self.dynamicKey = key

    # ---------------- 请求层 ----------------
    def _device_json(self, uuid):
        up = (uuid or "").upper()
        low = (uuid or "").lower()
        android_id = low[:min(16, len(low))]
        v_app = self.version.replace(".", "")
        fields = [
            ("country", "CN", 0), ("vName", self.version, 0), ("cpuId", "MT6893Z%2FCZA", 0),
            ("young", 0, 1), ("facturer", "Xiaomi", 0), ("pkg", self.pkg, 0),
            ("uuid", up, 0), ("resolution", "1080x2272", 0), ("mac", "02%3A00%3A00%3A00%3A00%3A00", 0),
            ("abid", "397", 0), ("model", "M2012K11AC", 0), ("plat", "android", 0),
            ("udid", up, 0), ("dpi", "440", 0), ("net", "1", 0), ("lang", "zh", 0),
            ("brand", "Xiaomi", 0), ("density", "2.75", 0), ("appName", self.appName, 0),
            ("cpu", "arm64-v8a", 0), ("chid", "10000", 0), ("carrier", "%E8%81%94%E9%80%9A", 0),
            ("_vOsCode", 30, 1), ("vOs", "11", 0), ("v", 1, 1), ("tenantId", "", 0),
            ("vApp", v_app, 0), ("device", 0, 1), ("androidID", android_id, 0),
        ]
        out = []
        for k, v, is_num in fields:
            if is_num:
                out.append('"%s":%s' % (k, int(v)))
            else:
                out.append('"%s":"%s"' % (k, _esc(v)))
        return "{" + ",".join(out)

    def public_headers(self, is_post):
        uuid = self.uuid
        ts = now_ms()
        rnd = rand_str(16)
        ver = self.version.replace(".", "")
        key1 = self.dynamicKey if self.dynamicKey else self.publicKey
        sig = rsa_encrypt("%d%s%s" % (ts, rnd, ver), key1)
        if not sig:
            sig = rsa_encrypt("%d%s%s" % (ts, rnd, ver), self.publicKey)
        sig_src = aes_ecb_b64("%d%s" % (ts, rnd), self.dataIv)
        if len(sig_src) >= 8:
            sig2, sig3 = sig_src[:8], sig_src[8:]
        else:
            sig2, sig3 = sig_src, ""
        payload = self._device_json(uuid)
        payload += ',"sig":"%s","random_str":"%s","timestamp":%d,"sig2":"%s","sig3":"%s"}' % (
            _esc(sig), rnd, ts, _esc(sig2), _esc(sig3))
        params = aes_cbc_hex(payload, COMMON_KEY)
        h = {
            "User-Agent": "okhttp/3.12.1",
            "Accept": "application/x-protobuf" if is_post else "application/json",
            "Content-Type": "application/x-protobuf" if is_post else "application/json; charset=utf-8",
            "publicParams": '{"paramsData":"%s"}' % params,
        }
        return h

    def get_text(self, path):
        self._prepare()
        url = self.host + path
        raw = _http(url, "GET", None, self.public_headers(False), 18)
        try:
            return raw.decode("utf-8", "ignore")
        except Exception:
            return ""

    def post(self, path, body):
        self._prepare()
        if not self.host:
            return b""
        return _http(self.host + path, "POST", body, self.public_headers(True), 18)

    def secure_body(self, params):
        ts = now_ms()
        rnd8 = rand_str(8)
        rnd20 = rand_str(20)
        query = "&".join("%s=%s" % (k, v) for k, v in params.items() if v is not None and str(v) != "")
        enc = aes_ecb_b64("%s%d" % (query, ts), self.dataKey)
        blob = rnd8 + enc
        return b"".join([
            pb_bytes(1, blob[:20].encode("utf-8")),
            pb_int(4, ts),
            pb_bytes(2, blob[20:].encode("utf-8")),
            pb_bytes(3, rnd20.encode("utf-8")),
            pb_bytes(5, rnd8.encode("utf-8")),
        ])

    @staticmethod
    def api_data(resp):
        m = pb_parse(resp)
        return pb_first_bytes(m, 3)

    # ---------------- 内容解析 ----------------
    def _drama(self, raw):
        m = pb_parse(raw)
        pic = ""
        sub = pb_first_bytes(m, 2)
        if sub:
            m2 = pb_parse(sub)
            p1 = pb_text(m2, 1)
            p2 = pb_text(m2, 2)
            pic = p2 if p2 else p1
        return {
            "vod_id": pb_text(m, 3),
            "vod_name": pb_text(m, 5),
            "vod_pic": pic,
            "vod_remarks": pb_text(m, 13),
            "vod_year": pb_text(m, 14),
            "vod_area": pb_text(m, 1),
        }

    def parse_drama_page(self, body):
        out = []
        data = self.api_data(body)
        if not data:
            return out
        m = pb_parse(data)
        for item in m.get(1) or []:
            if isinstance(item, (bytes, bytearray)):
                d = self._drama(item)
                if d.get("vod_id") or d.get("vod_name"):
                    out.append(d)
        return out

    # ---------------- 对外接口 ----------------
    def getName(self):
        return "小苹果┃天堂4K"

    def _fetch_categories(self):
        """取分类列表；默认域名拿不到就向 site 要一次域名再试。"""
        for attempt in (0, 1):
            try:
                txt = self.get_text("/api/v3/drama/getCategory?orderBy=type_id")
                data = (json.loads(txt or "{}") or {}).get("data") or []
                if isinstance(data, list) and data:
                    return data
            except Exception:
                self._log("getCategory")
            if attempt == 0:
                try:
                    alt = self._resolve_host()
                    if alt:
                        self.host = alt
                except Exception:
                    pass
        return []

    def _cate_filters(self, cid, conver):
        """单个分类的筛选项：先问 typeExtend，拿不到就解析 converUrl 里的 JSON。"""
        fl = []
        try:
            ext = json.loads(self.get_text("/api/ex/v3/drama/typeExtend?cate=" + cid) or "{}")
            obj = ext.get("data") if isinstance(ext, dict) else None
            if isinstance(obj, dict):
                mapping = [("movieClass", "class", "类型"), ("area", "area", "地区"),
                           ("lang", "lang", "语言"), ("year", "year", "年份"),
                           ("extendSort", "extend_sort", "排序")]
                for src_key, out_key, label in mapping:
                    val = str(obj.get(src_key) or "")
                    if val:
                        fl.append(_filter_item(out_key, label, val.split(",")))
        except Exception:
            self._log("typeExtend")
        if not fl and conver:
            try:
                obj = json.loads(conver)
                for k in ["class", "lang", "area", "year", "extend_sort"]:
                    val = str(obj.get(k) or "")
                    if val:
                        fl.append(_filter_item(k, k, val.split("|")))
            except Exception:
                pass
        return cid, fl

    def homeContent(self, filter=False):
        classes = []
        filters = {}
        try:
            data = self._fetch_categories()
            cats = []
            for it in data:
                if not isinstance(it, dict):
                    continue
                name = str(it.get("name") or "")
                if name == "公告":
                    continue
                cid = str(it.get("id") or "")
                if not cid:
                    continue
                # 分类接口偶尔给空名，兜个默认名，避免出现一排空白分类
                cats.append([cid, name or ("分类" + cid), str(it.get("converUrl") or "")])
                classes.append({"type_id": cid, "type_name": name or ("分类" + cid)})
            # 筛选项并发取，避免 11 个分类串行把 homeContent 拖到超时
            if cats:
                try:
                    from concurrent.futures import ThreadPoolExecutor

                    with ThreadPoolExecutor(max_workers=6) as ex:
                        for cid, fl in ex.map(lambda c: self._cate_filters(c[0], c[2]), cats):
                            if fl:
                                filters[cid] = fl
                except Exception:
                    for cid, name, conver in cats:
                        cid, fl = self._cate_filters(cid, conver)
                        if fl:
                            filters[cid] = fl
        except Exception:
            self._log("homeContent")
        return {"class": classes, "filters": filters}

    def homeVideoContent(self):
        out = []
        try:
            txt = self.get_text("/api/ex/v3/security/tag/list")
            data = (json.loads(txt) or {}).get("data")
            items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
            for it in items:
                if not isinstance(it, dict):
                    continue
                rows = it.get("vodList")
                if isinstance(rows, list):
                    for r in rows:
                        _append_vod(out, r)
                else:
                    for sec in it.get("sections") or []:
                        if isinstance(sec, dict):
                            for r in sec.get("vodList") or []:
                                _append_vod(out, r)
        except Exception:
            pass
        if not out:
            try:
                cls = self.homeContent(False).get("class") or []
                if cls:
                    out = self.categoryContent(cls[0]["type_id"], "1", False, {}).get("list") or []
            except Exception:
                pass
        return {"list": out}

    def categoryContent(self, tid, pg=1, filter=False, extend=None):
        try:
            page = int(pg) if str(pg).isdigit() else 1
        except Exception:
            page = 1
        params = {
            "pagesize": "21",
            "typeId1": str(tid),
            "page": str(page),
            "vodOrderBy": "最新",
            "vodArea": "",
            "vodLang": "",
            "vodClass": "",
            "vodYear": "",
        }
        if isinstance(extend, dict):
            params["vodOrderBy"] = str(extend.get("extend_sort") or "最新")
            params["vodArea"] = str(extend.get("area") or "")
            params["vodLang"] = str(extend.get("lang") or "")
            params["vodClass"] = str(extend.get("class") or "")
            params["vodYear"] = str(extend.get("year") or "")
        try:
            body = self.post("/api/proto/v5/drama/list", self.secure_body(params))
            items = self.parse_drama_page(body)
        except Exception:
            self._log("categoryContent")
            items = []
        pagecount = page if len(items) < 21 else page + 1
        return {"list": items, "page": page, "pagecount": pagecount, "limit": 21, "total": 999999}

    def searchContent(self, key, quick=False, pg="1"):
        try:
            page = str(pg) if str(pg).strip() else "1"
            params = {"searchKeys": key, "page": page, "pagesize": "21"}
            body = self.post("/api/proto/v5/drama/search", self.secure_body(params))
            return {"list": self.parse_drama_page(body)}
        except Exception:
            self._log("searchContent")
            return {"list": []}

    def detailContent(self, ids):
        try:
            vid = ids[0] if isinstance(ids, (list, tuple)) else ids
        except Exception:
            vid = str(ids)
        empty = {"list": []}
        try:
            body = self.post("/api/proto/v5/drama/getDetail", self.secure_body({"id": vid}))
            data = self.api_data(body)
            if not data:
                return empty
            m = pb_parse(data)
            pic = ""
            sub = pb_first_bytes(m, 2)
            if sub:
                m2 = pb_parse(sub)
                p1, p2 = pb_text(m2, 1), pb_text(m2, 2)
                pic = p1 if p1 else p2
            lines = {}
            for item in m.get(29) or []:
                if not isinstance(item, (bytes, bytearray)):
                    continue
                mm = pb_parse(item)
                ep = pb_text(mm, 2) or "播放"
                url = pb_text(mm, 4)
                frm = pb_text(mm, 9)
                line = pb_text(mm, 10) or "天堂"
                if not url:
                    continue
                if not self.isVideoFormat(url):
                    url = b64e(json.dumps({"vodPlayFrom": frm, "playUrl": url}, ensure_ascii=False))
                lines.setdefault(line, []).append(ep + "$" + url)
            lines = _sk4_filter_lines(lines)
            froms, urls = [], []
            for name, eps in lines.items():
                froms.append(name)
                urls.append("#".join(eps))
            vod = {
                "vod_id": vid,
                "vod_name": pb_text(m, 9),
                "vod_pic": pic,
                "vod_actor": pb_text(m, 25),
                "vod_director": pb_text(m, 12),
                "vod_area": pb_text(m, 1),
                "vod_year": pb_text(m, 18),
                "vod_remarks": pb_text(m, 26),
                "vod_content": pb_text(m, 6),
                "vod_play_from": "$$$".join(froms),
                "vod_play_url": "$$$".join(urls),
            }
            return {"list": [vod]}
        except Exception:
            self._log("detailContent")
            return empty

    def playerContent(self, flag, id, vipFlags=None):
        url = id or ""
        if self.isVideoFormat(url):
            return {"parse": 0, "url": url, "header": {}}
        try:
            params = json.loads(b64d(url).decode("utf-8", "ignore"))
            body = self.post("/api/proto/v5/videoUsableUrl", self.secure_body(params))
            m = pb_parse(self.api_data(body))
            real = pb_text(m, 1)
            headers = {}
            for item in m.get(6) or []:
                if isinstance(item, (bytes, bytearray)):
                    mm = pb_parse(item)
                    k, v = pb_text(mm, 1), pb_text(mm, 2)
                    if k:
                        headers[k] = v
            if real:
                return {"parse": 0, "url": real, "header": headers}
        except Exception:
            pass
        return {"parse": 1, "url": url, "header": {}}

    def isVideoFormat(self, url):
        if not url:
            return False
        low = url.lower().split("?")[0]
        return low.endswith((".mp4", ".m3u8", ".flv", ".mkv", ".avi", ".ts", ".mov", ".mpd", ".m4a", ".wmv"))


# ----------------------------------------------------------------------------
# 模块级工具
# ----------------------------------------------------------------------------
def _esc(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def _filter_item(key, name, values):
    arr = []
    for v in values:
        v = (v or "").strip()
        if v:
            arr.append({"n": v, "v": v})
    return {"key": key, "name": name, "value": arr}


def _append_vod(out, obj):
    if not isinstance(obj, dict):
        return
    cover = obj.get("coverImage")
    if cover is None:
        cover = obj.get("cover")
    pic = ""
    if isinstance(cover, dict):
        pic = str(cover.get("path") or "")
        if not pic:
            pic = str(cover.get("thumb") or "")
        if not pic:
            pic = str(cover.get("url") or "")
    elif isinstance(cover, str):
        pic = cover
    vid = str(obj.get("id") or obj.get("vod_id") or "")
    name = str(obj.get("name") or obj.get("vod_name") or "")
    remark = str(obj.get("remark") or obj.get("vod_remarks") or "")
    if vid or name:
        out.append({"vod_id": vid, "vod_name": name, "vod_pic": pic, "vod_remarks": remark})


def _sk4_score(name):
    low = (name or "").lower()
    for dead in SK4_DEAD_NAMES:
        if dead in low:
            return -1
    size = None
    up = (name or "").upper()
    for want, measured in SK4_MEASURED:
        if want.lower() in low:
            try:
                w, h = measured.split("x")
                size = (int(w), int(h))
            except Exception:
                size = None
            break
    if size is None:
        for token in ("4k", "2160", "uhd", "蓝光"):
            if token in low:
                return 2000
        return 0
    w, h = size
    if w >= 3800 or h >= 2160:
        return h + 5000
    if w >= 1900:
        return h + 3000
    return h + 1000


def _sk4_filter_lines(lines):
    if not lines:
        return lines
    # 第一步：只要名字里带 "4K" 的线路（过滤后非空才采用）
    only4k = {}
    for name, eps in lines.items():
        if "4K" in (name or "").upper():
            only4k[name] = eps
    if only4k:
        lines = only4k
    # 第二步：剔除死亡线路，按实测清晰度降序
    kept = {}
    for name, eps in lines.items():
        if _sk4_score(name) >= 0:
            kept[name] = eps
    if not kept:
        return lines
    ordered = sorted(kept.items(), key=lambda kv: _sk4_score(kv[0]), reverse=True)
    return dict(ordered)
