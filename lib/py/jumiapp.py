# -*- coding: utf-8 -*-
"""
剧迷APP (JuMiApp) —— OK影视 / TVBox 通用 Python 蜘蛛
单文件、零第三方依赖：AES 用纯 Python 实现，只用 urllib / json / hashlib 等标准库。

配置示例：
  { "name": "剧迷APP", "type": 3, "api": "./py/jumiapp.py", "searchable": 1,
    "quickSearch": 1, "filterable": 1, "ext": "" }

ext 可选（一般留空即可）：
  { "CosUrl": "http://.../app1.json",   # 自定义配置地址（默认用内置 COS 地址）
    "username": "...", "password": "...", "markcode": "...",   # 自带账号，不填自动注册游客号
    "line4k_last": false }                                    # 4K 线路是否排到最后

说明：原 jar 的 com.github.catvod.spider.JuMiApp 全流程已还原：
  1) 拉 COS 上的 app1.json → msg.notice（双层 base64）拿到握手服务器与 Authorization；
  2) md5("No00000") / md5("No00000SmtEk1") 生成 RC4 密钥，POST 换回线路配置；
  3) 用 "MT+盐" 做 base64 当 AES-256-CBC 的 key/iv，解出 pgUrl / yryUrl；
  4) 用 RC4 解出 basePath、client、pgKey、yryKey；
  5) 接口签名 key=rc4hex(tt,tt)&tt=秒 时间戳，返回体默认再用 RC4(pgKey) 解密；
  6) 播放走 client 反代，账号密码以 RC4(yryKey) 加密后提交。
"""
import base64
import hashlib
import json
import random
import re
import ssl
import time
import urllib.parse
import urllib.request

try:
    from base.spider import Spider as _Base
except Exception:  # 本地调试时没有壳环境
    class _Base(object):
        def init(self, extend=""):
            pass

DEFAULT_COS = "http://2025-1329689796.cos.ap-guangzhou.myqcloud.com/kanke/app1.json"
UA = "Dalvik/2.1.0"
PAGE_SIZE = 20
_CTX = ssl._create_unverified_context()

_S = {
    "cos": "", "auth": "", "pgUrl": "", "yryUrl": "", "basePath": "", "client": "",
    "pgKey": "", "yryKey": "", "user": "", "pwd": "", "markcode": "", "token": "",
    "loginMode": 4, "clientMode": 1, "maxClient": 2, "ready": False, "day": "",
    "line4kLast": False, "ext": {},
}


# ------------------------------------------------------------------ 编码工具
def md5(s):
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def b64d(s):
    if isinstance(s, bytes):
        s = s.decode("utf-8", "ignore")
    s = "".join((s or "").replace("\\r", "").replace("\\n", "").split())
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s)


def b64e(s):
    return base64.b64encode(s.encode("utf-8")).decode()


def new_str(b):
    return b.decode("utf-8", "ignore") if isinstance(b, bytes) else str(b)


def double_b64(s):
    if not s:
        return ""
    try:
        return new_str(b64d(new_str(b64d(s[16:] if len(s) > 16 else ""))))
    except Exception:
        return ""


def enc(s):
    if s is None:
        return ""
    try:
        return urllib.parse.quote(s, safe="").replace("+", "%20")
    except Exception:
        return s


def to_hex(b):
    return "".join("%02x" % x for x in b)


def from_hex(s):
    s = s or ""
    if len(s) % 2:
        s = s[:-1]
    try:
        return bytes.fromhex(s)
    except Exception:
        return b""


def rc4(data, key):
    if not key:
        return data
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for ch in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(ch ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def rc4_hex(text, key):
    return to_hex(rc4((text or "").encode("utf-8"), (key or "").encode("utf-8")))


def rc4_utf8(text, key):
    if text is None:
        return ""
    try:
        return rc4(from_hex(text.strip()), (key or "").encode("utf-8")).decode("utf-8", "ignore")
    except Exception:
        return ""



# ------------------------------------------------------------ 纯 Python AES-256-CBC（免第三方库）
_SBOX = [0] * 256
_INV_SBOX = [0] * 256
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x1B) & 0xFF
    return a & 0xFF


def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _init_aes():
    for i in range(256):
        x = 0
        if i:
            for cand in range(1, 256):
                if _gmul(i, cand) == 1:
                    x = cand
                    break
        sv = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            sv ^= x
        _SBOX[i] = sv ^ 0x63
    for i in range(256):
        _INV_SBOX[_SBOX[i]] = i


_init_aes()


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _decrypt_block(block, w, nr):
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def ark(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]

    ark(nr)
    for rnd in range(nr - 1, 0, -1):
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
        ark(rnd)
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            s[0][c] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
            s[1][c] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
            s[2][c] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
            s[3][c] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    for r in range(1, 4):
        s[r] = s[r][-r:] + s[r][:-r]
    for r in range(4):
        for c in range(4):
            s[r][c] = _INV_SBOX[s[r][c]]
    ark(0)
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[r + 4 * c] = s[r][c]
    return bytes(out)


def _cbc_decrypt(data, key, iv):
    w, nr = _expand_key(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(data) - len(data) % 16, 16):
        blk = data[i:i + 16]
        dec = _decrypt_block(blk, w, nr)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    if out:
        pad = out[-1]
        if 0 < pad <= 16:
            out = out[:-pad]
    return bytes(out)


def aes_decrypt(text, key_str, iv_str):
    data = b64d(new_str(b64d(text)))
    key = key_str.encode("utf-8")[:32]
    iv = iv_str.encode("utf-8")[:16]
    return new_str(_cbc_decrypt(data, key, iv))


def is4k(name):
    n = (name or "").lower()
    return ("4k" in n) or ("2160" in n) or ("meilinvps" in n)


def is_direct_media(url):
    if not url:
        return False
    return re.match(r"(?i).*\.(mp4|m3u8|flv|mkv|avi|ts|mov|mpd|m4a|wmv)(\?.*)?$", url) is not None


def flat(v):
    if v is None:
        return ""
    if isinstance(v, list):
        return ",".join([str(x) for x in v])
    if isinstance(v, (dict,)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


# ------------------------------------------------------------------ 网络
def http(url, method="GET", form=None, headers=None, timeout=12):
    hdr = {"User-Agent": UA, "Connection": "Keep-Alive"}
    if _S["auth"]:
        hdr["Authorization"] = _S["auth"]
    if _S["client"]:
        hdr["Client"] = _S["client"]
    data = None
    if form:
        data = urllib.parse.urlencode(form).encode()
        hdr["Content-Type"] = "application/x-www-form-urlencoded"
    if headers:
        hdr.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=_CTX)
        raw = resp.read()
        for cs in ("utf-8", "gbk", "latin-1"):
            try:
                return raw.decode(cs)
            except Exception:
                continue
        return ""
    except Exception:
        return ""


def _json(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


# ------------------------------------------------------------------ 主体
class Spider(_Base):
    def getName(self):
        return "剧迷APP"

    def init(self, extend=""):
        cfg = {}
        try:
            if isinstance(extend, str):
                txt = extend.strip()
                if txt.startswith("{"):
                    cfg = json.loads(txt)
                elif txt.startswith("http"):
                    cfg = {"CosUrl": txt}
            elif isinstance(extend, dict):
                cfg = extend
        except Exception:
            cfg = {}
        _S["ext"] = cfg or {}
        _S["cos"] = str(cfg.get("CosUrl") or DEFAULT_COS)
        _S["user"] = str(cfg.get("username") or "")
        _S["pwd"] = str(cfg.get("password") or "")
        _S["markcode"] = str(cfg.get("markcode") or "")
        _S["line4kLast"] = bool(cfg.get("line4k_last", False))
        if not (_S["ready"] and _S["cos"] == _S.get("_cos_ok") and _S["day"] == self.today()):
            _S["ready"] = False
            self.bootstrap()

    # -------------------------------------------------------------- 基础
    @staticmethod
    def today():
        return time.strftime("%Y-%m-%d", time.localtime())

    def sign(self):
        tt = str(int(time.time()))
        return "key=%s&tt=%s" % (rc4_hex(tt, tt), tt)

    def api(self, path):
        url = "%s/api.php/%s/%s?%s" % (_S["pgUrl"], _S["basePath"], path, self.sign())
        return self.decrypt_object(http(url))

    def api_array(self, path):
        v = self.api(path)
        return v if isinstance(v, list) else []

    def decrypt_object(self, text):
        text = new_str(text or "").strip()
        if not text:
            return None
        try:
            dec = new_str(rc4(from_hex(text), _S["pgKey"].encode())) if re.match(r"^[0-9a-fA-F]+$", text) else text
            v = _json(dec)
            if isinstance(v, (dict, list)):
                return v
        except Exception:
            pass
        return _json(text)

    # -------------------------------------------------------------- 握手
    def bootstrap(self):
        cfg = _json(http(_S["cos"]))
        if not isinstance(cfg, dict):
            return False
        try:
            notice = cfg["msg"]["notice"]
            content = double_b64(notice.get("content"))
            _S["auth"] = double_b64(notice.get("type"))
        except Exception:
            return False
        if not content:
            return False
        a = md5("No00000")
        b = md5("No00000SmtEk1")
        body = http(content + "?app=10000", "POST", {"t": str(int(time.time())), "key": rc4_hex(a, b)})
        data = (_json(body) or {}).get("data") or {}
        if not data:
            return False
        try:
            mk = rc4_utf8(data.get("Maink"), b)
            _S["pgKey"] = rc4_utf8(data.get("pg"), mk)
            _S["yryKey"] = rc4_utf8(data.get("yry"), mk)
            mt = rc4_utf8(data.get("MT"), mk)
            pg_raw = str(data.get("pgUrl") or "")
            yry_raw = str(data.get("yryUrl") or "")
            if len(pg_raw) < 33 or len(yry_raw) < 17:
                return False
            k1 = b64e(mt + pg_raw[:14])
            k2 = b64e(mt + yry_raw[:2])
            while len(k2) < 16:
                k2 += " "
            _S["pgUrl"] = aes_decrypt(pg_raw[32:], k1, k2).strip()
            _S["yryUrl"] = aes_decrypt(yry_raw[16:], k1, k2).strip()
            _S["basePath"] = rc4_utf8(data.get("HOST"), _S["pgKey"])
            _S["client"] = rc4_utf8(data.get("newClient"), _S["pgKey"])
            try:
                _S["loginMode"] = int(data.get("Login") or 4) or 4
            except Exception:
                _S["loginMode"] = 4
        except Exception:
            return False
        _S["day"] = self.today()
        _S["_cos_ok"] = _S["cos"]
        _S["ready"] = bool(_S["pgUrl"]) and _S["pgUrl"].startswith("http")
        return _S["ready"]

    def ensure_ready(self):
        if _S["ready"] and _S["pgUrl"]:
            return True
        return self.bootstrap()

    def ensure_token(self):
        if _S["token"]:
            return True
        if not (_S["user"] and _S["pwd"] and _S["markcode"]):
            acc = "".join(random.choice("0123456789") for _ in range(9))
            _S["user"] = _S["pwd"] = _S["markcode"] = acc
        ip = new_str(http(_S["yryUrl"] + "/ip.json")).strip()
        if ip.startswith("{"):
            ip = (_json(ip) or {}).get("ip", "")
        ts = str(int(time.time()))
        form = self.signed_form
        if ip and re.match(r"^[0-9a-fA-F.:]+$", ip):
            http("http://%s/api.php?app=10000&act=user_reg" % ip, "POST",
                 form("user=%s&password=%s&markcode=%s&t=%s&name=xiaomi&phone=xiaomi"
                      % (_S["user"], _S["pwd"], _S["markcode"], ts)))
        resp = http(_S["yryUrl"] + "/api.php?app=10000&act=user_logon", "POST",
                    form("account=%s&password=%s&markcode=%s&t=%s"
                         % (_S["user"], _S["pwd"], _S["markcode"], ts)))
        msg = new_str((_json(resp) or {}).get("msg"))
        info = _json(rc4_utf8(msg, _S["yryKey"])) or {}
        _S["token"] = new_str(info.get("token"))
        return bool(_S["token"])

    @staticmethod
    def signed_form(data):
        d = rc4_hex(data, _S["yryKey"])
        return {"data": d, "sign": md5(d + "&" + _S["pgKey"])}

    def motion(self):
        """登录并读取 Clientmode（对应 jar 的 motion）"""
        if not self.ensure_token():
            return False
        ts = str(int(time.time()))
        resp = http(_S["yryUrl"] + "/api.php?app=10000&act=motion", "POST",
                    self.signed_form("token=%s&t=%s" % (_S["token"], ts)))
        msg = new_str((_json(resp) or {}).get("msg"))
        info = _json(rc4_utf8(msg, _S["yryKey"])) or {}
        try:
            cm = int(info.get("Clientmode"))
            _S["clientMode"] = cm if cm > 0 else 1
        except Exception:
            _S["clientMode"] = 1
        return True

    # -------------------------------------------------------------- 列表
    def parse_items(self, arr):
        out = []
        if not isinstance(arr, list):
            return out
        for it in arr:
            if not isinstance(it, dict):
                continue
            title = str(it.get("tjinfo") or "")
            if not title:
                title = str(it.get("title") or "")
            url = str(it.get("tjurl") or "")
            if not url:
                url = str(it.get("nextlink") or "")
            if not url:
                vid = str(it.get("id") or "")
                if vid:
                    url = "?ac=detail&ids=" + vid
            name = (title or "").strip()
            if not name or not url:
                continue
            pub = str(it.get("pubtime") or "")
            out.append({
                "vod_id": url,
                "vod_name": name,
                "vod_pic": str(it.get("tjpicurl") or it.get("pic") or ""),
                "vod_remarks": str(it.get("state") or ""),
                "vod_year": pub[:4] if len(pub) >= 4 else "",
            })
        return out

    def homeContent(self, filter):
        cls = []
        if self.ensure_ready():
            for it in self.api_array("Category"):
                if not isinstance(it, dict):
                    continue
                if str(it.get("type_status")) not in ("1", "True", "true"):
                    continue
                tid = str(it.get("type_en") or "")
                name = str(it.get("type_name") or "")
                if tid and name:
                    cls.append({"type_id": tid, "type_name": name})
        return {"class": cls, "list": self.home_list()}

    def home_list(self):
        if not self.ensure_ready():
            return []
        try:
            obj = self.api("top")
            data = obj.get("data") if isinstance(obj, dict) else obj
            return self.parse_items(data)
        except Exception:
            return []

    def homeVideoContent(self):
        return {"list": self.home_list()}

    def categoryContent(self, tid, pg, filter, extend):
        page = self.page_no(pg)
        res = {"list": [], "page": page, "pagecount": page, "limit": PAGE_SIZE, "total": 0}
        if not self.ensure_ready():
            return res
        if tid in ("", None, "home"):
            res["list"] = self.home_list()
            res["pagecount"] = 1
            return res
        obj = self.api("vod/?ac=list&class=%s&page=%d" % (enc(tid), page))
        if not isinstance(obj, dict):
            return res
        res["list"] = self.parse_items(obj.get("data"))
        res["total"] = self._int(obj.get("videonum"))
        total = self._int(obj.get("totalpage"))
        res["pagecount"] = total if total > 0 else page
        return res

    def searchContent(self, key, quick, pg="1"):
        page = self.page_no(pg)
        res = {"list": [], "page": page, "pagecount": page, "limit": PAGE_SIZE, "total": 0}
        if not self.ensure_ready():
            return res
        obj = self.api("So/?ac=list&zm=%s&page=%d" % (enc(key), page))
        if not isinstance(obj, dict):
            return res
        lst = self.parse_items(obj.get("data"))
        res["list"] = lst
        res["total"] = self._int(obj.get("videonum"))
        total = self._int(obj.get("totalpage"))
        if total > 0:
            res["pagecount"] = total
        elif len(lst) >= 10:
            res["pagecount"] = page + 1
        return res

    @staticmethod
    def page_no(pg):
        try:
            p = int(str(pg).split("#")[0])
        except Exception:
            p = 1
        return p if p > 0 else 1

    @staticmethod
    def _int(v):
        try:
            return int(float(str(v)))
        except Exception:
            return 0

    @staticmethod
    def extract_ids(s):
        ids = []
        if not s:
            return ids
        m = re.search(r"ids=([\d,]+)", s)
        if m:
            for x in m.group(1).split(","):
                if x.isdigit():
                    ids.append(x)
            return ids
        x = s
        if "?" in x:
            x = x.split("?", 1)[1]
        if "/" in x:
            x = x.split("/", 1)[0]
        if x.isdigit():
            ids.append(x)
        return ids

    # -------------------------------------------------------------- 详情
    def detailContent(self, ids):
        res = {"list": []}
        if not ids or not self.ensure_ready():
            return res
        first = str(ids[0])
        main = self.extract_ids(first)
        if not main:
            return res
        if len(main) == 1:
            obj, _ = self.detail_one(main[0])
            if obj:
                try:
                    more = self.searchContent(obj.get("vod_name") or "", False)
                    for it in more.get("list", []):
                        if (it.get("vod_name") or "").strip() != (obj.get("vod_name") or "").strip():
                            continue
                        for _id in self.extract_ids(it.get("vod_id") or ""):
                            if _id not in main:
                                main.append(_id)
                except Exception:
                    pass
        base = None
        lines = []
        seen = set()
        for vid in main:
            obj, li = self.detail_one(vid)
            if not obj:
                continue
            if base is None:
                base = dict(obj)
                base["vod_id"] = main[0]
            for pair in li:
                frm = pair[0] or ""
                if frm in seen:
                    continue
                seen.add(frm)
                lines.append(pair)
        if base is None or not lines:
            return res
        lines.sort(key=lambda x: 1 if is4k(x[0]) else 0, reverse=not _S["line4kLast"])
        base["vod_play_from"] = "$$$".join([x[0] for x in lines])
        base["vod_play_url"] = "$$$".join([x[1] for x in lines])
        res["list"] = [base]
        return res

    def detail_one(self, vid):
        obj = self.api("vod/?ac=detail&ids=%s" % vid)
        if not isinstance(obj, dict) or not obj.get("title"):
            return None, []
        shows = {}
        try:
            arr = json.loads(rc4_utf8(obj.get("player"), _S["pgKey"]))
            if isinstance(arr, list):
                for it in arr:
                    if not isinstance(it, dict):
                        continue
                    f = str(it.get("from") or "")
                    s = str(it.get("show") or "")
                    if f and s and f != s:
                        shows[f] = s
        except Exception:
            pass
        lines = []
        title = str(obj.get("title") or "")
        vl = obj.get("videolist")
        if isinstance(vl, dict):
            for src, eps in vl.items():
                if not isinstance(eps, list) or not eps:
                    continue
                plays = []
                for ep in eps:
                    if not isinstance(ep, dict):
                        continue
                    ep_name = str(ep.get("title") or "")
                    ep_name = ep_name.split("$")[0].split("#")[0]
                    ep_url = str(ep.get("url") or "")
                    if not ep_name or not ep_url:
                        continue
                    tag = enc(title + "-" + ep_name).replace("%20", "+")
                    plays.append("%s$%s@%s" % (ep_name, tag, ep_url))
                if not plays:
                    continue
                name = shows.get(src) or src
                lines.append([name, "#".join(plays)])
        vod = {
            "vod_name": title,
            "vod_pic": str(obj.get("img_url") or obj.get("pic") or ""),
            "vod_remarks": str(obj.get("trunk") or ""),
            "vod_area": flat(obj.get("area")),
            "vod_actor": flat(obj.get("actor")),
            "vod_director": flat(obj.get("director")),
            "vod_content": str(obj.get("intro") or ""),
            "vod_year": str(obj.get("pubtime") or "")[:4],
        }
        return vod, lines

    # -------------------------------------------------------------- 播放
    def playerContent(self, flag, pid, vipFlags):
        out = {"parse": 0, "url": new_str(pid or ""), "header": {}}
        if not pid or not self.ensure_ready():
            return out
        s = str(pid)
        idx = s.find("@")
        title = s[:idx] if idx > -1 else ""
        url = s[idx + 1:] if idx > -1 else s
        if is_direct_media(url):
            return {"parse": 0, "url": url, "header": {}}
        if not self.motion():
            return {"parse": 0, "url": url, "header": {}}
        series = urllib.parse.unquote(title) if title else ""
        params = "&account=%s&password=%s&series=%s&edition=1.0" % (
            enc(_S["user"]), enc(_S["pwd"]), enc(series))
        cli = _S["client"]
        if cli and cli.startswith("http"):
            for i in (1, 2, 3):
                ep = cli + ("/?url=" if i == 1 else "/%d/?url=" % i) + url
                if _S["clientMode"] == 1:
                    resp = http(ep, "POST", {"app": "10000", "key": rc4_hex(params, _S["yryKey"])})
                else:
                    resp = http(ep + "&app=10000" + params, "POST", None)
                obj = self.decrypt_object(resp)
                if isinstance(obj, dict):
                    try:
                        mc = self._int(obj.get("maxClient"))
                        if mc > 0:
                            _S["maxClient"] = mc
                    except Exception:
                        pass
                    u = new_str(obj.get("url"))
                    if u and u.startswith("http"):
                        ua = new_str(obj.get("UserAgent")) or "Mozilla/5.0"
                        return {"parse": 0, "url": u, "header": {"User-Agent": ua}}
        try:
            real = rc4_utf8(url, _S["pgKey"])
            if real and re.search(r"(?s).*(?:www\.iqiyi|v\.qq|v\.youku|www\.mgtv|www\.bilibili)\.com.*", real):
                return {"parse": 1, "url": real, "header": {}}
        except Exception:
            pass
        return {"parse": 1, "url": s, "header": {}}

    def destroy(self):
        pass
