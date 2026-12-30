# -*- coding: utf-8 -*-
# 猎手电影 Mhdy —— TVBox / OK影视 Python 单文件蜘蛛
# 还原 csp_Mhdy：RSA(PKCS#1) 分块加密参数包 + HmacMD5 签名，GET ?pack=&signature=
import json, time, base64, random, hashlib, hmac, urllib.parse, ssl

try:
    import requests
    _HAS_REQ = True
except Exception:
    _HAS_REQ = False
    import urllib.request

DEFAULT_HOST = "https://i7rgbd.xycbu.cn/api"
DEFAULT_UA = "Dalvik/2.1.0 (Linux; U; Android 10; MI 8 Build/QKQ1.190828.002)"
DEFAULT_HMAC = "635a580fcb5dc6e60caa39c31a7bde48"
DEFAULT_DEVICE = "b61496625d19401f2d235e006bc26eab"
DEFAULT_SDK = "3.1.2.4"
DEFAULT_RSA = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA02F/kPg5A2NX4qZ5JSns+bjhVMCC6JbTiTKpbgNgiXU+Kkorg6Dj7"
    "6gS68gB8llhbUKCXjIdygnHPrxVHWfzmzisq9P9awmXBkCk74Skglx2LKHa/mNz9ivg6YzQ5pQFUEWS0DfomGBXVtqvBlOXMCR"
    "xp69oWaMsnfjnBV+0J7vHbXzUIkqBLdXSNfM9Ag5qdRDrJC3CqB65EJ3ARWVzZTTcXSdMW9i3qzEZPawPNPe5yPYbMZIoXLcrqvE"
    "ZnRK1oak67/ihf7iwPJqdc+68ZYEmmdqwunOvRdjq89fQMVelmqcRD9RYe08v+xDxG9Co9z7hcXGTsUquMxkh29uNawIDAQAB"
)

# 默认公钥的模数（2048 位）
_N = int(
    "d3617f90f839036357e2a6792529ecf9b8e154c082e896d38932a96e036089753e2a4a2b83a0e3efa812ebc801f259616d42825e321d"
    "ca09c73ebc551d67f39b38acabd3fd6b09970640a4ef84a4825c762ca1dafe6373f62be0e98cd0e69405504592d037e898605756daaf"
    "065397302471a7af6859a32c9df8e7055fb427bbc76d7cd4224a812dd5d235f33d020e6a7510eb242dc2a81eb9109dc04565736534"
    "dc5d274c5bd8b7ab31193dac0f34f7b9c8f61b3192285cb72baaf1199d12b5a1a93aeff8a17fb8b03c9a9d73eebc65812699dab0ba"
    "73af45d8eaf3d7d03157a59aa7110fd4587b4f2ffb10f11bd0a8f73ee1717193b14aae331921dbdb8d6b", 16)
_E = 65537


# ---------------------------------------------------------------- DER 解析（ext 自定义公钥时用）
def _der_rsa_pubkey(der):
    """从 X.509 SubjectPublicKeyInfo 的 DER 中取出 (n, e)"""
    try:
        i = 0

        def read_len(buf, i):
            l = buf[i]
            i += 1
            if l & 0x80:
                n = l & 0x7F
                l = int.from_bytes(buf[i:i + n], "big")
                i += n
            return l, i

        # SEQUENCE
        assert der[0] == 0x30
        ln, i = read_len(der, 1)
        # skip AlgorithmIdentifier
        assert der[i] == 0x30
        aln, i = read_len(der, i + 1)
        i += aln
        # BIT STRING
        assert der[i] == 0x03
        bln, i = read_len(der, i + 1)
        i += 1  # unused bits
        inner = der[i:i + bln]
        # RSAPublicKey SEQUENCE { INTEGER n, INTEGER e }
        assert inner[0] == 0x30
        sln, j = read_len(inner, 1)
        assert inner[j] == 0x02
        nln, j = read_len(inner, j + 1)
        n = int.from_bytes(inner[j:j + nln], "big")
        j += nln
        assert inner[j] == 0x02
        eln, j = read_len(inner, j + 1)
        e = int.from_bytes(inner[j:j + eln], "big")
        return n, e
    except Exception:
        return None, None


def _rsa_encrypt(raw, n=_N, e=_E):
    """RSA/ECB/PKCS1Padding，按 245 字节分块加密后拼接（与原实现一致）"""
    k = (n.bit_length() + 7) // 8
    out = b""
    for i in range(0, len(raw), 245):
        chunk = raw[i:i + 245]
        ps = bytearray()
        while len(ps) < k - 3 - len(chunk):
            ps.append(random.randint(1, 255))
        em = b"\x00\x02" + bytes(ps) + b"\x00" + chunk
        c = pow(int.from_bytes(em, "big"), e, n)
        out += c.to_bytes(k, "big")
    return out


def _b64(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _unb64(s):
    s = (s or "").strip()
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s)
    except Exception:
        try:
            return base64.b64decode(s)
        except Exception:
            return b""


# ---------------------------------------------------------------- 主体
class MhdyAPI(object):
    def __init__(self, host=None):
        self.host = (host or DEFAULT_HOST).rstrip("/")
        self.device = DEFAULT_DEVICE
        self.sdk = DEFAULT_SDK
        self.ua = DEFAULT_UA
        self.hmac_key = DEFAULT_HMAC.encode("utf-8")
        self.n, self.e = _N, _E
        self.session = None
        if _HAS_REQ:
            self.session = requests.Session()
            self.session.verify = False
            try:
                import urllib3
                urllib3.disable_warnings()
            except Exception:
                pass

    def set_rsa(self, b64key):
        if not b64key:
            return
        der = base64.b64decode(b64key + "=" * (-len(b64key) % 4))
        n, e = _der_rsa_pubkey(der)
        if n and e:
            self.n, self.e = n, e

    def _base_params(self):
        return {
            "device_id": self.device,
            "brand": "Xiaomi",
            "model": "MI 8",
            "system_version": 29,
            "sdk_version": self.sdk,
        }

    def _sign(self, params):
        data = dict(params)
        data["timestamp"] = int(time.time())
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        pack = _b64(_rsa_encrypt(raw, self.n, self.e))
        sig = hmac.new(self.hmac_key, pack.encode("ascii"), hashlib.md5).hexdigest()
        return "pack=" + urllib.parse.quote(pack, safe="") + "&signature=" + sig

    def get(self, path, params=None):
        q = self._base_params()
        if params:
            q.update(params)
        url = self.host + path + "?" + self._sign(q)
        headers = {"User-Agent": self.ua, "Accept": "application/prs.55App.v2+json"}
        for _ in range(3):
            try:
                if _HAS_REQ:
                    r = self.session.get(url, headers=headers, timeout=25, verify=False)
                    text = r.text
                else:
                    req = urllib.request.Request(url, headers=headers)
                    text = urllib.request.urlopen(req, timeout=25,
                                                  context=ssl._create_unverified_context()).read().decode("utf-8", "ignore")
                return json.loads(text)
            except Exception as e:
                last = e
                time.sleep(0.4)
        print("Mhdy request", path, "err:", last)
        return None


# ---------------------------------------------------------------- 静态筛选项（与原包一致）
YEAR = ["2026", "2025", "2024", "2023", "2022", "2021", "2020", "10年代", "00年代", "90年代", "80年代", "更早"]
CLS_MOVIE = ["Netflix", "剧情", "科幻", "动作", "喜剧", "爱情", "冒险", "儿童", "歌舞", "音乐", "奇幻", "动画", "恐怖",
             "惊悚", "战争", "传记", "纪录", "犯罪", "悬疑", "西部", "灾难", "古装", "武侠", "家庭", "短片", "校园",
             "文艺", "运动", "青春", "同性", "励志", "历史"]
CLS_TV = ["Netflix", "欧美", "短剧", "古装", "武侠", "励志", "家庭", "剧情", "喜剧", "战争", "科幻", "惊悚", "恐怖",
          "悬疑", "犯罪", "动作", "冒险", "历史", "同性"]
CLS_SHOW = ["Netflix", "脱口秀", "真人秀", "选秀", "八卦", "访谈", "情感", "生活", "晚会", "搞笑", "音乐", "时尚",
            "游戏", "少儿", "体育", "纪实", "科教", "曲艺", "歌舞", "财经", "汽车", "播报"]
CLS_ANIME = ["Netflix", "欧美", "国产", "热血", "科幻", "美少女", "魔幻", "经典", "励志", "少儿", "冒险", "搞笑",
             "推理", "恋爱", "治愈", "幻想", "校园", "动物", "机战", "亲子", "儿歌", "运动", "悬疑", "怪物", "战争",
             "益智", "青春", "童话", "竞技", "动作", "社会", "友情"]
CLS_SHORT = ["古代", "现代", "穿越", "玄幻", "霸总", "英雄救美", "未婚妻", "师姐", "绝美", "逆袭", "美女", "爱情",
             "甜宠", "虐恋", "爽剧", "搞笑", "情感", "动漫", "萌宝", "都市", "言情", "重生", "乡村", "神医", "幻想",
             "反转", "复仇", "修仙", "古装", "男频"]
CLS_FULI = ["动漫", "剧情", "科幻", "情色", "动作", "喜剧", "爱情", "冒险", "奇幻", "动画", "恐怖", "惊悚", "战争",
            "伦理", "纪录", "犯罪", "悬疑", "同性", "灾难", "家庭", "短片", "校园", "青春"]

AREA_MOVIE = ["大陆", "香港", "台湾", "美国", "日本", "韩国", "英国", "法国", "德国", "印度", "泰国", "丹麦", "瑞典",
              "巴西", "加拿大", "俄罗斯", "意大利", "比利时", "爱尔兰", "西班牙", "澳大利亚", "其它"]
AREA_TV = ["大陆", "香港", "韩国", "美国", "日本", "法国", "英国", "德国", "台湾", "泰国", "印度", "其他"]
AREA_SHOW = ["大陆", "韩国", "香港", "台湾", "美国", "其它"]
AREA_ANIME = ["大陆", "日本", "美国", "法国", "英国", "韩国", "其它"]
AREA_FULI = ["大陆", "香港", "台湾", "美国", "日本", "韩国", "英国", "法国", "德国", "印度", "泰国", "丹麦", "瑞典",
             "巴西", "加拿大", "俄罗斯", "意大利", "比利时", "爱尔兰", "西班牙", "澳大利亚", "菲律宾", "其它"]

TABS = [("1", "电影", CLS_MOVIE, AREA_MOVIE), ("2", "剧集", CLS_TV, AREA_TV),
        ("3", "综艺", CLS_SHOW, AREA_SHOW), ("4", "动漫", CLS_ANIME, AREA_ANIME),
        ("36", "短剧", CLS_SHORT, AREA_TV), ("26", "福利", CLS_FULI, AREA_FULI)]

SORTS = [{"n": "综合", "v": "by_default"}, {"n": "最新", "v": "by_time"},
         {"n": "最热", "v": "by_hits"}, {"n": "评分", "v": "by_score"}]


def _opts(arr, all_label="全部"):
    out = [{"n": all_label, "v": ""}]
    for x in arr:
        out.append({"n": x, "v": x})
    return out


def _s(d, *keys):
    for k in keys:
        v = d.get(k) if isinstance(d, dict) else None
        if isinstance(v, (str, int, float)) and str(v).strip():
            return str(v)
    return ""


def _vod(item):
    remark = _s(item, "dynamic", "label")
    return {
        "vod_id": _s(item, "id"),
        "vod_name": _s(item, "name", "title"),
        "vod_pic": _s(item, "cover", "image"),
        "vod_year": _s(item, "year"),
        "vod_remarks": remark,
        "type_name": _s(item, "type_name"),
        "vod_content": _s(item, "blurb", "content"),
    }


# ---------------------------------------------------------------- 壳适配
try:
    from base.spider import Spider as _BaseSpider
except Exception:
    class _BaseSpider(object):
        pass


class Spider(_BaseSpider):
    def __init__(self):
        self.api = MhdyAPI()

    def getName(self):
        return "猎手电影"

    def init(self, extend=""):
        ext = (extend or "").strip()
        host, rsa, hk, dev, sdk, ua = None, None, None, None, None, None
        if ext:
            obj = None
            if ext.startswith("{"):
                try:
                    obj = json.loads(ext)
                except Exception:
                    obj = None
            else:
                try:
                    txt = _unb64(ext).decode("utf-8", "ignore").strip()
                    if txt.startswith("{"):
                        obj = json.loads(txt)
                except Exception:
                    obj = None
            if isinstance(obj, dict):
                host = (obj.get("url") or "").strip() or None
                rsa = (obj.get("rsa") or "").strip() or None
                hk = (obj.get("hmac") or "").strip() or None
                dev = (obj.get("device_id") or "").strip() or None
                sdk = (obj.get("sdk_version") or "").strip() or None
                ua = (obj.get("ua") or "").strip() or None
            elif ext.startswith("http"):
                host = ext
        self.api = MhdyAPI(host.rstrip("/") if host else None)
        if rsa:
            try:
                self.api.set_rsa(rsa)
            except Exception:
                pass
        if hk:
            self.api.hmac_key = hk.encode("utf-8")
        if dev:
            self.api.device = dev
        if sdk:
            self.api.sdk = sdk
        if ua:
            self.api.ua = ua
        return None

    # ---- 首页 ----
    def homeContent(self, filter=False):
        cls, flts = [], {}
        for tid, name, clsv, areav in TABS:
            cls.append({"type_id": tid, "type_name": name})
            flts[tid] = [
                {"key": "class", "name": "类型", "value": _opts(clsv)},
                {"key": "area", "name": "地区", "value": _opts(areav)},
                {"key": "year", "name": "年份", "value": _opts(YEAR)},
                {"key": "sort", "name": "排序", "value": SORTS},
            ]
        lst = []
        obj = self.api.get("/v1/movie/index_recommend")
        arr = (obj or {}).get("data") or []
        if isinstance(arr, list):
            for block in arr:
                if not isinstance(block, dict) or block.get("layout") != "base":
                    continue
                for it in (block.get("list") or []):
                    if isinstance(it, dict) and _s(it, "id"):
                        lst.append(_vod(it))
        return {"class": cls, "filters": flts, "list": lst}

    def homeVideoContent(self):
        try:
            return {"list": self.homeContent(False).get("list") or []}
        except Exception:
            return {"list": []}

    # ---- 分类 ----
    def categoryContent(self, tid, pg, filter=False, extend=None):
        try:
            page = max(1, int(str(pg).strip()))
        except Exception:
            page = 1
        tid = (str(tid).strip() or "1")
        ext = extend if isinstance(extend, dict) else {}

        def pick(k, d):
            v = (ext.get(k) or "").strip()
            return d if (not v or v == "全部") else v

        params = {
            "type_id": tid,
            "sort": pick("sort", "by_default"),
            "class": pick("class", ""),
            "area": pick("area", ""),
            "year": pick("year", ""),
            "page": page,
            "pageSize": 30,
        }
        obj = self.api.get("/v1/movie/screen/list", params) or {}
        data = obj.get("data") or {}
        lst = [_vod(x) for x in (data.get("list") or []) if isinstance(x, dict)]
        total = int(data.get("total") or 0)
        pages = max(page, (total + 29) // 30) if total > 0 else page
        return {"page": page, "pagecount": pages, "limit": 30, "total": total or len(lst), "list": lst}

    # ---- 详情 ----
    def _addr_list(self, vid, code):
        obj = self.api.get("/v1/movie_addr/list", {"movie_id": vid, "from_code": code}) or {}
        arr = obj.get("data")
        return arr if isinstance(arr, list) else []

    def _flag(self, code, ep):
        d = {
            "c": code,
            "e": ep.get("episode_id") or "",
            "u": ep.get("play_url") or "",
        }
        ua = ep.get("user_agent") or ""
        if ua:
            d["a"] = ua
        hs = ep.get("headers")
        if isinstance(hs, list) and hs:
            d["h"] = hs
        return _b64(json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def detailContent(self, ids):
        vid = ids[0].strip() if isinstance(ids, (list, tuple)) and ids else str(ids).strip()
        obj = self.api.get("/v1/movie/detail", {"id": vid})
        data = (obj or {}).get("data")
        if not isinstance(data, dict) or not data:
            return {"list": []}
        froms, urls, used = [], [], []
        for pf in (data.get("play_from") or []):
            if not isinstance(pf, dict):
                continue
            items = pf.get("list") if isinstance(pf.get("list"), list) else []
            total = int(pf.get("total") or 0)
            if not items and total <= 0:
                continue
            code = pf.get("code") or ""
            if not items:
                items = self._addr_list(vid, code)
            if not items:
                continue
            name = _s(pf, "name") or code or ("线路%d" % (len(froms) + 1))
            base = name
            k = 2
            while name in used:
                name = "%s%d" % (base, k)
                k += 1
            used.append(name)
            eps = []
            for i, ep in enumerate(items):
                if not isinstance(ep, dict):
                    continue
                nm = _s(ep, "episode_name") or ("第%d集" % (i + 1))
                flag = self._flag(code, ep)
                if not flag:
                    continue
                eps.append("%s$%s" % (nm.replace("$", " "), flag))
            if eps:
                froms.append(name)
                urls.append("#".join(eps))
        members = []
        for m in (data.get("members") or []):
            if isinstance(m, dict) and _s(m, "name"):
                members.append(_s(m, "name"))
        vod = {
            "vod_id": vid,
            "vod_name": _s(data, "name"),
            "vod_pic": _s(data, "cover"),
            "vod_year": _s(data, "year"),
            "vod_area": _s(data, "area"),
            "type_name": _s(data, "type_name"),
            "vod_remarks": _s(data, "dynamic"),
            "vod_actor": ",".join(members),
            "vod_content": _s(data, "content"),
            "vod_play_from": "$$$".join(froms),
            "vod_play_url": "$$$".join(urls),
        }
        return {"list": [vod]}

    # ---- 播放 ----
    def playerContent(self, flag, pid, vipFlags=None):
        info = {}
        try:
            info = json.loads(_unb64(pid or "").decode("utf-8", "ignore"))
        except Exception:
            info = {}
        if not isinstance(info, dict) or not info:
            return {"parse": 0, "playUrl": "", "url": "", "header": "", "msg": "播放参数异常"}
        code = _s(info, "c")
        eid = info.get("e")
        play_url = _s(info, "u")
        ua = _s(info, "a")
        headers = {}
        for h in (info.get("h") or []):
            if not isinstance(h, dict):
                continue
            k = _s(h, "name", "key")
            v = _s(h, "value", "val")
            if k and v:
                headers[k] = v
        headers["User-Agent"] = ua or "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

        if play_url and not play_url.startswith("parse_"):
            return {"parse": 0, "playUrl": "", "url": play_url, "header": headers}

        params = {"from_code": code, "episode_id": eid, "play_url": play_url, "type": "play"}
        obj = self.api.get("/v1/movie_addr/parse_url", params) or {}
        data = obj.get("data") if isinstance(obj, dict) else None
        if not isinstance(data, dict):
            return {"parse": 0, "playUrl": "", "url": "", "header": headers, "msg": _s(obj, "msg") or "解析失败"}
        url = _s(data, "play_url") or _s(data, "url")
        if not url:
            return {"parse": 0, "playUrl": "", "url": "", "header": headers, "msg": "解析失败"}
        if _s(data, "user_agent"):
            headers["User-Agent"] = _s(data, "user_agent")
        return {"parse": 0, "playUrl": "", "url": url, "header": headers}

    # ---- 搜索 ----
    def searchContent(self, key, quick=False, pg="1"):
        if not key:
            return {"list": []}
        try:
            page = max(1, int(str(pg).strip()))
        except Exception:
            page = 1
        obj = self.api.get("/v1/movie/search", {"keyword": key, "page": page}) or {}
        data = obj.get("data")
        arr = None
        if isinstance(data, list):
            arr = data
        elif isinstance(data, dict):
            arr = data.get("list") or []
        lst = [_vod(x) for x in (arr or []) if isinstance(x, dict) and _s(x, "id")]
        return {"page": page, "pagecount": page + 1 if len(lst) >= 30 else page,
                "limit": 30, "total": len(lst), "list": lst}

    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def localProxy(self, params):
        return None


# ---- 兼容模块函数方式加载 ----
_inst = Spider()


def init(extend=""):
    return _inst.init(extend)


def homeContent(filter=False):
    return _inst.homeContent(filter)


def homeVideoContent():
    return _inst.homeVideoContent()


def categoryContent(tid, pg, filter=False, extend=None):
    return _inst.categoryContent(tid, pg, filter, extend)


def detailContent(ids):
    return _inst.detailContent(ids)


def searchContent(key, quick=False, pg="1"):
    return _inst.searchContent(key, quick, pg)


def playerContent(flag, id, vipFlags=None):
    return _inst.playerContent(flag, id, vipFlags)
