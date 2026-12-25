# coding=utf-8
# OK影视 / FongMi / TVBox —— Emby 直连 Python 蜘蛛
# 由 tt.jar 中的 com.github.catvod.spider.Emby（"小苹果┃Emby4K"）反编译提取后重写为纯 Python 实现
#
# 用法：把本文件放进配置同目录的 py 文件夹，接口处写
#   "api": "./py/emby.py",
#   "ext": "http://你的Emby服务器:8096|你的API密钥|用户ID"
#
# ext 支持三种写法：
# 1) JSON：{"host":"http://ip:8096","token":"Emby API 密钥 或 登录返回的 AccessToken","user":"用户ID"}
# 2) JSON + 账号密码：{"host":"http://ip:8096","username":"账号","password":"密码"}  # 自动登录换 token
# 3) 纯文本：host|token|user  或  host,token,user  （token/user 可省略）
#    只写 host 时：若填了账号密码会用 "host|账号|密码" 走登录，否则尝试匿名读取 /Users/Me

import json
import re
import ssl
import time
import urllib.parse
import urllib.request

try:
    from base.spider import Spider as BaseSpider
except Exception:  # 非 TVBox 环境（本地调试）时的兜底
    class BaseSpider(object):
        def __init__(self, *args, **kwargs):
            pass

TIMEOUT = 25
PAGE_SIZE = 30
SEARCH_SIZE = 50

UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')

# 原 jar 内置的默认服务器 / 令牌 / 用户（不填 ext 时沿用）
DEF_HOST = 'https://link01.okemby.org:8443'
DEF_TOKEN = '305755a70cda4c1abc6b10fae4b0810c'
DEF_USER = '0cf258acffe14ff69c85a3181ce0dc32'

# 首页不显示的媒体库（Emby 里的"播放列表""相机"）
SKIP_VIEWS = ('播放列表', '相机')

ITEM_FIELDS = ('BasicSyncInfo%2CCanDelete%2CContainer%2CPrimaryImageAspectRatio%2C'
               'ProductionYear%2CCommunityRating%2CStatus%2CCriticRating%2CEndDate%2CPath')

DEVICE_ID = 'ea27caf7-9a51-4209-b1a5-374bf30c2ffd'
CLIENT_VERSION = '4.9.0.31'

PLAYBACK_BODY = ('{"DeviceProfile":{"DirectPlayProfiles":[{"Container":"mp4,m4v,mkv,hls,webm",'
                 '"Type":"Video"}],"TranscodingProfiles":[{"Container":"ts","Type":"Video",'
                 '"Protocol":"hls"}]}}')


def _enc(txt):
    """等价于原 jar 里的 HC.enc：URL 编码"""
    if txt is None:
        return ''
    return urllib.parse.quote(str(txt), safe='')


def _num(val, default=0):
    try:
        return int(float(str(val).strip()))
    except Exception:
        return default


def _fnum(val, default=0.0):
    try:
        return float(str(val).strip())
    except Exception:
        return default


def _txt(val):
    return '' if val is None else str(val)


class Spider(BaseSpider):

    # ------------------------------------------------------------------ 基础
    def __init__(self):
        try:
            super(Spider, self).__init__()
        except Exception:
            pass
        self.host = DEF_HOST
        self.token = DEF_TOKEN
        self.user = DEF_USER
        self.ext = ''
        self.cache = {}
        self._ctx = ssl._create_unverified_context() if hasattr(ssl, '_create_unverified_context') else None

    def getName(self):
        return '小苹果┃Emby4K'

    def isVideoFormat(self, url):
        return bool(url) and re.search(r'(?i).*\.(m3u8|mp4|mkv|flv|ts)(\?.*)?$', url) is not None

    def manualVideoCheck(self):
        return False

    def destroy(self):
        self.cache = {}

    def init(self, extend=''):
        try:
            super(Spider, self).init(extend)
        except Exception:
            pass
        self.ext = extend if isinstance(extend, str) else (json.dumps(extend) if extend else '')
        cfg = self._parse_ext(self.ext)

        host = _txt(cfg.get('host')).strip()
        token = _txt(cfg.get('token') or cfg.get('api_key') or cfg.get('apikey')).strip()
        user = _txt(cfg.get('user') or cfg.get('userid') or cfg.get('user_id')).strip()
        name = _txt(cfg.get('username') or cfg.get('account')).strip()
        pwd = _txt(cfg.get('password') or cfg.get('pass')).strip()

        if host:
            self.host = self._trim(host)
        if token:
            self.token = token
        if user:
            self.user = user
        if not token:
            if name and pwd:
                self._login(name, pwd)
            elif self._trim(self.host) == self._trim(DEF_HOST):
                self.token = DEF_TOKEN
                self.user = DEF_USER
        if self.token and not self.user:
            self._resolve_user()
        self.host = self._trim(self.host)
        return None

    def _parse_ext(self, ext):
        cfg = {}
        text = _txt(ext).strip().lstrip('\ufeff')
        if not text:
            return cfg
        if text.startswith('{'):
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
        # 纯文本：host|token|user  /  host,token,user  /  换行分隔
        parts = [p.strip() for p in re.split(r'[|,\n\r]+', text) if p.strip()]
        if parts:
            if not re.match(r'(?i)^https?://', parts[0]) and '://' not in parts[0]:
                parts.insert(0, 'http://' + parts[0])
            cfg['host'] = parts[0]
            if len(parts) > 1:
                # 32 位十六进制视为 token，否则视为账号
                if re.match(r'^[0-9a-fA-F]{32}$', parts[1]):
                    cfg['token'] = parts[1]
                else:
                    cfg['username'] = parts[1]
            if len(parts) > 2:
                if cfg.get('username') and not cfg.get('token'):
                    cfg['password'] = parts[2]
                else:
                    cfg['user'] = parts[2]
        return cfg

    @staticmethod
    def _trim(url):
        url = _txt(url).strip()
        while url.endswith('/'):
            url = url[:-1]
        return url

    # ------------------------------------------------------------------ HTTP
    def _headers(self):
        return {
            'User-Agent': UA,
            'Referer': self.host + '/',
            'Accept-Language': 'zh-CN,zh;q=0.9',
        }

    def _request(self, url, data=None, headers=None, timeout=TIMEOUT):
        hdr = self._headers()
        if headers:
            hdr.update(headers)
        try:
            req = urllib.request.Request(url, data=data, headers=hdr)
            kwargs = {'timeout': timeout}
            if url.lower().startswith('https') and self._ctx is not None:
                kwargs['context'] = self._ctx
            resp = urllib.request.urlopen(req, **kwargs)
            body = resp.read()
            if isinstance(body, bytes):
                body = body.decode('utf-8', 'ignore')
            return body
        except Exception:
            return None

    def _cache_get(self, key):
        item = self.cache.get(key)
        if not item:
            return None
        exp, val = item
        if exp <= time.time():
            self.cache.pop(key, None)
            return None
        return val

    def _cache_set(self, key, val, ttl):
        if len(self.cache) > 300:
            self.cache.clear()
        self.cache[key] = (time.time() + ttl, val)

    def _get_json(self, url, ttl=600, key=None, headers=None):
        if key:
            hit = self._cache_get(key)
            if isinstance(hit, dict):
                return hit
        body = self._request(url, headers=headers)
        if not body:
            return None
        try:
            obj = json.loads(body)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        if key:
            self._cache_set(key, obj, ttl)
        return obj

    def _post_json(self, url, payload, ttl=0, key=None, headers=None):
        if key:
            hit = self._cache_get(key)
            if isinstance(hit, dict):
                return hit
        hdr = {'Content-Type': 'application/json'}
        if headers:
            hdr.update(headers)
        body = self._request(url, data=payload.encode('utf-8'), headers=hdr)
        if not body:
            return None
        try:
            obj = json.loads(body)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        if key and ttl:
            self._cache_set(key, obj, ttl)
        return obj

    # ------------------------------------------------------------------ 账号
    def _login(self, username, password):
        url = self.host + '/emby/Users/AuthenticateByName'
        auth = ('Emby Client="Emby Web", Device="Android WebView", DeviceId="%s", '
                'Version="%s"' % (DEVICE_ID, CLIENT_VERSION))
        payload = json.dumps({'Username': username, 'Pw': password})
        obj = self._post_json(url, payload, headers={'X-Emby-Authorization': auth})
        if not obj:
            return False
        token = _txt(obj.get('AccessToken'))
        uid = _txt((obj.get('User') or {}).get('Id'))
        if token:
            self.token = token
        if uid:
            self.user = uid
        return bool(self.token and self.user)

    def _resolve_user(self):
        obj = self._get_json(self.host + '/emby/Users/Me?X-Emby-Token=' + _enc(self.token))
        if obj and obj.get('Id'):
            self.user = _txt(obj.get('Id'))
            return True
        obj = self._get_json(self.host + '/emby/Users?X-Emby-Token=' + _enc(self.token))
        if isinstance(obj, list) and obj:
            for it in obj:
                if isinstance(it, dict) and it.get('Id'):
                    self.user = _txt(it.get('Id'))
                    return True
        return False

    # ------------------------------------------------------------------ 接口
    def _token_query(self):
        return '&X-Emby-Token=' + _enc(self.token)

    def views_url(self):
        return (self.host + '/emby/Users/' + _enc(self.user) +
                '/Views?X-Emby-Client=Emby+Web&X-Emby-Device-Name=Android+WebView+Android'
                '&X-Emby-Device-Id=' + DEVICE_ID + '&X-Emby-Client-Version=' + CLIENT_VERSION +
                self._token_query() + '&X-Emby-Language=zh-cn')

    def views(self):
        return self._get_json(self.views_url(), 600, 'views') or {}

    # ------------------------------------------------------------------ 首页
    def homeContent(self, filter):
        view_obj = self.views()
        classes = []
        for it in self._items(view_obj):
            name = _txt(it.get('Name')).strip()
            vid = _txt(it.get('Id')).strip()
            if not vid or not name:
                continue
            if any(s in name for s in SKIP_VIEWS):
                continue
            classes.append({'type_id': vid, 'type_name': name})
        return {'class': classes, 'list': self._extract(view_obj, False)}

    def homeVideoContent(self):
        return {'list': self._extract(self.views(), False)}

    # ------------------------------------------------------------------ 分类
    def categoryContent(self, tid, pg, filter, extend):
        page = max(_num(pg, 1), 1)
        start = (page - 1) * PAGE_SIZE
        url = (self.host + '/emby/Users/' + _enc(self.user) +
               '/Items?SortBy=DateLastContentAdded%2CSortName&SortOrder=Descending'
               '&IncludeItemTypes=Movie%2CSeries&Recursive=true&Fields=' + ITEM_FIELDS +
               '&StartIndex=' + str(start) +
               '&ParentId=' + _enc(tid) +
               '&EnableImageTypes=Primary%2CBackdrop%2CThumb%2CBanner&ImageTypeLimit=1'
               '&Limit=' + str(PAGE_SIZE) + '&EnableUserData=true' + self._token_query())
        obj = self._get_json(url, 240, 'cat:%s:%s' % (_txt(tid), page))
        data = self._extract(obj, False)
        total = _num((obj or {}).get('TotalRecordCount'), 0)
        if total > 0:
            pagecount = int((total + PAGE_SIZE - 1) // PAGE_SIZE)
        else:
            # 有些 Emby 在分类/搜索接口返回 TotalRecordCount=0，用本页是否满页判断是否还有下一页
            pagecount = page + 1 if len(data) >= PAGE_SIZE else page
        if pagecount < page:
            pagecount = page
        return {'list': data, 'page': page, 'pagecount': pagecount,
                'limit': PAGE_SIZE, 'total': total if total > 0 else 999999}

    # ------------------------------------------------------------------ 搜索
    def searchContent(self, key, quick, pg='1'):
        page = max(_num(pg, 1), 1)
        start = (page - 1) * SEARCH_SIZE
        url = (self.host + '/emby/Users/' + _enc(self.user) +
               '/Items?SortBy=SortName&SortOrder=Ascending&Fields=' + ITEM_FIELDS +
               '&StartIndex=' + str(start) +
               '&EnableImageTypes=Primary%2CBackdrop%2CThumb&ImageTypeLimit=1'
               '&Recursive=true&SearchTerm=' + _enc(key) +
               '&GroupProgramsBySeries=true&Limit=' + str(SEARCH_SIZE) + self._token_query())
        obj = self._get_json(url, 120, 'search:%s:%s' % (_txt(key), page))
        data = self._extract(obj, True)
        total = _num((obj or {}).get('TotalRecordCount'), 0)
        if total > 0:
            pagecount = int((total + SEARCH_SIZE - 1) // SEARCH_SIZE)
        else:
            pagecount = page + 1 if len(data) >= SEARCH_SIZE else page
        if pagecount < page:
            pagecount = page
        return {'list': data, 'page': page, 'pagecount': pagecount,
                'limit': SEARCH_SIZE, 'total': total}

    # ------------------------------------------------------------------ 详情
    def detailContent(self, ids):
        vod = {}
        try:
            vid = _txt(ids[0] if isinstance(ids, (list, tuple)) else ids).strip()
            if not vid:
                return {'list': []}
            url = (self.host + '/emby/Users/' + _enc(self.user) + '/Items/' + _enc(vid) +
                   '?X-Emby-Token=' + _enc(self.token))
            obj = self._get_json(url, 600, 'detail:' + vid)
            if not obj:
                return {'list': []}

            name = _txt(obj.get('Name')).strip()
            vtype = _txt(obj.get('Type'))
            is_folder = bool(obj.get('IsFolder'))
            eps = []

            if is_folder and vtype == 'Series':
                seasons = (self._get_json(
                    self.host + '/emby/Shows/' + _enc(vid) + '/Seasons?UserId=' + _enc(self.user) +
                    '&Fields=BasicSyncInfo%2CCanDelete%2CContainer%2CPrimaryImageAspectRatio%2C'
                    'ProductionYear%2CCommunityRating&EnableImages=true&EnableUserData=true' +
                    self._token_query(), 600, 'seasons:' + vid) or {}).get('Items') or []
                for season in seasons:
                    if not isinstance(season, dict):
                        continue
                    sid = _txt(season.get('Id')).strip()
                    if not sid:
                        continue
                    season_name = self._clean(_txt(season.get('Name')))
                    ep_obj = self._get_json(
                        self.host + '/emby/Shows/' + _enc(vid) + '/Episodes?SeasonId=' + _enc(sid) +
                        '&Fields=BasicSyncInfo%2CCanDelete%2CCommunityRating%2CPrimaryImageAspectRatio%2C'
                        'ProductionYear%2COverview&UserId=' + _enc(self.user) +
                        '&Limit=1000' + self._token_query(), 600, 'eps:%s:%s' % (vid, sid)) or {}
                    for ep in ep_obj.get('Items') or []:
                        if not isinstance(ep, dict):
                            continue
                        eid = _txt(ep.get('Id')).strip()
                        if not eid:
                            continue
                        ep_name = self._clean(_txt(ep.get('Name')))
                        label = ep_name
                        if season_name and ep_name:
                            label = season_name + '|' + ep_name
                        elif not ep_name:
                            label = ''
                        eps.append((label + '$' + eid) if label else eid)
            elif is_folder:
                child = self._get_json(
                    self.host + '/emby/Users/' + _enc(self.user) + '/Items?ParentId=' + _enc(vid) +
                    '&Fields=BasicSyncInfo%2CCanDelete%2CContainer%2CPrimaryImageAspectRatio%2C'
                    'ProductionYear%2CCommunityRating%2CCriticRating&ImageTypeLimit=1'
                    '&StartIndex=0&EnableUserData=true' + self._token_query(), 600,
                    'children:' + vid) or {}
                for it in child.get('Items') or []:
                    if not isinstance(it, dict):
                        continue
                    cid = _txt(it.get('Id')).strip()
                    if not cid:
                        continue
                    label = self._clean(_txt(it.get('Name')))
                    eps.append((label + '$' + cid) if label else cid)
            else:
                if name:
                    eps.append(self._clean(name) + '$' + vid)
                else:
                    eps.append(vid)

            overview = _txt(obj.get('Overview')).replace('\u00a0', ' ').replace('\r\n', '\n').strip()
            if not overview:
                overview = '暂无简介'
            genres = [self._clean(_txt(g)) for g in (obj.get('Genres') or []) if _txt(g).strip()]

            vod = {
                'vod_id': vid,
                'vod_name': self._clean(name),
                'vod_pic': self._poster(obj),
                'vod_content': overview,
                'vod_year': _txt(obj.get('ProductionYear')),
                'vod_director': '',
                'vod_actor': '',
                'vod_type': ' / '.join(genres),
                'vod_play_from': 'EMBY',
                'vod_play_url': '#'.join(eps),
            }
            score = _fnum(obj.get('CommunityRating'), 0.0)
            if score > 0:
                vod['vod_score'] = str(score)
        except Exception:
            pass
        return {'list': [vod] if vod else []}

    # ------------------------------------------------------------------ 播放
    def playerContent(self, flag, pid, vipFlags):
        raw = _txt(pid).strip()
        vid = raw.split('$', 1)[1] if '$' in raw else raw
        headers = self._headers()
        if not vid:
            return {'parse': 1, 'url': '', 'header': headers}
        try:
            url = (self.host + '/emby/Items/' + _enc(vid) + '/PlaybackInfo?UserId=' +
                   _enc(self.user) + '&IsPlayback=false&AutoOpenLiveStream=false'
                   '&StartTimeTicks=0&MaxStreamingBitrate=7000000' + self._token_query())
            obj = self._post_json(url, PLAYBACK_BODY)
            if obj:
                sources = obj.get('MediaSources') or []
                if sources and isinstance(sources[0], dict):
                    src = sources[0]
                    direct = _txt(src.get('DirectStreamUrl')).strip()
                    if direct:
                        return {'parse': 0, 'url': self._join(self.host, direct), 'header': headers}
                    protocol = _txt(src.get('Protocol'))
                    path = _txt(src.get('Path')).strip()
                    if 'Http' in protocol and path.lower().startswith('http'):
                        return {'parse': 0, 'url': path, 'header': headers}
        except Exception:
            pass
        # 兜底：Emby 静态直链
        fallback = (self.host + '/emby/Videos/' + _enc(vid) +
                    '/stream?Static=true&api_key=' + _enc(self.token))
        return {'parse': 0, 'url': fallback, 'header': headers}

    # ------------------------------------------------------------------ 内部
    def _items(self, obj):
        if not isinstance(obj, dict):
            return []
        arr = obj.get('Items')
        return arr if isinstance(arr, list) else []

    def _extract(self, obj, only_video):
        out = []
        for it in self._items(obj):
            if not isinstance(it, dict):
                continue
            if not _txt(it.get('Id')).strip():
                continue
            vtype = _txt(it.get('Type'))
            if only_video and vtype not in ('Movie', 'Series'):
                continue
            out.append(self._vod(it))
        return out

    def _vod(self, it):
        year = _txt(it.get('ProductionYear'))
        vtype = _txt(it.get('Type'))
        vod = {
            'vod_id': _txt(it.get('Id')),
            'vod_name': self._clean(_txt(it.get('Name'))),
            'vod_pic': self._poster(it),
            'vod_year': year,
            'vod_remarks': year,
        }
        if vtype == 'Series':
            vod['type_name'] = '剧集'
        elif vtype == 'Movie':
            vod['type_name'] = '电影'
        return vod

    def _poster(self, it):
        tags = it.get('ImageTags')
        tag = _txt((tags or {}).get('Primary')) if isinstance(tags, dict) else ''
        vid = _txt(it.get('Id')).strip()
        if not tag or not vid:
            return ''
        return (self.host + '/emby/Items/' + vid +
                '/Images/Primary?maxWidth=400&tag=' + _enc(tag) + '&quality=90')

    @staticmethod
    def _clean(name):
        name = _txt(name)
        if not name:
            return ''
        return name.replace('#', '-').replace('$', '|').strip()

    @staticmethod
    def _join(host, url):
        url = _txt(url).strip()
        if not url:
            return ''
        if url.lower().startswith('http://') or url.lower().startswith('https://'):
            return url
        if not url.startswith('/'):
            url = '/' + url
        return host + url
