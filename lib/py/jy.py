# coding=utf-8
"""
🍎极影🔹4K（奇迹云4k / cmsyun2.qijiyun.vip） TVBox / OK影视 Python 蜘蛛
======================================================================
替代原来 gitlink 上的 py/jy.js，纯 requests 实现，只走苹果CMS 采集接口。

为什么改用采集接口：
  jy.js 走的 ext = http://cmsyun2.qijiyun.vip/api.php/app/ 是苹果CMS 的 APP 接口，
  该接口现在启用了 apiAuth 鉴权（响应头里 access-control-allow-headers 有 apiAuth），
  无正确鉴权头一律返回 {"code":2,"msg":"参数验证失败"} → 客户端里就是“没内容”。
  同站点的采集接口 /api.php/provide/vod/ 公开可用，分类/列表/详情/播放/搜索都能拿到，
  本蜘蛛即基于它实现；ext 传 app 接口或站点根地址都会自动改写到采集接口。

接口用法：
  分类  /api.php/provide/vod/?ac=list
  列表  /api.php/provide/vod/?ac=detail&t={分类id}&pg={页码}&limit=20
  详情  /api.php/provide/vod/?ac=detail&ids={vod_id}
  搜索  /api.php/provide/vod/?ac=detail&wd={关键词}&pg={页码}

播放：
  vod_play_url 里就是直链 mp4/mkv（后缀带 302 跳转到云存储签名地址，播放器会自动跟随），
  所以 playerContent 直接 parse=0 返回，不需要嗅探/解析。
"""
import json
import re
import sys

import requests

try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

sys.path.append('..')
try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider(object):  # 本地调试用
        def __init__(self, *a, **kw):
            pass


class Spider(BaseSpider):

    SITE = 'http://cmsyun2.qijiyun.vip'
    BASE = SITE + '/api.php/provide/vod/'
    UA = ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
          '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36')

    def __init__(self, *args, **kwargs):
        try:
            BaseSpider.__init__(self, *args, **kwargs)
        except Exception:
            pass
        self.base = self.BASE
        self.session = requests.Session()
        self.headers = {
            'User-Agent': self.UA,
            'Accept': 'application/json,text/plain,*/*',
            'Accept-Language': 'zh-CN,zh;q=0.9',
        }

    # ==================== 初始化 ====================
    def init(self, extend=""):
        """extend 可以是空的、站点根地址，或者原来那个 api.php/app/ 地址。"""
        self.session = requests.Session()
        self.base = self._norm_base(extend)

    def _norm_base(self, extend):
        s = extend
        if isinstance(s, dict):
            s = s.get('api') or s.get('url') or s.get('siteUrl') or ''
        s = (s or '').strip().strip('"').strip("'")
        if not s:
            return self.BASE
        if s.startswith('//'):
            s = 'http:' + s
        if not s.startswith('http'):
            s = 'http://' + s
        s = s.rstrip('/')
        # 统一改写到采集接口：app 接口已加 apiAuth 鉴权，普通请求拿不到数据
        for tail in ('/api.php/app', '/api.php/provide/vod', '/api.php', '/provide/vod'):
            if s.endswith(tail):
                s = s[:-len(tail)]
                break
        if not s:
            return self.BASE
        return s + '/api.php/provide/vod/'

    # ==================== 基础工具 ====================
    def _api(self, params, timeout=15):
        try:
            r = self.session.get(self.base, params=params, headers=self.headers,
                                 timeout=timeout, verify=False)
            if r.status_code == 200:
                d = r.json()
                if isinstance(d, dict) and d.get('list') is not None:
                    return d
        except Exception:
            pass
        return {}

    @staticmethod
    def _txt(s):
        if not s:
            return ''
        s = re.sub(r'<[^<>]*>', '', str(s))
        s = s.replace('&nbsp;', ' ').replace('&amp;', '&')
        s = s.replace('&quot;', '"').replace('&lt;', '<').replace('&gt;', '>')
        return re.sub(r'\s+', ' ', s).strip()

    def _name(self, name):
        """把源站分类名「体验新4k-❤️剧集❤️—试玩」收拾成「剧集4K」。"""
        s = self._txt(name)
        s = re.sub(r'^体验新\s*4[kK]\s*[-—－]?\s*', '', s)
        s = re.sub(r'[-—－]?\s*试玩\s*$', '', s)
        s = s.replace('❤️', '').replace('❤', '').strip(' -—－')
        if not s:
            s = self._txt(name)
        if '4K' not in s and '4k' not in s:
            s = s + '4K'
        return s

    def _vod(self, v):
        return {
            'vod_id': str(v.get('vod_id') or ''),
            'vod_name': self._txt(v.get('vod_name')),
            'vod_pic': v.get('vod_pic') or v.get('vod_pic_thumb') or '',
            'vod_remarks': self._txt(v.get('vod_remarks')),
            'vod_year': self._txt(v.get('vod_year')),
            'vod_area': self._txt(v.get('vod_area')),
        }

    # ==================== 首页 ====================
    def homeContent(self, filter=False):
        d = self._api({'ac': 'list'})
        classes = []
        for c in d.get('class') or []:
            tid = str(c.get('type_id') or '').strip()
            name = self._txt(c.get('type_name'))
            if not tid:
                continue
            # 最后那个分类是「想体验更全剧集就选正式版本…q群…」的广告位，没有内容
            if '正式版本' in name or 'q群' in name.lower() or 'qq群' in name:
                continue
            classes.append({'type_id': tid, 'type_name': self._name(name)})
        d2 = self._api({'ac': 'detail', 'pg': '1', 'limit': '20'})
        videos = [self._vod(v) for v in d2.get('list') or []]
        return {'class': classes, 'filters': {}, 'list': videos}

    def homeVideoContent(self):
        d = self._api({'ac': 'detail', 'pg': '1', 'limit': '20'})
        return {'list': [self._vod(v) for v in d.get('list') or []]}

    # ==================== 分类 ====================
    def categoryContent(self, tid, pg, filter, extend):
        pg = str(pg or '1')
        d = self._api({'ac': 'detail', 't': str(tid), 'pg': pg, 'limit': '20'})
        videos = [self._vod(v) for v in d.get('list') or []]
        try:
            pagecount = int(d.get('pagecount') or 1)
        except Exception:
            pagecount = 1
        try:
            limit = int(d.get('limit') or 20)
        except Exception:
            limit = 20
        try:
            total = int(d.get('total') or len(videos))
        except Exception:
            total = len(videos)
        return {'list': videos, 'page': int(pg), 'pagecount': max(pagecount, 1),
                'limit': limit, 'total': total}

    # ==================== 详情 ====================
    def detailContent(self, ids):
        vid = ids[0] if isinstance(ids, list) and ids else str(ids)
        vid = re.sub(r'\D', '', str(vid)) or str(vid)
        d = self._api({'ac': 'detail', 'ids': vid})
        lst = d.get('list') or []
        if not lst:
            return {'list': []}
        v = lst[0]

        froms = [x for x in str(v.get('vod_play_from') or '').split('$$$')]
        urls = [x for x in str(v.get('vod_play_url') or '').split('$$$')]
        names, groups = [], []
        for i, grp in enumerate(urls):
            eps = []
            for item in grp.split('#'):
                item = item.strip()
                if not item:
                    continue
                if '$' in item:
                    n, u = item.split('$', 1)
                else:
                    n, u = '第%d集' % (len(eps) + 1), item
                u = u.strip()
                if not u.startswith('http'):
                    continue
                eps.append('%s$%s' % (self._txt(n) or ('第%d集' % (len(eps) + 1)), u))
            if eps:
                nm = self._txt(froms[i]) if i < len(froms) else ''
                nm = nm.replace('qijiyun4k', '奇迹云4K').replace('qijiyun', '奇迹云') or '奇迹云4K'
                if nm in names:
                    nm = nm + str(i + 1)
                names.append(nm)
                groups.append('#'.join(eps))

        vod = {
            'vod_id': str(v.get('vod_id') or vid),
            'vod_name': self._txt(v.get('vod_name')),
            'vod_pic': v.get('vod_pic') or v.get('vod_pic_slide') or '',
            'type_name': self._txt(v.get('type_name')),
            'vod_year': self._txt(v.get('vod_year')),
            'vod_area': self._txt(v.get('vod_area')),
            'vod_lang': self._txt(v.get('vod_lang')),
            'vod_remarks': self._txt(v.get('vod_remarks')),
            'vod_actor': self._txt(v.get('vod_actor')),
            'vod_director': self._txt(v.get('vod_director')),
            'vod_content': self._txt(v.get('vod_content') or v.get('vod_blurb')),
            'vod_play_from': '$$$'.join(names),
            'vod_play_url': '$$$'.join(groups),
        }
        if v.get('vod_douban_score'):
            vod['vod_douban_score'] = str(v.get('vod_douban_score'))
        return {'list': [vod]}

    # ==================== 搜索 ====================
    def searchContent(self, key, quick, pg='1'):
        pg = '1' if quick else str(pg or '1')
        d = self._api({'ac': 'detail', 'wd': str(key), 'pg': pg})
        return {'list': [self._vod(v) for v in d.get('list') or []],
                'page': int(pg)}

    # ==================== 播放 ====================
    def playerContent(self, flag, id, vipFlags=None):
        url = (id or '').strip()
        if url.startswith('//'):
            url = 'http:' + url
        header = {'User-Agent': self.UA, 'Referer': self.SITE + '/'}
        return {'parse': 0, 'playUrl': '', 'url': url, 'header': json.dumps(header)}

    # ==================== 其它 ====================
    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def action(self, action):
        return ''

    def destroy(self):
        try:
            self.session.close()
        except Exception:
            pass


if __name__ == '__main__':
    s = Spider()
    s.init('http://cmsyun2.qijiyun.vip/api.php/app/')
    home = s.homeContent()
    print('分类:', [(c['type_id'], c['type_name']) for c in home['class']])
    print('首页条数:', len(home['list']), home['list'][:2])
    tid = home['class'][0]['type_id']
    cat = s.categoryContent(tid, 1, False, {})
    print('分类', tid, '条数', len(cat['list']), '页数', cat['pagecount'], '总数', cat['total'])
    det = s.detailContent([cat['list'][0]['vod_id']])['list'][0]
    print('详情:', det['vod_name'], det['vod_remarks'], det['vod_play_from'])
    print('第一集:', det['vod_play_url'].split('#')[0])
    print('播放:', s.playerContent('', det['vod_play_url'].split('$')[-1]))
    sr = s.searchContent('重生', True)
    print('搜索:', len(sr['list']), [x['vod_name'] for x in sr['list'][:3]])
