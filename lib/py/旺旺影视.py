# coding=utf-8
"""
（旺旺影视 vip.wwgz.cn:5200） TVBox / OK影视 Python 蜘蛛
======================================================================
由 spider.jar 中的 com.github.catvod.spider.NongMin 还原（纯 urllib/requests + 正则，不依赖 bs4）。

站点结构（maccms + wap3 模板）：
  分类列表  /vod-list-id-{分类id}-pg-{页码}-order--by-time-class--year--letter--area--lang-.html
  短列表    /vod-list-id-{分类id}-page-{页码}.html
  详情      /vod-detail-id-{id}.html
  播放页    /vod-play-id-{id}-src-{线路序号}-num-{集数}.html
  搜索      /index.php/vod/search/wd/{关键词}.html

说明：
  · 详情页 #leftTabBox 的 .hd 是线路名（线路③/线路②…），.bd 里每个 numList 是同一线路的选集
  · 播放页里带 mac_url（各线路的 m3u8 列表），播放时按 线路+集数 直接取 m3u8（parse=0）；
    线路③的 xgplay CDN 经常 503，会自动切到线路②的 lzcdn；都取不到才退回 parse=1 交给 App 解析
  · 源站的 wap3 搜索模板（vod_search.html）缺失，搜索改为抓各分类最新页本地筛选
  · 主域名 vip.wwgz.cn:5200 可用；jar 里的 www.wwgz.cn 当前已无法解析，故只作兜底
"""
import re
import sys

import requests

try:  # 站点证书正常；个别镜像可能自签，仅屏蔽告警不跳过校验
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

try:
    from urllib.parse import quote
except Exception:
    from urllib import quote


class Spider(BaseSpider):

    # 可用域名，按顺序探测；vip 域名带端口
    HOSTS = ('https://vip.wwgz.cn:5200', 'https://www.wwgz.cn')
    UA = ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
          '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36')

    # 分类（与 jar 中 homeContent 的顺序一致）
    CLASSES = (
        ('12', '国产剧'),
        ('4', '动漫'),
        ('1', '电影'),
        ('2', '电视剧'),
        ('3', '综艺'),
        ('26', '短剧'),
    )

    def __init__(self, *args, **kwargs):
        try:
            BaseSpider.__init__(self, *args, **kwargs)
        except Exception:
            pass
        self.host = self.HOSTS[0]
        self.session = requests.Session()
        self.headers = {
            'User-Agent': self.UA,
            'Referer': self.host + '/',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'zh-CN,zh;q=0.9',
        }

    def init(self, extend=""):
        """探测可用域名，避免 jar 里那条已失效的线路。"""
        self.session = requests.Session()
        for h in self.HOSTS:
            try:
                r = self.session.get(h + '/', headers=self.headers, timeout=4)
                if r.status_code < 500 and len(r.text) > 200:
                    self.host = h
                    break
            except Exception:
                continue
        self.headers['Referer'] = self.host + '/'

    # ==================== 基础工具 ====================
    def _get(self, path, timeout=15):
        if path.startswith('http'):
            url = path
        else:
            url = self.host + path
        try:
            r = self.session.get(url, headers=self.headers, timeout=timeout)
            r.encoding = 'utf-8'
            if r.status_code == 200:
                return r.text
        except Exception:
            # 换域名再试一次
            for h in self.HOSTS:
                if h == self.host:
                    continue
                try:
                    u2 = (h + path) if not path.startswith('http') else path.replace(self.host, h)
                    r = self.session.get(u2, headers=self.headers, timeout=timeout)
                    r.encoding = 'utf-8'
                    if r.status_code == 200:
                        self.host = h
                        self.headers['Referer'] = h + '/'
                        return r.text
                except Exception:
                    continue
        return ''

    @staticmethod
    def _abs(href, host=''):
        if not href:
            return ''
        href = href.strip()
        if href.startswith('//'):
            return 'https:' + href
        if href.startswith('http'):
            return href
        if href.startswith('/'):
            return host + href
        return host + '/' + href

    @staticmethod
    def _txt(s):
        if not s:
            return ''
        s = re.sub(r'<script[\s\S]*?</script>', '', s, flags=re.I)
        s = re.sub(r'<[^>]+>', ' ', s)
        s = s.replace('&nbsp;', ' ').replace('&amp;', '&').replace('&quot;', '"')
        s = s.replace('&#39;', "'").replace('&lt;', '<').replace('&gt;', '>')
        return re.sub(r'\s+', ' ', s).strip()

    # ==================== 首页 ====================
    def homeContent(self, filter=False):
        classes = [{'type_id': tid, 'type_name': name} for tid, name in self.CLASSES]
        filters = {}
        for tid, name in self.CLASSES:
            filters[tid] = [{
                'key': 'cateId',
                'name': '类型',
                'value': [{'n': name, 'v': tid}],
            }]
        return {'class': classes, 'filters': filters, 'list': []}

    def homeVideoContent(self):
        return {'list': []}

    # ==================== 列表解析 ====================
    _RE_LI = re.compile(r'<li>\s*<a\s+href="([^"]*vod-detail-id-\d+\.html)"[^>]*>(.*?)</li>', re.S)

    def _parse_list(self, html):
        out, seen = [], set()
        for m in self._RE_LI.finditer(html or ''):
            href, block = m.group(1), m.group(2)
            vod_id = self._abs(href, self.host)
            if vod_id in seen:
                continue
            seen.add(vod_id)
            # 名称
            name = ''
            t = re.search(r'title="([^"]+)"', m.group(0))
            if t:
                name = t.group(1)
            if not name:
                t = re.search(r'class="sTit"[^>]*>([^<]*)<', block)
                name = t.group(1) if t else ''
            if not name:
                t = re.search(r'<img[^>]+alt="([^"]+)"', block)
                name = t.group(1) if t else ''
            # 封面
            pic = ''
            t = re.search(r'<img[^>]+src="([^"]+)"', block)
            if t:
                pic = self._abs(t.group(1), self.host)
            # 备注（更新至xx集 / 全xx集，去掉评分 em）
            remarks = ''
            t = re.search(r'class="sBottom"[^>]*>\s*<span>\s*([^<]*)', block)
            if t:
                remarks = self._txt(t.group(1))
            if not remarks:
                t = re.search(r'class="sBottom"[\s\S]*?</span>\s*</span>', block)
                remarks = self._txt(t.group(0)) if t else ''
            # 主演
            actor = ''
            t = re.search(r'class="sDes"[^>]*>([^<]*)<', block)
            if t:
                actor = self._txt(t.group(1)).replace('主演：', '').replace('主演:', '').strip()

            out.append({
                'vod_id': vod_id,
                'vod_name': self._txt(name),
                'vod_pic': pic,
                'vod_remarks': remarks,
                'vod_actor': actor,
                'vod_tag': '',
            })
        return out

    @staticmethod
    def _pagecount(html, default=999):
        m = re.search(r"pagego\('[^']*\{pg\}[^']*',\s*(\d+)\)", html or '')
        if m:
            return int(m.group(1))
        m = re.search(r'尾页[^>]*>', html or '')
        return default

    # ==================== 分类 ====================
    def categoryContent(self, tid, pg=1, filter=False, extend=None):
        cid = tid
        if isinstance(extend, dict):
            cid = extend.get('cateId') or tid
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        empty = {'list': [], 'page': pg, 'pagecount': 0, 'limit': 30, 'total': 0}
        if not str(cid).isdigit():
            return empty

        html = self._get('/vod-list-id-%s-pg-%d-order--by-time-class--year--letter--area--lang-.html'
                         % (cid, pg))
        if not html:
            html = self._get('/vod-list-id-%s-page-%d.html' % (cid, pg))
        items = self._parse_list(html)
        if not items:
            return empty
        pagecount = self._pagecount(html)
        return {
            'list': items,
            'page': pg,
            'pagecount': pagecount,
            'limit': len(items),
            'total': pagecount * len(items),
        }

    # ==================== 详情 ====================
    def detailContent(self, ids):
        if not ids:
            return {'list': []}
        vod_id = ids[0]
        if not vod_id.startswith('http'):
            vod_id = self._abs(vod_id, self.host)
        html = self._get(vod_id)
        if not html:
            return {'list': []}

        # 名称
        name = ''
        m = re.search(r'<h1 class="title">\s*<a[^>]*>([^<]*)</a>', html)
        if m:
            name = self._txt(m.group(1))
        if not name:
            m = re.search(r'<title>《([^》]+)》', html)
            name = m.group(1) if m else ''
        # 封面
        pic = ''
        m = re.search(r'<section class="page-hd">[\s\S]{0,300}?<img[^>]+src="([^"]+)"', html)
        if m:
            pic = self._abs(m.group(1), self.host)
        # 状态
        remarks = ''
        m = re.search(r'<span>状态:&nbsp;</span>([\s\S]*?)</div>', html)
        if m:
            remarks = self._txt(m.group(1))
        # 主演 / 导演 / 地区 / 年代
        actor = self._desc(html, '主演')
        director = self._desc(html, '导演')
        area = self._desc(html, '地区')
        year = ''
        m = re.search(r'<span>年代:&nbsp;</span>[\s\S]*?<em>\s*(\d{4})\s*</em>', html)
        if m:
            year = m.group(1)
        if not year:
            m = re.search(r'<span>年代:&nbsp;</span>([^<]*)<', html)
            if m:
                year = re.search(r'\d{4}', m.group(1)).group(0) if re.search(r'\d{4}', m.group(1)) else ''
        # 分类名
        type_name = ''
        m = re.search(r'<h1 class="type-title">([^<]*)</h1>', html)
        if m:
            type_name = self._txt(m.group(1))
        if not type_name:
            m = re.search(r'<title>《[^》]+》全集免费在线观看[^<]*?-([^-<]+)-高清', html)
            type_name = m.group(1) if m else ''
        # 简介
        content = ''
        m = re.search(r'<article class="detail-con">([\s\S]*?)</article>', html)
        if m:
            p = re.search(r'<p>([\s\S]*?)</p>', m.group(1))
            content = self._txt(p.group(1) if p else m.group(1))
            content = re.sub(r'^简\s*介\s*[:：]\s*', '', content)

        # 线路与选集
        play_from, play_url = self._parse_play(html)

        item = {
            'vod_id': vod_id,
            'vod_name': name,
            'vod_pic': pic,
            'vod_remarks': remarks,
            'type_name': type_name,
            'vod_year': year,
            'vod_area': area,
            'vod_actor': actor,
            'vod_director': director,
            'vod_content': content,
        }
        if play_from:
            item['vod_play_from'] = '$$$'.join(play_from)
            item['vod_play_url'] = '$$$'.join(play_url)
        return {'list': [item]}

    def _desc(self, html, label):
        m = re.search(r'<span>%s:&nbsp;</span>([\s\S]*?)</div>' % label, html)
        if not m:
            return ''
        return self._txt(m.group(1)).strip(' :：')

    @staticmethod
    def _sort_eps(eps):
        """站点选集是倒序的，按 URL / 名称里的集数正序排好。"""
        def key(e):
            u = e.split('$')[-1]
            m = re.search(r'num-(\d+)\.html', u)
            if m:
                return (0, int(m.group(1)))
            m = re.search(r'第\s*(\d+)\s*[集话期]', e.split('$')[0])
            if m:
                return (0, int(m.group(1)))
            return (1, 0)
        return sorted(eps, key=key)

    def _parse_play(self, html):
        """返回 (线路名列表, 选集组列表)；每个选集组形如 '第01集$http://...#第02集$http://...'"""
        i = html.find('leftTabBox')
        if i < 0:
            return [], []
        seg = html[i:]
        end = seg.find('</section>')
        if end > 0:
            seg = seg[:end]

        tabs = re.findall(r'<div class="hd">[\s\S]*?</div>', seg)
        names = []
        if tabs:
            names = [self._txt(x) for x in re.findall(r'<li><a[^>]*>([^<]*)</a></li>', tabs[0])]

        groups = []
        for block in re.findall(r'<div id="[^"]*" class="numList">([\s\S]*?)</div>', seg):
            eps = []
            for href, ep in re.findall(r'<li[^>]*>\s*<a href="([^"]+)"[^>]*>([^<]*)</a>', block):
                ep = self._txt(ep) or '正片'
                eps.append('%s$%s' % (ep, self._abs(href, self.host)))
            if eps:
                groups.append('#'.join(self._sort_eps(eps)))
        if not groups:
            # 兜底：全页抓播放页链接
            eps = []
            for href in re.findall(r'href="(/vod-play-id-\d+-src-\d+-num-\d+\.html)"', html):
                full = self._abs(href, self.host)
                if full in [e.split('$')[-1] for e in eps]:
                    continue
                num = re.search(r'num-(\d+)\.html', full)
                eps.append('第%s集$%s' % ((num.group(1) if num else str(len(eps) + 1)).zfill(2), full))
            if eps:
                groups = ['#'.join(eps)]

        # 线路名补齐 / 去重
        out_names, seen = [], {}
        for idx, g in enumerate(groups):
            base = names[idx] if idx < len(names) and names[idx] else ('线路%d' % (idx + 1))
            nm = base
            if nm in seen:
                seen[nm] += 1
                nm = '%s%d' % (base, seen[nm])
            else:
                seen[nm] = 1
            out_names.append(nm)
        return out_names, groups

    # ==================== 搜索 ====================
    def searchContent(self, key, quick=False, pg=1):
        kw = (key or '').strip()
        empty = {'list': [], 'page': pg, 'pagecount': 0, 'limit': 30, 'total': 0}
        if not kw:
            return empty

        # 站点 wap3 模板的搜索页（vod_search.html）在源站缺失，只能按分类列表做本地筛选
        pages = 1 if quick else 3
        pool, seen = [], set()
        for tid, _name in self.CLASSES:
            for p in range(1, pages + 1):
                for it in self._parse_list(self._get(
                        '/vod-list-id-%s-pg-%d-order--by-time-class--year--letter--area--lang-.html' % (tid, p))):
                    if it['vod_id'] in seen:
                        continue
                    seen.add(it['vod_id'])
                    pool.append(it)
        result = [x for x in pool
                  if kw in (x['vod_name'] or '') or kw in (x.get('vod_actor') or '')]
        return {
            'list': result,
            'page': pg,
            'pagecount': 1,
            'limit': len(result),
            'total': len(result),
        }

    # ==================== 播放 ====================
    def playerContent(self, flag, id, vipFlags=None):
        url = id or ''
        if url and not url.startswith('http'):
            url = self._abs(url, self.host)
        header = {
            'User-Agent': self.UA,
            'Referer': self.host + '/',
            'Accept': '*/*',
        }
        # 播放页里带 mac_from / mac_url（各线路的 m3u8 列表），优先直取真实播放地址
        html = self._get(url)
        cands = self._candidates(html, url)
        if cands:
            live = [c for c in cands if not self._is_dead(c)]
            if live:  # 常用线路正常，直接给，不做额外探测，起播快
                return {'parse': 0, 'url': live[0], 'header': header}
            for c in cands:  # 全是已知劣化 CDN 时才实测一次
                if self._probe(c):
                    return {'parse': 0, 'url': c, 'header': header}
            return {'parse': 0, 'url': cands[0], 'header': header}
        # 兜底：交给 App 解析播放页（与 jar 行为一致）
        return {'parse': 1, 'url': url, 'header': header}

    # 实测经常 503 的 CDN（线路③的 xgplay 系列），排在候选末尾
    DEAD_HOSTS = ('xgplay',)

    def _is_dead(self, url):
        return any(d in (url or '') for d in self.DEAD_HOSTS)

    def _probe(self, url, timeout=5):
        """轻量探测 m3u8 是否可用（线路③的 xgplay 系列经常 503，需自动换线路②）。"""
        if not url:
            return False
        try:
            r = self.session.get(url, headers={'User-Agent': self.UA, 'Referer': self.host + '/'},
                                 timeout=timeout, stream=True, allow_redirects=True)
            ok = r.status_code < 400
            try:
                r.close()
            except Exception:
                pass
            return ok
        except Exception:
            return False

    @staticmethod
    def _candidates(html, page_url):
        """返回候选播放地址：当前线路优先，其余线路的同集排在后面。"""
        if not html:
            return []
        m_url = re.search(r"mac_url='([^']*)'", html)
        if not m_url:
            return []
        m_src = re.search(r'src-(\d+)-num-(\d+)', page_url or '')
        idx = (int(m_src.group(1)) - 1) if m_src else 0
        num = int(m_src.group(2)) if m_src else 1

        groups = [g for g in m_url.group(1).split('$$$') if g]
        if not groups:
            return []
        order = [idx] + [i for i in range(len(groups)) if i != idx]
        out = []
        for gi in order:
            if not (0 <= gi < len(groups)):
                continue
            link = Spider._ep_link(groups[gi], num)
            if link and link not in out:
                out.append(link)
        # 已知劣化的 CDN 排到最后（stable，保持原有线路顺序）
        out.sort(key=lambda u: 1 if any(d in u for d in Spider.DEAD_HOSTS) else 0)
        return out

    @staticmethod
    def _ep_link(group, num):
        eps = [e for e in group.split('#') if '$' in e]
        for e in eps:  # 按集数匹配（第01集 ↔ num-1）
            name, _, link = e.partition('$')
            digits = re.search(r'(\d+)', name)
            if digits and int(digits.group(1)) == num:
                return link.strip()
        if len(eps) == 1:
            return eps[0].partition('$')[2].strip()
        if 1 <= num <= len(eps):  # 最后兜底：按顺序取第 num 集
            return eps[num - 1].partition('$')[2].strip()
        return ''

    def _direct_url(self, html, page_url):
        cands = self._candidates(html, page_url)
        return cands[0] if cands else ''

    def localProxy(self, param):
        return []

    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def getName(self):
        return '农民影视'

    def destroy(self):
        try:
            self.session.close()
        except Exception:
            pass


if __name__ == '__main__':
    import json
    sp = Spider()
    sp.init()
    print('HOST', sp.host)
    print('HOME', json.dumps(sp.homeContent(True), ensure_ascii=False)[:300])
    c = sp.categoryContent('12', 1, True, None)
    print('CATE count', len(c['list']), 'pagecount', c['pagecount'])
    for x in c['list'][:3]:
        print('  ', x['vod_name'], '|', x['vod_remarks'], '|', x['vod_pic'][:60])
    c2 = sp.categoryContent('12', 2, True, None)
    print('CATE2 first', c2['list'][0]['vod_name'] if c2['list'] else 'EMPTY')
    if c['list']:
        d = sp.detailContent([c['list'][0]['vod_id']])
        it = d['list'][0]
        print('DETAIL', it['vod_name'], it['vod_year'], it['type_name'], '| actor:', it['vod_actor'],
              '| dir:', it['vod_director'], '| rem:', it['vod_remarks'])
        print('  from:', it.get('vod_play_from', '')[:60])
        print('  url:', it.get('vod_play_url', '')[:120])
        print('  content:', it['vod_content'][:60])
    s = sp.searchContent('庆余年', False)
    print('SEARCH', len(s['list']), [x['vod_name'] for x in s['list'][:5]])
