import io, json, re

base = r'D:\Projects\ProcmonAnalyzer\blog'
def read(p):
    return io.open(p, 'r', encoding='utf-8', newline='').read()

md = read(base + r'\full-report-astro.md')
m = re.match(r'^---\n(.*?)\n---\n', md, re.S)
if not m:
    raise SystemExit('front matter not found')
fm_text, body = m.group(1), md[m.end():]

meta = {}
for line in fm_text.split('\n'):
    mm = re.match(r'^(\w+):\s*(.*)$', line)
    if mm:
        meta[mm.group(1)] = mm.group(2).strip()

def yaml_list(v):
    v = v.strip()
    if v.startswith('[') and v.endswith(']'):
        return [x.strip().strip('"').strip("'") for x in v[1:-1].split(',') if x.strip()]
    return [v.strip('"').strip("'")]

title = meta.get('title', '').strip('"')
description = meta.get('description', '').strip('"')
authors = yaml_list(meta.get('authors', '[]'))
tags = yaml_list(meta.get('tags', '[]'))
date = meta.get('date', '')
updated = meta.get('updated', '')

# relative images for local viewing
body_local = body.replace('](/images/', '](images/')

marked = read(base + r'\_vendor\marked.min.js')
if '</script' in marked.lower():
    marked = marked.replace('</script', '<\\/script')

md_json = json.dumps(body_local, ensure_ascii=False).replace('</', '<\\/')
meta_json = json.dumps({
    'title': title, 'description': description,
    'authors': ['Hoshea Yarden'], 'tags': tags, 'date': date, 'updated': updated
}, ensure_ascii=False).replace('</', '<\\/')

html = '''<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%TITLE% - Friends &amp; Security</title>
<style>
:root{--bg:#0b0f14;--panel:#0f141b;--text:#d6dde7;--muted:#8b97a8;--accent:#8a93ff;--border:#1e2633;--code:#0d1117;--th:#111823}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.site-header{border-bottom:1px solid var(--border);background:rgba(11,15,20,.85);position:sticky;top:0;z-index:10;backdrop-filter:blur(6px)}
.site-header .wrap{display:flex;align-items:center;justify-content:space-between;padding:12px 22px;max-width:1180px;margin:0 auto}
.brand{color:#fff;font-weight:700;font-size:17px;letter-spacing:.2px}
.brand .amp{color:var(--accent)}
nav.main a{color:var(--muted);font-size:13.5px;margin-left:18px}
nav.main a:hover{color:var(--text)}
.wrap{max-width:1180px;margin:0 auto;padding:0 22px}
.layout{display:grid;grid-template-columns:minmax(0,1fr);gap:44px;max-width:1180px;margin:0 auto;padding:26px 22px 80px}
@media (min-width:1000px){.layout{grid-template-columns:minmax(0,1fr) 230px}}
article{min-width:0}
h1.post-title{font-size:2.05rem;line-height:1.22;margin:18px 0 10px;color:#fff;letter-spacing:-.2px}
.lead{color:var(--muted);font-size:1.06rem;margin:0 0 16px}
.byline{color:var(--muted);font-size:.9rem;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.byline a{color:var(--text)}
.byline .sep{opacity:.5}
.tags{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0}
.tags .tname{color:var(--muted);font-size:12.5px;margin-right:2px}
.tag{background:var(--panel);border:1px solid var(--border);color:var(--muted);border-radius:999px;padding:2px 10px;font-size:12px}
hr.rule{border:0;border-top:1px solid var(--border);margin:22px 0}
.content{font-size:16px}
.content h2{margin:2.1em 0 .7em;font-size:1.42rem;color:#fff;border-top:1px solid var(--border);padding-top:1.1em}
.content h2:first-child{border-top:0;padding-top:0;margin-top:.6em}
.content h3{margin:1.7em 0 .6em;font-size:1.15rem;color:#fff}
.content p{margin:1em 0}
.content ul,.content ol{margin:1em 0;padding-left:1.5em}
.content li{margin:.4em 0}
.content img{max-width:100%;height:auto;border:1px solid var(--border);border-radius:8px;display:block;margin:1.1em 0 .5em}
.content code{background:#131a24;border:1px solid var(--border);border-radius:4px;padding:.08em .35em;font:0.87em/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.content pre{background:var(--code);border:1px solid var(--border);border-radius:8px;padding:14px 16px;overflow:auto;font-size:13.5px;line-height:1.55}
.content pre code{background:none;border:0;padding:0;font-size:inherit}
.content table{border-collapse:collapse;width:100%;margin:1.1em 0;font-size:14px;display:block;overflow-x:auto}
.content th,.content td{border:1px solid var(--border);padding:8px 11px;vertical-align:top;text-align:left}
.content th{background:var(--th);color:#fff;font-weight:600}
.content blockquote{border-left:3px solid var(--accent);margin:1.2em 0;padding:.2em 1.1em;color:var(--muted)}
.content hr{border:0;border-top:1px solid var(--border);margin:2em 0}
details{border:1px solid var(--border);border-radius:8px;background:var(--panel);margin:1.1em 0;padding:.65em .95em}
details summary{cursor:pointer;color:var(--accent);font-weight:600;list-style:none}
details summary::-webkit-details-marker{display:none}
details summary::before{content:"\\25B8";display:inline-block;margin-right:8px;transition:transform .15s;color:var(--muted)}
details[open] summary::before{transform:rotate(90deg)}
details[open] summary{margin-bottom:.7em}
details > *:last-child{margin-bottom:.2em}
#toc{display:none}
@media (min-width:1000px){#toc{display:block;position:sticky;top:74px;align-self:start;max-height:calc(100vh - 100px);overflow:auto;font-size:13px;border-left:1px solid var(--border);padding-left:16px}}
#toc .toc-title{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px}
#toc a{display:block;color:var(--muted);padding:3px 0;line-height:1.35}
#toc a.lvl3{padding-left:12px;font-size:12.5px}
#toc a:hover{color:var(--text)}
footer.site{border-top:1px solid var(--border);color:var(--muted);font-size:13px;text-align:center;padding:26px 22px}
</style>
</head>
<body>
<header class="site-header"><div class="wrap">
  <a class="brand" href="#">Friends <span class="amp">&amp;</span> Security</a>
  <nav class="main"><a href="#">Research</a><a href="#">Weekly</a><a href="#">About</a><a href="#">RSS</a></nav>
</div></header>
<div class="layout">
<article>
  <h1 class="post-title" id="post-title"></h1>
  <p class="lead" id="post-lead"></p>
  <div class="byline">
    <a href="#" id="post-author"></a><span class="sep">&middot;</span>
    <span id="post-date"></span><span class="sep">&middot;</span>
    <span id="readtime"></span>
  </div>
  <div class="tags" id="post-tags"></div>
  <hr class="rule">
  <div class="content" id="content"></div>
</article>
<aside id="toc"><div class="toc-title">On this page</div><nav id="toc-nav"></nav></aside>
</div>
<footer class="site">Friends &amp; Security &middot; local preview</footer>

<script id="md-data" type="application/json">__MD__</script>
<script id="meta-data" type="application/json">__META__</script>
<script>__MARKED__</script>
<script>
(function(){
  var meta = JSON.parse(document.getElementById('meta-data').textContent);
  var md = JSON.parse(document.getElementById('md-data').textContent);
  document.getElementById('post-title').textContent = meta.title;
  document.getElementById('post-lead').textContent = meta.description;
  document.getElementById('post-author').textContent = (meta.authors && meta.authors[0]) || '';
  var d = new Date(meta.date);
  var months = ['January','February','March','April','May','June','July','August','September','October','November','December'];
  var dateStr = months[d.getUTCMonth()] + ' ' + d.getUTCDate() + ', ' + d.getUTCFullYear();
  document.getElementById('post-date').textContent = dateStr;
  var tagsEl = document.getElementById('post-tags');
  var tname = document.createElement('span'); tname.className='tname'; tname.textContent='Tags:'; tagsEl.appendChild(tname);
  (meta.tags || []).forEach(function(t){ var s=document.createElement('span'); s.className='tag'; s.textContent=t; tagsEl.appendChild(s); });

  marked.use({ gfm: true, breaks: false });
  var contentEl = document.getElementById('content');
  contentEl.innerHTML = marked.parse(md);

  var words = md.replace(/```[\s\S]*?```/g,' ').replace(/<[^>]+>/g,' ').split(/\s+/).filter(Boolean).length;
  document.getElementById('readtime').textContent = Math.max(1, Math.round(words / 200)) + ' min read';

  var toc = document.getElementById('toc-nav');
  var hs = contentEl.querySelectorAll('h2, h3');
  hs.forEach(function(h, i){
    h.id = 'sec-' + (i + 1);
    var a = document.createElement('a');
    a.href = '#' + h.id;
    a.textContent = h.textContent;
    a.className = h.tagName === 'H3' ? 'lvl3' : 'lvl2';
    toc.appendChild(a);
  });
  document.title = meta.title + ' - Friends & Security';
})();
</script>
</body>
</html>
'''

html = html.replace('__MARKED__', marked)
html = html.replace('__MD__', md_json)
html = html.replace('__META__', meta_json)
# title placeholder
html = html.replace('%TITLE%', title.replace('&', '&amp;'))

io.open(base + r'\viewer.html', 'w', encoding='utf-8', newline='').write(html)
print('viewer written', len(html), 'bytes')
