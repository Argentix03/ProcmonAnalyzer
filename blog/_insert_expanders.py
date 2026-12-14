import io, re

base = r'D:\Projects\ProcmonAnalyzer\blog'
def read(p):
    return io.open(p, 'r', encoding='utf-8', newline='').read()

def strip_comment(t):
    return re.sub(r'^\s*<!--.*?-->\s*', '', t, flags=re.S).strip() + '\n'

cap = strip_comment(read(base + r'\expanders\capture-technical.md'))
ana = strip_comment(read(base + r'\expanders\analysis-technical.md'))

blog_path = base + r'\traceanalyzresearch.md'
t = read(blog_path)

cap_anchor = 'The capture layer is intentionally boring. Everything interesting happens after it.'
if cap_anchor not in t:
    raise SystemExit('capture anchor missing')
t = t.replace(cap_anchor, cap_anchor + '\n\n' + cap.rstrip(), 1)

ana_anchor = 'There is also a kernel-audit driver in the tree (`ProcmonSecDrv`) for the cases where a trace cannot attribute a device read - an optional, research-grade component, not required for the normal pipeline.'
if ana_anchor not in t:
    raise SystemExit('analysis anchor missing')
t = t.replace(ana_anchor, ana_anchor + '\n\n' + ana.rstrip(), 1)

io.open(blog_path, 'w', encoding='utf-8', newline='').write(t)
print('blog updated, size', len(t))

# editor preview (relative images)
prev = t.replace('](/images/', '](images/')
io.open(base + r'\_preview.md', 'w', encoding='utf-8', newline='').write(prev)
print('preview updated')

# publish-ready Astro copy: site front matter + body from TL;DR on
fm = '''---
title: "Fishing for Leads: Vibe-Coding an Agentic Windows Research Pipeline"
description: "An experiment in vibe-coding an agentic research platform that turns Procmon and ETW traces into ranked, exploitability-aware Windows vulnerability leads."
date: 2026-12-13T10:00:00Z
updated: 2026-12-15
authors: ["hoshea-yarden"]
tags: ["Tool", "Windows", "Security Research", "Procmon", "ETW", "AI"]
---

'''
idx = t.find('## TL;DR')
if idx < 0:
    raise SystemExit('TL;DR marker missing')
pub = fm + t[idx:]
io.open(base + r'\full-report-astro.md', 'w', encoding='utf-8', newline='').write(pub)
print('publish copy written, size', len(pub))
