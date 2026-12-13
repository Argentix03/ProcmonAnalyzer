document.addEventListener('DOMContentLoaded', () => {
    // UI Elements
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const loadingOverlay = document.getElementById('loadingOverlay');
    const loadingMsg = document.getElementById('loadingMsg');
    
    const progressContainer = document.getElementById('progressContainer');
    const progressBar = document.getElementById('progressBar');
    const progressText = document.getElementById('progressText');
    
    const tabs = document.querySelectorAll('.tab');
    const panels = document.querySelectorAll('.list-panel');
    
    const highConfList = document.getElementById('highConfList');
    const cognitiveList = document.getElementById('cognitiveList');
    
    const countHighConf = document.getElementById('highConfCount');
    const countCognitive = document.getElementById('cognitiveCount');
    
    const searchHighConf = document.getElementById('searchHighConf');
    const searchCognitive = document.getElementById('searchCognitive');

    const modal = document.getElementById('detailsModal');
    const closeModal = document.getElementById('closeModal');

    // A lead may cross more than one escalation boundary. The analyzer emits
    // `EscalationCategories` (ordered, primary first); older JSON only carries
    // the singular `EscalationCategory`, so normalise both.
    function getEscalationCategories(item) {
        if (!item) return [];
        if (Array.isArray(item.EscalationCategories) && item.EscalationCategories.length) {
            return item.EscalationCategories.filter(Boolean);
        }
        return item.EscalationCategory ? [item.EscalationCategory] : [];
    }

    // Report Management Elements
    const reportsList = document.getElementById('reportsList');
    const uploadReportBtn = document.getElementById('uploadReportBtn');
    const reportFileInput = document.getElementById('reportFileInput');

    // New AI Elements
    const apiBtn = document.getElementById('openSettingsBtn');
    const apiModal = document.getElementById('apiModal');
    const apiKeyInput = document.getElementById('apiKeyInput');
    const apiStatus = document.getElementById('apiStatus');
    const saveApiBtn = document.getElementById('saveApiBtn');
    const tokensUsedStat = document.getElementById('tokensUsedStat');
    const costUsedStat = document.getElementById('costUsedStat');
    const modelSelect = document.getElementById('modelSelect');
    const providerSelect = document.getElementById('providerSelect');
    const providerHint = document.getElementById('providerHint');

    const triggerAIBtn = document.getElementById('triggerAIBtn');
    const tokenWarnModal = document.getElementById('tokenWarnModal');
    const warnCount = document.getElementById('warnCount');
    const warnTokens = document.getElementById('warnTokens');
    const proceedAiBtn = document.getElementById('proceedAiBtn');

    // Script UI Elements
    const scriptModal = document.getElementById('scriptModal');
    const downloadScriptBtn = document.getElementById('downloadScriptBtn');
    const closeScriptModal = document.getElementById('closeScriptModal');

    if (downloadScriptBtn) {
        downloadScriptBtn.addEventListener('click', () => {
            scriptModal.classList.remove('hidden');
        });
    }

    async function runEnrichStream(project, systemPermissions, onStatus, onProgress) {
        const res = await fetch('/api/enrich', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project: project, systemPermissions: !!systemPermissions })
        });
        if (!res.ok || !res.body) throw new Error('HTTP ' + res.status);
        const reader = res.body.getReader();
        const dec = new TextDecoder('utf-8');
        let buf = '';
        let pct = 5;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf('\n')) >= 0) {
                const line = buf.slice(0, idx).trim();
                buf = buf.slice(idx + 1);
                if (!line) continue;
                let m;
                try { m = JSON.parse(line); } catch { continue; }
                if (m.status) {
                    if (onStatus) onStatus(m.status);
                    pct = Math.min(88, pct + 7);
                    if (onProgress) onProgress(pct);
                } else if (m.step) {
                    pct = Math.min(92, pct + 5);
                    if (onProgress) onProgress(pct);
                } else if (m.done) {
                    if (onProgress) onProgress(100);
                    return m;
                }
            }
        }
        return null;
    }

    const runEnrichBtn = document.getElementById('runEnrichBtn');
    const enrichStatus = document.getElementById('enrichStatus');
    const enrichProgressWrap = document.getElementById('enrichProgressWrap');
    const enrichProgressBar = document.getElementById('enrichProgressBar');
    if (runEnrichBtn) {
        runEnrichBtn.addEventListener('click', async () => {
            const project = (projectSelect && projectSelect.value) ? projectSelect.value : '';
            runEnrichBtn.disabled = true;
            if (enrichProgressWrap) enrichProgressWrap.style.display = 'block';
            if (enrichProgressBar) enrichProgressBar.style.width = '5%';
            if (enrichStatus) enrichStatus.textContent = 'Starting enrichments...';
            try {
                const data = await runEnrichStream(project, true,
                    (s) => { if (enrichStatus) enrichStatus.textContent = s; },
                    (p) => { if (enrichProgressBar) enrichProgressBar.style.width = p + '%'; });
                if (enrichProgressWrap) enrichProgressWrap.style.display = 'none';
                if (data && data.success) {
                    const parts = (data.results || []).map(r => r.step + ' (' + r.seconds + 's)');
                    if (enrichStatus) enrichStatus.textContent = 'Done: ' + parts.join(', ');
                } else {
                    const bad = ((data && data.results) || []).filter(r => !r.ok).map(r => r.step + ': ' + (r.error || 'failed'));
                    if (enrichStatus) enrichStatus.textContent = 'Partial: ' + (bad.join('; ') || 'failed');
                }
            } catch (e) {
                if (enrichProgressWrap) enrichProgressWrap.style.display = 'none';
                if (enrichStatus) enrichStatus.textContent = 'Enrichment failed: ' + e.message;
            } finally {
                runEnrichBtn.disabled = false;
            }
        });
    }    // ── Misc scans (host-state context): Read Surfaces tab + sidebar shortcut ──
    const miscScanSelect = document.getElementById('miscScanSelect');
    const runMiscScanBtn = document.getElementById('runMiscScanBtn');
    const startMiscScanBtn = document.getElementById('startMiscScanBtn');
    const miscScanStatus = document.getElementById('miscScanStatus');
    const miscProgressWrap = document.getElementById('miscProgressWrap');
    const miscProgressBar = document.getElementById('miscProgressBar');
    const miscResults = document.getElementById('miscResults');
    const sidebarMiscScanBtn = document.getElementById('sidebarMiscScanBtn');

    function showMiscMenu() {
        if (!miscScanSelect || !startMiscScanBtn) return;
        miscScanSelect.style.display = 'inline-block';
        startMiscScanBtn.style.display = 'inline-block';
        miscScanSelect.focus();
    }

    function setMiscProgress(pct, visible) {
        if (miscProgressWrap) miscProgressWrap.style.display = visible ? 'block' : 'none';
        if (miscProgressBar) miscProgressBar.style.width = Math.max(0, Math.min(100, pct)) + '%';
    }

    function renderMiscTable(summary) {
        if (!miscResults) return;
        if (!summary || !summary.rows || !summary.rows.length) {
            miscResults.style.display = 'none';
            return;
        }
        const head = '<tr>' + summary.columns.map(c => '<th style="position:sticky;top:0;background:#121722;text-align:left;padding:4px 8px;font-size:0.72rem;">' + escapeHtml(c) + '</th>').join('') + '</tr>';
        const body = summary.rows.map(r => '<tr>' + r.map(v => '<td style="padding:4px 8px;border-top:1px solid var(--border);font-size:0.72rem;">' + escapeHtml(String(v === undefined || v === null ? '' : v)) + '</td>').join('') + '</tr>').join('');
        miscResults.innerHTML = '<div style="font-size:0.72rem;color:var(--text-muted);padding:0 0 4px 0;">' + escapeHtml(summary.kind || 'results') + ' (' + summary.rows.length + ' row(s))</div>' +
            '<table style="width:100%;border-collapse:collapse;">' + head + body + '</table>';
        miscResults.style.display = 'block';
    }

    if (miscScanSelect) {
        fetch('/api/misc-scans').then(r => r.json()).then(d => {
            if (!d.success) return;
            miscScanSelect.innerHTML = '';
            d.scans.forEach(s => {
                const opt = document.createElement('option');
                opt.value = s.id;
                const badge = s.autoOnUpload ? 'auto on upload' : (s.classification === 'enrichment' ? 'on demand' : 'scan');
                opt.textContent = s.title + ' [' + badge + ', ' + s.requiredPrivilege + ']';
                miscScanSelect.appendChild(opt);
            });
        }).catch(() => { miscScanSelect.innerHTML = '<option>Failed to load scans</option>'; });
    }

    if (runMiscScanBtn) {
        runMiscScanBtn.addEventListener('click', () => {
            if (!miscScanSelect || !startMiscScanBtn) return;
            const showing = miscScanSelect.style.display !== 'none';
            miscScanSelect.style.display = showing ? 'none' : 'inline-block';
            startMiscScanBtn.style.display = showing ? 'none' : 'inline-block';
            if (!showing) miscScanSelect.focus();
        });
    }

    if (sidebarMiscScanBtn) {
        sidebarMiscScanBtn.addEventListener('click', () => {
            const tab = document.querySelector('.tab[data-target="readSurfacesPanel"]');
            if (tab) tab.click();
            showMiscMenu();
        });
    }

    if (startMiscScanBtn) {
        startMiscScanBtn.addEventListener('click', async () => {
            const id = miscScanSelect ? miscScanSelect.value : '';
            const proj = (projectSelect && projectSelect.value) ? projectSelect.value : '';
            startMiscScanBtn.disabled = true;
            renderMiscTable(null);
            setMiscProgress(5, true);
            if (miscScanStatus) miscScanStatus.textContent = 'Starting ' + id + '...';
            try {
                const res = await fetch('/api/misc-scans/run', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: id, project: proj })
                });
                if (!res.ok || !res.body) {
                    const d = await res.json().catch(() => ({}));
                    if (miscScanStatus) miscScanStatus.textContent = 'Failed: ' + (d.error || ('HTTP ' + res.status));
                    setMiscProgress(0, false);
                    return;
                }
                const reader = res.body.getReader();
                const textDecoder = new TextDecoder('utf-8');
                let buffer = '';
                let pct = 10;
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    buffer += textDecoder.decode(value, { stream: true });
                    let idx;
                    while ((idx = buffer.indexOf('\n')) >= 0) {
                        const line = buffer.slice(0, idx).trim();
                        buffer = buffer.slice(idx + 1);
                        if (!line) continue;
                        let msg;
                        try { msg = JSON.parse(line); } catch { continue; }
                        if (msg.status) {
                            if (miscScanStatus) miscScanStatus.textContent = msg.status;
                            pct = Math.min(90, pct + 12);
                            setMiscProgress(pct, true);
                        } else if (msg.done) {
                            if (msg.success) {
                                setMiscProgress(100, true);
                                const m = msg.meta || {};
                                if (miscScanStatus) miscScanStatus.textContent = 'Done: ' + id + ' (' + (m.durationSec || '?') + 's, exit ' + (m.exitCode === undefined ? '?' : m.exitCode) + ')';
                                renderMiscTable(msg.summary);
                            } else {
                                setMiscProgress(100, true);
                                if (miscScanStatus) miscScanStatus.textContent = 'Failed: ' + (msg.error || id);
                            }
                        }
                    }
                }
            } catch (e) {
                if (miscScanStatus) miscScanStatus.textContent = 'Failed: ' + e.message;
                setMiscProgress(0, false);
            } finally { startMiscScanBtn.disabled = false; }
        });
    }
    // ── HID WPP ETL decode ─────────────────────────────────────────────────
    const wppEtlInput = document.getElementById('wppEtlInput');
    const wppDecodeBtn = document.getElementById('wppDecodeBtn');
    const wppStatus = document.getElementById('wppStatus');
    const wppPreview = document.getElementById('wppPreview');

    if (wppDecodeBtn) {
        wppDecodeBtn.addEventListener('click', async () => {
            if (!wppEtlInput || !wppEtlInput.files.length) {
                if (wppStatus) wppStatus.textContent = 'Choose an .etl first.';
                return;
            }
            const fd = new FormData();
            fd.append('etlFile', wppEtlInput.files[0]);
            wppDecodeBtn.disabled = true;
            if (wppStatus) wppStatus.textContent = 'Uploading ETL...';
            try {
                const res = await fetch('/api/wpp/decode', { method: 'POST', body: fd });
                if (!res.ok || !res.body) {
                    const d = await res.json().catch(() => ({}));
                    if (wppStatus) wppStatus.textContent = 'Failed: ' + (d.error || ('HTTP ' + res.status));
                    return;
                }
                const reader = res.body.getReader();
                const textDecoder = new TextDecoder('utf-8');
                let buffer = '';
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    buffer += textDecoder.decode(value, { stream: true });
                    let idx;
                    while ((idx = buffer.indexOf('\n')) >= 0) {
                        const line = buffer.slice(0, idx).trim();
                        buffer = buffer.slice(idx + 1);
                        if (!line) continue;
                        let msg;
                        try { msg = JSON.parse(line); } catch { continue; }
                        if (msg.status) {
                            if (wppStatus) wppStatus.textContent = msg.status;
                        } else if (msg.done) {
                            if (msg.success) {
                                const s = msg.summary || {};
                                if (wppStatus) wppStatus.textContent = 'Decoded: ' + (s.tmfCount || '?') + ' TMF(s), ' + ((msg.preview || []).length) + ' preview line(s).';
                                if (wppPreview) {
                                    wppPreview.style.display = 'block';
                                    wppPreview.textContent = (msg.preview || []).join('\n') || '(no hidclass/hidusb lines in the preview window)';
                                }
                            } else {
                                if (wppStatus) wppStatus.textContent = 'Failed: ' + (msg.error || 'decode failed');
                            }
                        }
                    }
                }
            } catch (e) {
                if (wppStatus) wppStatus.textContent = 'Failed: ' + e.message;
            } finally { wppDecodeBtn.disabled = false; }
        });
    }
    if (closeScriptModal) {
        closeScriptModal.addEventListener('click', () => {
            scriptModal.classList.add('hidden');
        });
    }
    
    // Auto-close modal when clicking outside
    scriptModal.addEventListener('click', (e) => {
        if(e.target === scriptModal) scriptModal.classList.add('hidden');
    });

    // Global Info Elements
    const globalInfoModal = document.getElementById('globalInfoModal');
    const infoIconBtn = document.getElementById('infoIconBtn');
    const closeGlobalInfoModal = document.getElementById('closeGlobalInfoModal');

    if (infoIconBtn) {
        infoIconBtn.addEventListener('click', () => {
            globalInfoModal.classList.remove('hidden');
        });
    }

    if (closeGlobalInfoModal) {
        closeGlobalInfoModal.addEventListener('click', () => {
            globalInfoModal.classList.add('hidden');
        });
    }
    
    globalInfoModal.addEventListener('click', (e) => {
        if(e.target === globalInfoModal) globalInfoModal.classList.add('hidden');
    });

    // Projects
    const projectSelect = document.getElementById('projectSelect');
    const newProjectBtn = document.getElementById('newProjectBtn');

    // State
    let dataHighConf = [];
    let dataCognitive = [];
    let cognitiveView = [];
    let activeModalItem = null;
    const AI_PROVIDER_INFO = {
        gemini:    { label: 'Gemini',   hint: 'Get a key at', link: 'https://aistudio.google.com/app/apikey', linkText: 'Google AI Studio', def: 'gemini-2.5-flash' },
        openai:    { label: 'OpenAI',   hint: 'Create a key at', link: 'https://platform.openai.com/api-keys', linkText: 'OpenAI API keys', def: 'gpt-4o-mini' },
        anthropic: { label: 'Claude',   hint: 'Create a key at', link: 'https://console.anthropic.com/settings/keys', linkText: 'Anthropic console', def: 'claude-sonnet-4-5' },
        deepseek:  { label: 'DeepSeek', hint: 'Create a key at', link: 'https://platform.deepseek.com/api_keys', linkText: 'DeepSeek platform', def: 'deepseek-chat' }
    };
    let aiProvider = localStorage.getItem('ai_provider') || 'gemini';
    let savedApiKey = localStorage.getItem('ai_api_key_' + aiProvider) || localStorage.getItem('gemini_api_key') || '';
    function updateProviderHint() {
        const info = AI_PROVIDER_INFO[aiProvider] || AI_PROVIDER_INFO.gemini;
        if (providerHint) {
            providerHint.innerHTML = info.hint + ' <a href="' + info.link + '" target="_blank" rel="noopener" style="color:var(--accent);">' + info.linkText + '</a>.';
        }
    }
    let tokensUsed = parseInt(localStorage.getItem('ai_tokens_used')) || 0;
    let costUsed = parseFloat(localStorage.getItem('ai_cost_usd')) || 0;

    function escapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function renderSafeMarkdownInline(text) {

        return escapeHtml(text)
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/`(.*?)`/g, '<code style="background:rgba(255,255,255,0.1); padding:2px 4px; border-radius:3px;">$1</code>');
    }

    // Minimal safe markdown renderer for research prompts / AI prompt preview.
    function renderMarkdownSafe(md) {
        const lines = String(md || '').split('\n');
        let html = '';
        let inCode = false;
        const inline = (s) => escapeHtml(s)
            .replace(/`([^`]+)`/g, '<code>$1</code>')
            .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
            .replace(/\*([^*]+)\*/g, '<em>$1</em>')
            .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
        const isTableRow = (s) => /^\|.*\|\s*$/.test(s.trim());
        const cells = (s) => s.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(x => x.trim());
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].replace(/\s+$/, '');
            if (/^```/.test(line)) {
                html += inCode ? '</code></pre>' : '<pre><code>';
                inCode = !inCode;
                continue;
            }
            if (inCode) { html += escapeHtml(line) + '\n'; continue; }
            if (!line.trim()) { html += '<div style="height:6px"></div>'; continue; }
            if (isTableRow(line)) {
                const rows = [];
                while (i < lines.length && isTableRow(lines[i])) { rows.push(lines[i]); i++; }
                i--;
                if (rows.length >= 2) {
                    html += '<table><thead><tr>' + cells(rows[0]).map(x => '<th>' + inline(x) + '</th>').join('') + '</tr></thead><tbody>';
                    for (let r = 2; r < rows.length; r++) {
                        html += '<tr>' + cells(rows[r]).map(x => '<td>' + inline(x) + '</td>').join('') + '</tr>';
                    }
                    html += '</tbody></table>';
                } else {
                    html += '<p>' + inline(rows[0] || '') + '</p>';
                }
                continue;
            }
            if (/^---+$/.test(line.trim())) { html += '<hr>'; continue; }
            const h = line.match(/^(#{1,4})\s+(.*)$/);
            if (h) { const lvl = h[1].length; html += '<h' + lvl + '>' + inline(h[2]) + '</h' + lvl + '>'; continue; }
            const li = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
            if (li) { html += '<div style="display:flex; gap:8px; margin:3px 0;"><span style="color:var(--accent);">&#8226;</span><span>' + inline(li[1]) + '</span></div>'; continue; }
            if (line.startsWith('> ')) { html += '<blockquote>' + inline(line.slice(2)) + '</blockquote>'; continue; }
            html += '<p>' + inline(line) + '</p>';
        }
        if (inCode) html += '</code></pre>';
        return html;
    }

    // Fetch models if connected
    function loadModels(provider, key) {
        if (!key) return;
        provider = provider || aiProvider;
        const preferredModel = localStorage.getItem('ai_model_' + provider);
        modelSelect.innerHTML = '<option>Loading models...</option>';
        fetch('/api/models', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ provider: provider, apiKey: key })
        }).then(r => r.json()).then(d => {
            if (d.success) {
                modelSelect.innerHTML = '';
                const def = (AI_PROVIDER_INFO[provider] || {}).def;
                d.models.forEach(m => {
                    const opt = document.createElement('option');
                    opt.value = m.id; opt.textContent = m.name;
                    if (preferredModel && m.id === preferredModel) {
                        opt.selected = true;
                    } else if (!preferredModel && def && m.id === def) {
                        opt.selected = true;
                    }
                    modelSelect.appendChild(opt);
                });
            } else {
                modelSelect.innerHTML = '<option>Failed to load models</option>';
            }
        }).catch(() => {
            modelSelect.innerHTML = '<option>Failed to load models</option>';
        });
    }

    modelSelect.addEventListener('change', (e) => {
        localStorage.setItem('ai_model_' + aiProvider, e.target.value);
    });

    if (providerSelect) {
        providerSelect.value = aiProvider;
        providerSelect.addEventListener('change', () => {
            aiProvider = providerSelect.value;
            localStorage.setItem('ai_provider', aiProvider);
            savedApiKey = localStorage.getItem('ai_api_key_' + aiProvider) || '';
            apiKeyInput.value = savedApiKey;
            updateProviderHint();
            if (savedApiKey) {
                apiStatus.textContent = "Connected";
                apiStatus.style.color = "#50fa7b";
                loadModels(aiProvider, savedApiKey);
            } else {
                apiStatus.textContent = "Missing Key";
                apiStatus.style.color = "#f03e3e";
                modelSelect.innerHTML = '<option>Awaiting Valid Key</option>';
            }
        });
    }

    // Init Logic
    updateProviderHint();
    if (savedApiKey) {
        apiStatus.textContent = "Connected";
        apiStatus.style.color = "#50fa7b";
        loadModels(aiProvider, savedApiKey);
    }
    tokensUsedStat.textContent = tokensUsed.toLocaleString();
    if (costUsedStat) costUsedStat.textContent = '$' + costUsed.toFixed(4);

    // Fetch available projects
    function loadProjects() {
        return fetch('/api/projects')
            .then(res => res.json())
            .then(data => {
                if (data.success && data.projects) {
                    const currentVal = projectSelect.value;
                    projectSelect.innerHTML = '';
                    data.projects.forEach(p => {
                        const opt = document.createElement('option');
                        opt.value = p; opt.textContent = p;
                        projectSelect.appendChild(opt);
                    });
                    if (data.projects.includes(currentVal)) {
                        projectSelect.value = currentVal;
                    } else if (data.projects.length) {
                        projectSelect.value = data.projects[0];
                    }
                }
            });
    }

    // Auto-load data for project
    function loadProjectData() {
        fetch('/api/auto-inject', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ project: projectSelect.value })
        })
        .then(res => res.json())
        .then(data => {
            if (data.success) renderData(data);
            if (typeof loadReports === 'function') loadReports();
        });
    }

    loadProjects().then(loadProjectData);

    projectSelect.addEventListener('change', loadProjectData);

    newProjectBtn.addEventListener('click', () => {
        const name = prompt("Enter new workspace/project name:");
        if (name && name.trim() !== '') {
            fetch('/api/projects', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ name: name.trim() })
            }).then(() => loadProjects()).then(() => {
                projectSelect.value = name.replace(/[^a-zA-Z0-9_-]/g, '_');
                loadProjectData();
            });
        }
    });

    const deleteProjectBtn = document.getElementById('deleteProjectBtn');
    if (deleteProjectBtn) {
        deleteProjectBtn.addEventListener('click', () => {
            const currentProj = projectSelect.value;
            if (currentProj.toLowerCase() === 'default_project') {
                return alert("The Default_Project workspace acts as the master fallback frame and cannot be permanently deleted.");
            }
            if (confirm(`Permanently destroy workspace '${currentProj}' and all its extracted leads / AI reports?`)) {
                fetch('/api/projects', {
                    method: 'DELETE',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ name: currentProj })
                }).then(res => res.json()).then(data => {
                    if (data.success) {
                        loadProjects().then(() => loadProjectData());
                    } else if (data.error) {
                        alert("Error: " + data.error);
                    }
                });
            }
        });
    }

    // Tab Switching
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            panels.forEach(p => p.classList.remove('active'));
            tab.classList.add('active');
            document.getElementById(tab.dataset.target).classList.add('active');
            if (tab.dataset.target === 'readSurfacesPanel') { loadReadSurfaces(); }
        });
    });

    // ── Read Surfaces tab ────────────────────────────────────────────────
    const rsFrame = document.getElementById('readSurfacesFrame');
    const rsProjectName = document.getElementById('rsProjectName');
    const rsStatus = document.getElementById('rsStatus');

    function loadReadSurfaces() {
        const proj = (projectSelect && projectSelect.value) ? projectSelect.value : '';
        if (rsProjectName) rsProjectName.textContent = proj || '(none)';
        if (rsFrame) rsFrame.src = '/read-surfaces.html?v=2' + (proj ? '&project=' + encodeURIComponent(proj) : '');
    }

    const rsRunBtn = document.getElementById('rsRunEnrichBtn');
    if (rsRunBtn) {
        rsRunBtn.addEventListener('click', async () => {
            const proj = (projectSelect && projectSelect.value) ? projectSelect.value : '';
            rsRunBtn.disabled = true;
            if (rsStatus) rsStatus.textContent = 'Starting enrichments...';
            try {
                const d = await runEnrichStream(proj, true, (s) => { if (rsStatus) rsStatus.textContent = s; });
                if (rsStatus) rsStatus.textContent = (d && d.success)
                    ? 'Enrichments complete.'
                    : 'Partial: ' + (((d && d.results) || []).filter(r => !r.ok).map(r => r.step).join(', ') || 'failed');
                loadReadSurfaces();
            } catch (e) {
                if (rsStatus) rsStatus.textContent = 'Failed: ' + e.message;
            } finally { rsRunBtn.disabled = false; }
        });
    }

    const rsReBtn = document.getElementById('rsReanalyzeBtn');
    if (rsReBtn) {
        rsReBtn.addEventListener('click', async () => {
            const proj = (projectSelect && projectSelect.value) ? projectSelect.value : '';
            rsReBtn.disabled = true;
            if (rsStatus) rsStatus.textContent = 'Re-analyzing...';
            try {
                const res = await fetch('/api/reanalyze', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ project: proj })
                });
                const d = await res.json();
                if (rsStatus) rsStatus.textContent = d.success ? ('Re-analyzed: ' + d.leads + ' lead(s).') : ('Failed: ' + d.error);
                loadReadSurfaces();
            } catch (e) {
                if (rsStatus) rsStatus.textContent = 'Failed: ' + e.message;
            } finally { rsReBtn.disabled = false; }
        });
    }

    // Drag and Drop Logic
    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) {
            handleFileUpload(e.dataTransfer.files[0]);
        }
    });

    dropZone.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length) handleFileUpload(e.target.files[0]);
    });

    function handleFileUpload(file) {
        const formData = new FormData();
        formData.append('reportFile', file);
        formData.append('project', projectSelect.value);

        const isCsv = file.name.toLowerCase().endsWith('.csv');
        const isPml = file.name.toLowerCase().endsWith('.pml');
        
        if (isPml) {
            prompt(
                "Sysinternals .PML binary traces must be converted to .CSV before analysis. Open Procmon (File -> Save As CSV), or run this terminal command:",
                `procmon.exe /AcceptEula /Quiet /OpenLog "${file.name}" /SaveAs "${file.name.replace('.pml', '.csv')}"`
            );
            return;
        }
        
        loadingOverlay.classList.remove('hidden');
        dropZone.classList.add('hidden'); // Hide drag box so loading UI natively slots into view
        if (isCsv) {
            loadingMsg.textContent = "Running Offline Analysis Engine...";
            progressContainer.classList.remove('hidden');
            progressBar.style.width = '0%';
            progressText.textContent = 'Initializing engine...';
            
            const xhr = new XMLHttpRequest();
            xhr.open('POST', '/api/upload', true);

            // 1. Physical Trace File Upload Progress
            xhr.upload.onprogress = (e) => {
                if (e.lengthComputable) {
                    const pct = (e.loaded / e.total) * 100;
                    progressBar.style.width = pct + '%';
                    const mbLoaded = (e.loaded / (1024*1024)).toFixed(1);
                    const mbTotal  = (e.total / (1024*1024)).toFixed(1);
                    progressText.textContent = `Uploading Trace: ${mbLoaded} MB / ${mbTotal} MB...`;
                }
            };

            let buffer = "";
            let processedLength = 0;

            // 2. Server-Sent Events from NodeJS execution stream
            const processChunkStream = (isFinalFlush) => {
                const chunk = xhr.responseText.substring(processedLength);
                processedLength = xhr.responseText.length;
                
                buffer += chunk;
                let lines = buffer.split('\n');
                
                if (!isFinalFlush) {
                    buffer = lines.pop(); // keep last incomplete string in buffer if still streaming
                } else {
                    buffer = ""; // flush entirely
                }

                for (const line of lines) {
                    if (!line.trim()) continue;
                    try {
                        const payload = JSON.parse(line.trim());
                        if (payload.type === 'progress') {
                            const pct = (payload.current / payload.total) * 100;
                            progressBar.style.width = pct + '%';
                            progressText.textContent = payload.label 
                                ? `${payload.label} ${payload.current.toLocaleString()} / ${payload.total.toLocaleString()}...`
                                : `Parsed ${payload.current.toLocaleString()} / ${payload.total.toLocaleString()} lines...`;
                        }
                        else if (payload.success) {
                            // Final payload received!
                            loadingOverlay.classList.add('hidden');
                            dropZone.classList.remove('hidden');
                            progressContainer.classList.add('hidden');
                            renderData(payload);
                        }
                        else if (payload.status) {
                            // Status event
                            progressText.textContent = payload.message;
                        }
                        else if (payload.error) {
                            loadingOverlay.classList.add('hidden');
                            dropZone.classList.remove('hidden');
                            alert("Error: " + payload.error);
                        }
                    } catch(e) {} // ignore split malforms
                }
            };

            xhr.onprogress = () => processChunkStream(false);
            xhr.onload     = () => processChunkStream(true);

            xhr.onerror = () => {
                loadingOverlay.classList.add('hidden');
                dropZone.classList.remove('hidden');
                alert("Error processing upload");
            };

            xhr.send(formData);

        } else {
            loadingMsg.textContent = "Injecting JSON Feed...";
            progressContainer.classList.add('hidden');
            
            fetch('/api/upload', {
                method: 'POST',
                body: formData
            })
            .then(res => res.json())
            .then(data => {
                loadingOverlay.classList.add('hidden');
                dropZone.classList.remove('hidden');
                if (data.error) return alert(data.error);
                if (data.isRawJson) {
                    if (data.data.length && data.data[0].DetailedReason) renderData({ highConfidence: data.data, cognitiveQueue: [] });
                    else if (data.data.length && data.data[0].Hint) renderData({ highConfidence: [], cognitiveQueue: data.data });
                } else if (data.success) {
                    renderData(data);
                }
            })
            .catch(err => {
                loadingOverlay.classList.add('hidden');
                dropZone.classList.remove('hidden');
                alert("Error processing upload");
            });
        }
    }

    // Render Logic
    function renderData(apiData) {
        if (apiData.highConfidence) {
            dataHighConf = apiData.highConfidence.map((item, index) => ({...item, OrigIdx: index, _isHighConf: true}));
        } else {
            dataHighConf = [];
        }

        if (apiData.cognitiveQueue) {
            dataCognitive = apiData.cognitiveQueue.map((item, index) => ({...item, OrigIdx: index}));
        } else {
            dataCognitive = [];
        }
        cognitiveView = [...dataCognitive];

        countHighConf.textContent = dataHighConf.length;
        countCognitive.textContent = dataCognitive.length;

        applyHighConfFilters();
        renderList(cognitiveList, dataCognitive, true);

        // Notify analytics panel
        document.dispatchEvent(new CustomEvent('analyticsDataReady', {
            detail: { hc: dataHighConf, cog: dataCognitive }
        }));
    }

    function renderList(container, data, isCognitive) {
        container.innerHTML = '';
        if (!data || data.length === 0) {
            container.innerHTML = `<div class="empty-state">No leads available.</div>`;
            return;
        }

        // Limit to 10000 items max for frontend performance (safely renders huge lists without truncating Gemini animation hooks)
        const renderBlock = data.slice(0, 10000);

        renderBlock.forEach((item, index) => {
            const div = document.createElement('div');
            div.className = 'lead-item';
            if (isCognitive) {
                div.id = `cog-item-${item.OrigIdx}`;
            } else {
                div.id = `high-item-${item.OrigIdx}`;
            }
            
            const severityClass = escapeHtml(item.Severity ? item.Severity.toLowerCase() : 'medium');
            const displaySeverity = escapeHtml(isCognitive && item.Severity ? item.Severity : isCognitive ? 'Cognitive Target' : item.Severity);

            const cats = getEscalationCategories(item);
            const primaryCat = cats[0] || '';
            const extraCats = cats.length > 1
                ? `<span title="${escapeHtml(cats.join(' > '))}" style="background:rgba(245,159,0,0.10); color:#f59f00; padding:1px 6px; border-radius:3px; font-size:0.68rem; font-family:monospace; margin-left:4px; opacity:0.8;">+${cats.length - 1}</span>`
                : '';
            const catBadge = primaryCat
                ? `<span style="background:rgba(245,159,0,0.15); color:#f59f00; padding:1px 7px; border-radius:3px; font-size:0.7rem; font-family:monospace; margin-left:6px;">${escapeHtml(primaryCat)}</span>${extraCats}`
                : '';
            div.innerHTML = `
                <div class="badge ${severityClass}">${displaySeverity}</div>
                <div class="item-details">
                    <span class="item-type">${escapeHtml(item.Type || 'Ambiguous Signature')}${catBadge}${(/\[VERDICT:/.test(String(item.Hint || '')) || /\[VERDICT:/.test(String(item.DetailedReason || ''))) ? '<span class="badge" style="background:rgba(80,250,123,0.2);color:#50fa7b;border:1px solid #50fa7b;margin-left:6px;">AI Analyzed</span>' : ''}${item.MirrorSignature === true ? '<span class="badge" style="background:rgba(122,162,247,0.2);color:#7aa2f7;border:1px solid #7aa2f7;margin-left:6px;">Key-state mirror</span>' : ''}${item.ReadableByLowPriv === true ? '<span class="badge" style="background:rgba(245,159,0,0.18);color:#f59f00;border:1px solid #f59f00;margin-left:6px;">Readable by Low IL</span>' : ''}</span>
                    <span class="item-path">${escapeHtml(item.Path)}</span>
                </div>
            `;

            div.addEventListener('click', () => openModal(item, isCognitive));
            container.appendChild(div);
        });

        // Toggle AI button visibility
        if (isCognitive && data.length > 0) {
            triggerAIBtn.classList.remove('hidden');
        } else if (isCognitive) {
            triggerAIBtn.classList.add('hidden');
        }
    }

    // Modal Details
    function openModal(item, isCognitive) {
        document.getElementById('modalType').textContent = item.Type || 'Ambiguous Signature';
        
        const sevBadge = document.getElementById('modalSeverity');
        sevBadge.textContent = isCognitive ? 'AGENT REVIEW REQUIRED' : item.Severity;
        sevBadge.className = 'badge ' + (item.Severity ? item.Severity.toLowerCase() : 'medium');
        
        document.getElementById('modalPath').textContent = item.Path;
        
        const procsContainer = document.getElementById('modalProcesses');
        procsContainer.innerHTML = '';
        (item.Processes || "").split(',').forEach(p => {
            const trimmed = p.trim();
            if (trimmed) {
                const span = document.createElement('span');
                span.className = 'process-tag';
                span.textContent = trimmed;
                procsContainer.appendChild(span);
            }
        });

        if (isCognitive) {
            document.getElementById('modalReason').innerHTML = `<strong>Agent Hint:</strong> ${escapeHtml(item.Hint)}`;
        } else if (item.Hint) {
            document.getElementById('modalReason').innerHTML = `<strong>Rule Matched:</strong> ${escapeHtml(item.DetailedReason)}<br><br><strong>AI Analysis:</strong> ${escapeHtml(item.Hint)}`;
        } else {
            document.getElementById('modalReason').innerHTML = `<strong>Rule Matched:</strong> ${escapeHtml(item.DetailedReason)}`;
        }

        // Effective principal (LPE prompt §6 — whose NTLM hits the wire)
        const effPrinEl = document.getElementById('modalEffectivePrincipal');
        if (effPrinEl) {
            if (item.EffectivePrincipal) {
                effPrinEl.style.display = 'block';
                effPrinEl.innerHTML = '<strong style="color:var(--accent);">Effective Principal:</strong> ' + escapeHtml(item.EffectivePrincipal);
            } else {
                effPrinEl.style.display = 'none';
            }
        }

        // Suggested research prompt (matches by ExploitPrimitive, falls back to LPE)
        if (typeof refreshModalResearchPrompt === 'function') {
            refreshModalResearchPrompt(item);
        }

        if (item.Timestamp || item.TraceFile || item.Operation) {
            document.getElementById('modalMetadataGroup').style.display = 'block';
            document.getElementById('modalTrace').textContent = item.TraceFile || 'N/A';
            document.getElementById('modalTime').textContent = item.Timestamp || 'N/A';
            document.getElementById('modalOp').textContent = (item.Operation || 'N/A') + (item.OperationDirection ? ' (' + item.OperationDirection + ')' : '');
            document.getElementById('modalResult').textContent = item.Result || 'N/A';
            document.getElementById('modalIntegrity').textContent = item.Integrity || 'Unknown';
            document.getElementById('modalImpersonation').textContent = item.Impersonating || 'Unknown';
            document.getElementById('modalDetail').textContent = item.Detail || 'None';
            
            // New exploit context fields
            var extraCtx = document.getElementById('modalExploitContext');
            if (extraCtx) {
                if (item.ExploitPrimitive || item.SqosLevel) {
                    extraCtx.style.display = 'block';
                    extraCtx.innerHTML = '';
                    if (item.ExploitPrimitive) extraCtx.innerHTML += '<div class="modal-row"><span>Exploit Primitive</span><strong>' + escapeHtml(item.ExploitPrimitive) + '</strong></div>';
                    if (item.SqosLevel) extraCtx.innerHTML += '<div class="modal-row"><span>SQOS Level</span><strong>' + escapeHtml(item.SqosLevel) + '</strong></div>';
                    if (item.OperationDirection) extraCtx.innerHTML += '<div class="modal-row"><span>Operation Direction</span><strong>' + escapeHtml(item.OperationDirection) + '</strong></div>';
                } else {
                    extraCtx.style.display = 'none';
                }
            }

            // Escalation-category context (rev 3, multi-tag)
            var escCtx = document.getElementById('modalEscalationContext');
            if (escCtx) {
                const escCats = getEscalationCategories(item);
                if (escCats.length || item.WritableFrom) {
                    escCtx.style.display = 'block';
                    escCtx.innerHTML = '';
                    if (escCats.length) {
                        const ordered = escCats.map((c, i) => i === 0 ? `${escapeHtml(c)} <span style="font-size:0.7rem; opacity:0.7;">(primary)</span>` : escapeHtml(c)).join(' &rarr; ');
                        escCtx.innerHTML += '<div class="modal-row"><span style="color:#f59f00;">Escalation Boundaries</span><strong>' + ordered + '</strong></div>';
                    }
                    if (item.WritableFrom)       escCtx.innerHTML += '<div class="modal-row"><span style="color:#f59f00;">Writable From</span><strong>' + escapeHtml(item.WritableFrom) + '</strong></div>';
                    if (item.IntegrityLabel)     escCtx.innerHTML += '<div class="modal-row"><span style="color:#f59f00;">Integrity Label</span><strong>' + escapeHtml(item.IntegrityLabel) + '</strong></div>';
                    if (typeof item.WritableByLowPriv !== 'undefined' || typeof item.WritableByMediumILAdmin !== 'undefined' || typeof item.WritableByHighILAdmin !== 'undefined') {
                        var marks = [];
                        if (item.WritableByLowPriv)        marks.push('Low');
                        if (item.WritableByMediumILAdmin)  marks.push('MedIL Admin');
                        if (item.WritableByHighILAdmin)    marks.push('HighIL Admin');
                        escCtx.innerHTML += '<div class="modal-row"><span style="color:#f59f00;">Writable by</span><strong>' + (marks.join(', ') || 'none') + '</strong></div>';
                    }
                } else {
                    escCtx.style.display = 'none';
                }
            }
        } else {
            document.getElementById('modalMetadataGroup').style.display = 'none';
        }

        const singleAnalyzeBtn = document.getElementById('singleAnalyzeBtn');
        if (
            (isCognitive && (!item.Severity || item.Severity === 'Cognitive Target' || !item.Severity.length)) ||
            (!isCognitive) 
        ) {
            singleAnalyzeBtn.classList.remove('hidden');
            activeModalItem = item;
        } else {
            singleAnalyzeBtn.classList.add('hidden');
            activeModalItem = null;
        }

        modal.classList.remove('hidden');
    }

    closeModal.addEventListener('click', () => modal.classList.add('hidden'));
    modal.addEventListener('click', (e) => {
        if(e.target === modal) modal.classList.add('hidden');
    });

    // Search + filter logic for the high-confidence panel.
    const categoryFilter    = document.getElementById('categoryFilter');
    const perspectiveFilter = document.getElementById('perspectiveFilter');
    const mirrorOnlyFilter  = document.getElementById('mirrorOnlyFilter');

    function applyHighConfFilters() {
        const query = (searchHighConf.value || '').toLowerCase();
        const cat   = (categoryFilter && categoryFilter.value)    || '';
        const persp = (perspectiveFilter && perspectiveFilter.value) || '';
        const filtered = dataHighConf.filter(d => {
            const matchesQuery = !query || (
                (d.Path || "").toLowerCase().includes(query) ||
                (d.Processes || "").toLowerCase().includes(query) ||
                (d.Type || "").toLowerCase().includes(query) ||
                (d.ExploitPrimitive || "").toLowerCase().includes(query)
            );
            const matchesCat   = !cat   || getEscalationCategories(d).includes(cat);
            const matchesPersp = !persp || d.WritableFrom === persp;
            const matchesMirror = !mirrorOnlyFilter || !mirrorOnlyFilter.checked || d.MirrorSignature === true;
            return matchesQuery && matchesCat && matchesPersp && matchesMirror;
        });
        renderList(highConfList, filtered, false);
    }
    searchHighConf.addEventListener('input', applyHighConfFilters);
    if (categoryFilter)    categoryFilter.addEventListener('change', applyHighConfFilters);
    if (perspectiveFilter) perspectiveFilter.addEventListener('change', applyHighConfFilters);
    if (mirrorOnlyFilter)  mirrorOnlyFilter.addEventListener('change', applyHighConfFilters);

    const searchStatsCog = document.getElementById('searchStatsCog');
    const clearSearchCog = document.getElementById('clearSearchCog');

    searchCognitive.addEventListener('input', (e) => {
        const query = e.target.value.toLowerCase();
        cognitiveView = dataCognitive.filter(d => 
            (d.Path || "").toLowerCase().includes(query) || 
            (d.Processes || "").toLowerCase().includes(query)
        );
        renderList(cognitiveList, cognitiveView, true);
        
        if (query.trim().length > 0) {
            searchStatsCog.style.display = 'inline';
            clearSearchCog.classList.remove('hidden');
            searchStatsCog.textContent = `Showing ${cognitiveView.length} / ${dataCognitive.length} Results`;
        } else {
            searchStatsCog.style.display = 'none';
            clearSearchCog.classList.add('hidden');
        }
    });

    clearSearchCog.addEventListener('click', () => {
        searchCognitive.value = '';
        cognitiveView = [...dataCognitive];
        renderList(cognitiveList, cognitiveView, true);
        searchStatsCog.style.display = 'none';
        clearSearchCog.classList.add('hidden');
    });

    // --- REPORTS MANAGEMENT ---
    function loadReports() {
        fetch('/api/reports', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ project: projectSelect.value })
        })
        .then(r => r.json())
        .then(data => {
            if (!data.success || data.reports.length === 0) {
                reportsList.innerHTML = '<div class="empty-state">No .md reports loaded for this workspace.</div>';
                return;
            }
            reportsList.innerHTML = '';
            data.reports.forEach(r => {
                const rcard = document.createElement('div');
                rcard.style.background = 'var(--bg-card)';
                rcard.style.padding = '15px';
                rcard.style.borderRadius = '8px';
                rcard.style.border = '1px solid var(--border)';
                
                const title = document.createElement('h4');
                title.textContent = r.file;
                title.style.margin = '0 0 12px 0';
                title.style.color = 'var(--text-main)';
                
                const findingsDiv = document.createElement('div');
                findingsDiv.style.display = 'flex';
                findingsDiv.style.flexDirection = 'column';
                findingsDiv.style.gap = '8px';
                
                r.findings.forEach(find => {
                    const frow = document.createElement('div');
                    frow.style.display = 'flex';
                    frow.style.alignItems = 'flex-start';
                    frow.style.gap = '10px';
                    frow.style.padding = '10px';
                    frow.style.borderRadius = '4px';
                    frow.style.background = find.checked ? 'rgba(80, 250, 123, 0.05)' : 'rgba(0,0,0,0.2)';
                    frow.style.borderLeft = find.checked ? '3px solid #50fa7b' : '3px solid var(--border)';
                    
                    const chk = document.createElement('input');
                    chk.type = 'checkbox';
                    chk.checked = find.checked;
                    chk.style.marginTop = '4px';
                    chk.style.cursor = 'pointer';
                    
                    const txtBlock = document.createElement('div');
                    const pMain = document.createElement('div');
                    pMain.style.fontWeight = '600';
                    pMain.style.fontSize = '0.9rem';
                    // Escape HTML first and render safe inline Markdown
                    pMain.innerHTML = renderSafeMarkdownInline(find.text);
                    
                    const pSub = document.createElement('div');
                    pSub.style.fontSize = '0.8rem';
                    pSub.style.color = 'var(--text-muted)';
                    pSub.style.marginTop = '5px';
                    pSub.innerHTML = (find.details || []).map(renderSafeMarkdownInline).join('<br>');
                    
                    txtBlock.appendChild(pMain);
                    if (find.details.length > 0) txtBlock.appendChild(pSub);
                    
                    chk.addEventListener('change', () => {
                       fetch('/api/toggle-report', {
                           method: 'POST',
                           headers: { 'Content-Type': 'application/json' },
                           body: JSON.stringify({
                               project: projectSelect.value,
                               file: r.file,
                               lineIndex: find.id,
                               checkState: chk.checked
                           })
                       }).then(() => loadReports());
                    });
                    
                    frow.appendChild(chk);
                    frow.appendChild(txtBlock);
                    findingsDiv.appendChild(frow);
                });
                
                rcard.appendChild(title);
                rcard.appendChild(findingsDiv);
                reportsList.appendChild(rcard);
            });
        });
    }

    uploadReportBtn.addEventListener('click', () => reportFileInput.click());
    reportFileInput.addEventListener('change', (e) => {
        if (e.target.files.length) {
            const formData = new FormData();
            formData.append('reportFile', e.target.files[0]);
            formData.append('project', projectSelect.value);
            
            fetch('/api/upload-report', { method: 'POST', body: formData })
            .then(r => r.json())
            .then(d => {
                if (d.success) loadReports();
                else alert(d.error);
            });
        }
    });

    // API MODALS & SAVING
    apiBtn.addEventListener('click', () => {
        if (providerSelect) providerSelect.value = aiProvider;
        apiKeyInput.value = savedApiKey;
        updateProviderHint();
        apiModal.classList.remove('hidden');
    });
    
    document.getElementById('closeApiModal').addEventListener('click', () => {
        apiModal.classList.add('hidden');
    });

    saveApiBtn.addEventListener('click', () => {
        const key = apiKeyInput.value.trim();
        if (key) {
            localStorage.setItem('ai_api_key_' + aiProvider, key);
            savedApiKey = key;
            apiStatus.textContent = "Connected";
            apiStatus.style.color = "#50fa7b";
            loadModels(aiProvider, key);
        } else {
            localStorage.removeItem('ai_api_key_' + aiProvider);
            savedApiKey = '';
            apiStatus.textContent = "Missing Key";
            apiStatus.style.color = "#f03e3e";
            modelSelect.innerHTML = '<option>Awaiting Valid Key</option>';
        }
        apiModal.classList.add('hidden');
    });

    // AI STREAMING ORCHESTRATION
    let aiAnalysisQueue = [];
    // Prompt preview + host-context mode for the confirmation modal.
    const promptPreviewEl = document.getElementById('promptPreview');
    const promptMetaEl = document.getElementById('promptMeta');
    const ctxFullNoteEl = document.getElementById('ctxFullNote');
    let promptPreviewTokens = 0;

    // A re-analysis must not see the previous AI verdict (it would anchor the new answer).
    function stripPriorAnalysis(item) {
        const isAi = (v) => /\[VERDICT:/.test(String(v || ''));
        const copy = { ...item };
        if (isAi(copy.Hint) || isAi(copy.DetailedReason)) {
            copy.Hint = copy._origHint !== undefined ? copy._origHint : '';
            copy.DetailedReason = copy._origDetailedReason !== undefined ? copy._origDetailedReason : '';
        }
        delete copy._origHint;
        delete copy._origDetailedReason;
        return copy;
    }
    function getCtxMode() {
        const el = document.querySelector('input[name="ctxMode"]:checked');
        return el ? el.value : 'compact';
    }

    async function loadPromptPreview() {
        if (!aiAnalysisQueue || !aiAnalysisQueue.length) return;
        const mode = getCtxMode();
        if (promptMetaEl) promptMetaEl.textContent = 'building...';
        try {
            const res = await fetch('/api/preview-prompt', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    queue: aiAnalysisQueue,
                    project: (projectSelect && projectSelect.value) ? projectSelect.value : '',

                    contextMode: mode
                })
            });
            const d = await res.json();
            if (!d.success) { if (promptMetaEl) promptMetaEl.textContent = 'preview failed'; return; }
            if (promptPreviewEl) promptPreviewEl.innerHTML = renderMarkdownSafe(d.prompt);
            if (promptMetaEl) promptMetaEl.textContent = '(' + d.chars.toLocaleString() + ' chars, ~' + d.approxTokens.toLocaleString() + ' tokens, ' + d.chunkSize + ' item(s))';
            if (warnTokens) warnTokens.textContent = '~ ' + d.approxTokens.toLocaleString();
            promptPreviewTokens = d.approxTokens;
            if (ctxFullNoteEl) {
                ctxFullNoteEl.textContent = d.full.tooLarge
                    ? '(full ~' + d.full.approxTokens.toLocaleString() + ' tokens - too large, compact recommended)'
                    : '(full ~' + d.full.approxTokens.toLocaleString() + ' tokens)';
            }
        } catch (e) {
            if (promptMetaEl) promptMetaEl.textContent = 'preview failed: ' + e.message;
        }
    }

    document.querySelectorAll('input[name="ctxMode"]').forEach(r => {
        r.addEventListener('change', () => loadPromptPreview());
    });

    triggerAIBtn.addEventListener('click', () => {
        if (!savedApiKey) {
            alert("You must configure an AI provider API key in the settings first!");
            document.getElementById('openSettingsBtn').click();
            return;
        }

        aiAnalysisQueue = [...cognitiveView]; // Use filtered items
        const count = aiAnalysisQueue.length;
        if (count > 0) {
            document.getElementById('warnCount').textContent = count.toLocaleString();
            
            const selEl = document.getElementById('modelSelect');
            const modelName = selEl.options[selEl.selectedIndex] ? selEl.options[selEl.selectedIndex].text : (AI_PROVIDER_INFO[aiProvider] || {label:'AI'}).label;
            document.getElementById('warnModelName').textContent = modelName;
            
            const estTokens = count * 140;
            document.getElementById('warnTokens').textContent = "~ " + estTokens.toLocaleString();
            document.getElementById('tokenWarnModal').classList.remove('hidden');
            loadPromptPreview();
        }
    });

    document.getElementById('singleAnalyzeBtn').addEventListener('click', () => {
        if (!savedApiKey) {
            alert("You must configure an AI provider API key in the settings first!");
            document.getElementById('openSettingsBtn').click();
            return;
        }
        if (activeModalItem) {
            aiAnalysisQueue = [activeModalItem];
            document.getElementById('detailsModal').classList.add('hidden');
            
            const selEl = document.getElementById('modelSelect');
            const modelName = selEl.options[selEl.selectedIndex] ? selEl.options[selEl.selectedIndex].text : (AI_PROVIDER_INFO[aiProvider] || {label:'AI'}).label;
            document.getElementById('warnModelName').textContent = modelName;
            
            document.getElementById('warnCount').textContent = "1";
            document.getElementById('warnTokens').textContent = "~ 140";
            document.getElementById('tokenWarnModal').classList.remove('hidden');
            loadPromptPreview();
        }
    });

    document.getElementById('closeWarnModal').addEventListener('click', () => {
        document.getElementById('tokenWarnModal').classList.add('hidden');
    });

    // ─── RESEARCH PROMPTS ─────────────────────────────────────────────────
    const promptSelect      = document.getElementById('promptSelect');
    const promptCardList    = document.getElementById('promptCardList');
    const promptViewer      = document.getElementById('promptViewer');
    const promptViewerTitle = document.getElementById('promptViewerTitle');
    const promptViewerFile  = document.getElementById('promptViewerFile');
    const promptBody        = document.getElementById('promptBody');
    const promptCopyBtn     = document.getElementById('promptCopyBtn');
    const promptDownloadBtn = document.getElementById('promptDownloadBtn');
    let researchPromptCatalog = [];
    let activePromptContent   = '';
    let activePromptFilename  = '';

    function renderPromptCards(catalog) {
        promptCardList.innerHTML = '';
        if (!catalog || catalog.length === 0) {
            promptCardList.innerHTML = '<div class="empty-state">No research prompts registered on the server.</div>';
            return;
        }
        catalog.forEach(p => {
            const card = document.createElement('div');
            card.style.background = 'var(--bg-card)';
            card.style.border = '1px solid var(--border)';
            card.style.borderRadius = '8px';
            card.style.padding = '14px';
            card.style.cursor = 'pointer';
            card.style.transition = 'border-color 0.15s, transform 0.1s';

            const status = p.available
                ? '<span style="color:#50fa7b; font-size:0.78rem;">●</span>'
                : '<span style="color:#f03e3e; font-size:0.78rem;" title="File missing on disk">●</span>';

            const primChips = (p.primitives || []).map(x =>
                '<span style="background:rgba(94,106,210,0.15); color:var(--accent); padding:2px 8px; border-radius:3px; font-size:0.72rem; margin-right:4px; display:inline-block; margin-bottom:4px; font-family: monospace;">' + x + '</span>'
            ).join('');

            card.innerHTML =
                '<div style="display:flex; justify-content:space-between; align-items:flex-start; gap:10px;">' +
                '  <div style="flex:1; min-width:0;">' +
                '    <div style="font-weight:600; font-size:1rem; color:var(--text-main);">' + status + ' ' + p.title + '</div>' +
                '    <div style="font-size:0.82rem; color:var(--text-muted); margin-top:6px; line-height:1.5;">' + p.description + '</div>' +
                '    <div style="margin-top:10px;">' + primChips + '</div>' +
                '  </div>' +
                '  <div style="font-size:0.7rem; color:var(--text-muted); font-family: monospace;">' + p.file + '</div>' +
                '</div>';

            card.addEventListener('mouseenter', () => { card.style.borderColor = 'var(--accent)'; });
            card.addEventListener('mouseleave', () => { card.style.borderColor = 'var(--border)'; });
            card.addEventListener('click', () => loadPrompt(p.id));

            promptCardList.appendChild(card);
        });
    }

    function loadPromptCatalog() {
        return fetch('/api/research-prompts')
            .then(r => r.json())
            .then(data => {
                if (!data.success) return;
                researchPromptCatalog = data.prompts || [];
                promptSelect.innerHTML = '';
                const opt0 = document.createElement('option');
                opt0.value = '';
                opt0.textContent = '— Select prompt —';
                promptSelect.appendChild(opt0);
                researchPromptCatalog.forEach(p => {
                    const opt = document.createElement('option');
                    opt.value = p.id;
                    opt.textContent = p.title + (p.available ? '' : ' (file missing)');
                    promptSelect.appendChild(opt);
                });
                renderPromptCards(researchPromptCatalog);
            })
            .catch(() => {
                promptSelect.innerHTML = '<option>Failed to load</option>';
                promptCardList.innerHTML = '<div class="empty-state">Failed to load research prompts.</div>';
            });
    }

    const promptModal       = document.getElementById('promptModal');
    const promptModalTitle  = document.getElementById('promptModalTitle');
    const promptModalFile   = document.getElementById('promptModalFile');
    const promptModalBadge  = document.getElementById('promptModalBadge');
    const promptModalBody   = document.getElementById('promptModalBody');
    const promptModalCopy   = document.getElementById('promptModalCopy');
    const promptModalDownload = document.getElementById('promptModalDownload');

    function buildLeadContextMd(item, tracePath) {
        const rows = [];
        const add = (k, v) => {
            if (v === undefined || v === null || String(v).trim() === '') return;
            rows.push('| ' + k + ' | ' + String(v).replace(/\|/g, '\\|') + ' |');
        };
        add('Path', item.Path);
        add('Type', item.Type);
        add('Severity', item.Severity);
        add('Exploit primitive', item.ExploitPrimitive);
        add('Escalation', item.EscalationCategory);
        add('Processes', item.Processes);
        add('Operations', item.Operations);
        add('Direction', item.OperationDirection);
        add('Result', item.Result);
        add('Integrity', item.Integrity);
        add('Writable from', item.WritableFrom);
        add('Readable from', item.ReadableFrom);
        add('Effective principal', item.EffectivePrincipal);
        add('Device key', item.DeviceKey);
        add('Input class', item.InputClass);
        add('Session scope', item.SessionScope);
        add('Holder session user', item.HolderSessionUser);
        add('Console session user', item.ConsoleSessionUser);
        add('Trace / time', [item.TraceFile, item.Timestamp].filter(Boolean).join(' @ '));
        add('Project', (projectSelect && projectSelect.value) ? projectSelect.value : '');
        add('Trace file', item.TraceFile);
        add('Trace path', tracePath || '(not resolved)');
        add('Detail', item.Detail);

        const deduction = item.DetailedReason || item.Hint || '';
        let md = '> **Lead context injected by ProcmonAnalyzer.** This is the specific lead the prompt was opened for; use it as the concrete target.\n\n';        md += '> **Trace-scope disclaimer:** this trace is a point-in-time capture. It may be stale, filtered, or missing the events needed to confirm this lead - treat it as a pointer, not proof, and produce your own focused trace(s) on the research VM as part of the investigation.\n\n';
        md += '| Field | Value |\n|---|---|\n' + rows.join('\n') + '\n\n';
        md += '## Vulnerable path event telemetry\n\n';
        md += '- Operation: ' + (item.Operation || item.Operations || '(n/a)') + (item.OperationDirection ? ' (' + item.OperationDirection + ')' : '') + '\n';
        md += '- Result: ' + (item.Result || '(n/a)') + '\n';
        md += '- Detail: ' + (item.Detail || '(none)') + '\n';
        if (item.TraceFile) md += '- Source: ' + item.TraceFile + (tracePath ? ' -> ' + tracePath : '') + (item.Timestamp ? ' @ ' + item.Timestamp : '') + '\n';
        md += '\n## Analytical deduction\n\n' + (deduction || '(none)') + '\n\n';
        md += '> The deduction above already includes any AI-updated Hint/DetailedReason, if a cognitive analysis ran on this lead.\n\n';
        md += '---\n\n# Research prompt\n\n';
        return md;
    }

    function openPromptModal(title, file, content, injected) {
        if (!promptModal) return;
        activePromptContent = content;
        activePromptFilename = file || 'prompt.md';
        promptModalTitle.textContent = title || 'Research Prompt';
        promptModalFile.textContent = file || '';
        if (promptModalBadge) promptModalBadge.style.display = injected ? 'inline-block' : 'none';
        promptModalBody.innerHTML = renderMarkdownSafe(content);
        promptModal.classList.remove('hidden');
    }

    function loadPrompt(id, leadItem, tracePath) {
        if (!id) return;
        promptSelect.value = id;
        return fetch('/api/research-prompts/' + encodeURIComponent(id))
            .then(r => r.json())
            .then(data => {
                if (!data.success) {
                    alert('Failed to load prompt: ' + (data.error || 'unknown error'));
                    return;
                }
                let content = data.content || '';
                const injected = !!leadItem;
                if (leadItem) content = buildLeadContextMd(leadItem, tracePath) + content;
                openPromptModal(data.title || id, data.file, content, injected);
            });
    }

    async function resolveTracePath(project, file) {
        if (!project || !file) return null;
        try {
            const r = await fetch('/api/trace-path?project=' + encodeURIComponent(project) + '&file=' + encodeURIComponent(file));
            const d = await r.json();
            if (!d || !d.path) return null;
            return d.exists ? d.path : d.path + ' (missing on disk)';
        } catch (e) {
            return null;
        }
    }

    async function openPromptWithLeadContext(id, item) {
        document.getElementById('detailsModal').classList.add('hidden');
        const targetTab = document.querySelector('.tab[data-target="promptsPanel"]');
        if (targetTab) targetTab.click();
        let tracePath = null;
        if (item && item.TraceFile) {
            tracePath = await resolveTracePath((projectSelect && projectSelect.value) ? projectSelect.value : '', item.TraceFile);
        }
        return loadPrompt(id, item, tracePath);
    }

    if (promptModalCopy) {
        promptModalCopy.addEventListener('click', () => {
            if (!activePromptContent) return;
            navigator.clipboard.writeText(activePromptContent).then(() => {
                const orig = promptModalCopy.textContent;
                promptModalCopy.textContent = 'Copied';
                setTimeout(() => { promptModalCopy.textContent = orig; }, 1500);
            }).catch(err => alert('Clipboard write failed: ' + err.message));
        });
    }

    if (promptModalDownload) {
        promptModalDownload.addEventListener('click', () => {
            if (!activePromptContent || !activePromptFilename) return;
            const blob = new Blob([activePromptContent], { type: 'text/markdown' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = activePromptFilename;
            document.body.appendChild(a); a.click();
            document.body.removeChild(a); URL.revokeObjectURL(url);
        });
    }

    const closePromptModal = document.getElementById('closePromptModal');
    if (closePromptModal) closePromptModal.addEventListener('click', () => promptModal.classList.add('hidden'));
    promptSelect.addEventListener('change', (e) => loadPrompt(e.target.value));

    promptCopyBtn.addEventListener('click', () => {
        if (!activePromptContent) return;
        navigator.clipboard.writeText(activePromptContent).then(() => {
            const orig = promptCopyBtn.textContent;
            promptCopyBtn.textContent = 'Copied ✓';
            setTimeout(() => { promptCopyBtn.textContent = orig; }, 1500);
        }).catch(err => alert('Clipboard write failed: ' + err.message));
    });

    promptDownloadBtn.addEventListener('click', () => {
        if (!activePromptContent || !activePromptFilename) return;
        const blob = new Blob([activePromptContent], { type: 'text/markdown' });
        const url  = URL.createObjectURL(blob);
        const a    = document.createElement('a');
        a.href = url; a.download = activePromptFilename;
        document.body.appendChild(a); a.click();
        document.body.removeChild(a); URL.revokeObjectURL(url);
    });

    // Automatic enrichment toggles (settings modal).
    async function loadAutoScanSettingsUI() {
        const list = document.getElementById('autoScanList');
        if (!list) return;
        try {
            const r = await fetch('/api/settings/auto-scans');
            const d = await r.json();
            if (!d.success) { list.textContent = 'Failed to load settings.'; return; }
            list.innerHTML = '';
            d.scans.forEach(s => {
                const lab = document.createElement('label');
                lab.style.cssText = 'display:flex; align-items:center; gap:8px; cursor:pointer;';
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = s.enabled;
                cb.addEventListener('change', async () => {
                    const payload = {};
                    payload[s.id] = cb.checked;
                    try {
                        const res = await fetch('/api/settings/auto-scans', {
                            method: 'POST', headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ scans: payload })
                        });
                        const out = await res.json();
                        if (!out.success) throw new Error(out.error || 'save failed');
                    } catch (e) {
                        cb.checked = !cb.checked;
                        alert('Could not save auto-enrichment setting: ' + e.message);
                    }
                });
                lab.appendChild(cb);
                lab.appendChild(document.createTextNode(s.title));
                list.appendChild(lab);
            });
        } catch (e) {
            list.textContent = 'Failed: ' + e.message;
        }
    }
    // Auto-load catalog at startup
    loadAutoScanSettingsUI();
    loadPromptCatalog();

    // ─── RESEARCH STAGE (destructive workflow, hard-gated) ─────────────────
    const stageResearchBtn        = document.getElementById('stageResearchBtn');
    const researchStageModal      = document.getElementById('researchStageModal');
    const closeResearchStageModal = document.getElementById('closeResearchStageModal');
    const researchAck             = document.getElementById('researchAcknowledgeCheckbox');
    const researchSnapshotInput   = document.getElementById('researchSnapshotInput');
    const researchGuiDriverSelect = document.getElementById('researchGuiDriverSelect');
    const researchMinSeveritySel  = document.getElementById('researchMinSeveritySelect');
    const researchMaxLeadsInput   = document.getElementById('researchMaxLeadsInput');
    const researchStageProceedBtn = document.getElementById('researchStageProceedBtn');
    const researchStageResult     = document.getElementById('researchStageResult');

    function refreshResearchProceedState() {
        const ok = researchAck.checked
                && researchSnapshotInput.value.trim().length > 0
                && researchGuiDriverSelect.value.length > 0;
        researchStageProceedBtn.disabled = !ok;
        researchStageProceedBtn.style.cursor = ok ? 'pointer' : 'not-allowed';
        researchStageProceedBtn.style.opacity = ok ? '1' : '0.5';
    }
    researchAck.addEventListener('change', refreshResearchProceedState);
    researchSnapshotInput.addEventListener('input', refreshResearchProceedState);
    researchGuiDriverSelect.addEventListener('change', refreshResearchProceedState);

    if (stageResearchBtn) {
        stageResearchBtn.addEventListener('click', () => {
            if (!dataHighConf || dataHighConf.length === 0) {
                alert('No high-confidence leads loaded. Run a trace first.');
                return;
            }
            researchStageResult.classList.add('hidden');
            researchStageResult.textContent = '';
            researchAck.checked = false;
            researchSnapshotInput.value = '';
            refreshResearchProceedState();
            researchStageModal.classList.remove('hidden');
        });
    }
    closeResearchStageModal.addEventListener('click', () => researchStageModal.classList.add('hidden'));
    researchStageModal.addEventListener('click', (e) => { if (e.target === researchStageModal) researchStageModal.classList.add('hidden'); });

    researchStageProceedBtn.addEventListener('click', () => {
        if (researchStageProceedBtn.disabled) return;
        researchStageResult.classList.remove('hidden');
        researchStageResult.textContent = 'Staging Execution_Lead_N folders...';

        fetch('/api/research/stage', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                project: projectSelect.value,
                confirmed: true,
                snapshot: researchSnapshotInput.value.trim(),
                guiDriver: researchGuiDriverSelect.value,
                minSeverity: researchMinSeveritySel.value,
                maxLeads: parseInt(researchMaxLeadsInput.value, 10) || 10
            })
        })
        .then(r => r.json())
        .then(data => {
            if (data.error) {
                researchStageResult.textContent = '[ERROR] ' + data.error + '\n\n' + (data.stderr || '');
                return;
            }
            const lines = [];
            lines.push('Workspace staged successfully.');
            if (data.state && data.state.Leads) {
                lines.push('');
                lines.push('Leads staged: ' + data.state.Leads.length);
                lines.push('Snapshot: ' + (data.state.Snapshot || '(none)'));
                lines.push('GUI driver: ' + (data.state.GuiDriver || '(none)'));
                lines.push('');
                data.state.Leads.forEach(l => {
                    lines.push('  Execution_Lead_' + l.Index + ' [' + l.Severity + '] ' + l.Primitive + '  ->  ' + l.Prompt);
                });
            }
            lines.push('');
            lines.push('Next: hand each Execution_Lead_N\\manifest.json to a research agent.');
            researchStageResult.textContent = lines.join('\n');
        })
        .catch(err => { researchStageResult.textContent = '[ERROR] ' + err.message; });
    });

    // Per-lead "Open research prompt" control (lives in the details modal).
    // A multi-tag lead offers every matching boundary as a choice, primary first.
    const modalResearchPromptRow  = document.getElementById('modalResearchPromptRow');
    const modalResearchPromptName = document.getElementById('modalResearchPromptName');
    const modalOpenResearchBtn    = document.getElementById('modalOpenResearchBtn');
    let pendingPromptIdForModal   = null;
    let modalPromptRequestSeq     = 0;

    function renderModalPromptChoices(matches) {
        const box = document.getElementById('modalResearchPromptChoices');
        if (!box) return;
        box.innerHTML = '';
        matches.forEach((m, idx) => {
            const label = document.createElement('label');
            label.style.cssText = 'display:flex; align-items:center; gap:8px; font-size:0.82rem; cursor:pointer; color:var(--text-main);';

            const input = document.createElement('input');
            input.type = 'radio';
            input.name = 'modalResearchPromptChoice';
            input.value = m.id;
            if (idx === 0) input.checked = true;
            input.addEventListener('change', () => { pendingPromptIdForModal = m.id; });

            const text = document.createElement('span');
            const titleHtml = idx === 0
                ? '<strong>' + escapeHtml(m.title) + '</strong> <span style="font-size:0.68rem; color:#f59f00;">(primary)</span>'
                : escapeHtml(m.title);
            const catHtml = m.category
                ? ' <span style="font-family:monospace; font-size:0.68rem; opacity:0.65;">' + escapeHtml(m.category) + '</span>'
                : '';
            text.innerHTML = titleHtml + catHtml;

            label.appendChild(input);
            label.appendChild(text);
            box.appendChild(label);
        });
        if (matches.length) pendingPromptIdForModal = matches[0].id;
    }

    function refreshModalResearchPrompt(item) {
        const seq = ++modalPromptRequestSeq;
        const categories = getEscalationCategories(item);
        const primitive = item && item.ExploitPrimitive ? item.ExploitPrimitive : '';
        if (!categories.length && !primitive) {
            modalResearchPromptRow.style.display = 'none';
            return;
        }
        // The point-in-time vs trace-time boundary only applies to device/handle primitives.
        const helpEl = document.getElementById('modalResearchPromptHelp');
        if (helpEl) helpEl.style.display = /device|handle/i.test(primitive) ? 'inline-flex' : 'none';
        fetch('/api/research-prompts/match', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ primitive, categories })
        }).then(r => r.json()).then(data => {
            if (seq !== modalPromptRequestSeq) return;
            if (data.success) {
                const matches = (Array.isArray(data.matches) && data.matches.length)
                    ? data.matches
                    : [{ id: data.id, title: data.title, category: categories[0] || null }];
                renderModalPromptChoices(matches);
                modalResearchPromptName.textContent = matches.length > 1
                    ? `${matches.length} prompts — pick one`
                    : (matches[0].title + (data.fallback ? ' (default)' : ''));
                modalResearchPromptRow.style.display = 'flex';
            } else {
                modalResearchPromptRow.style.display = 'none';
            }
        }).catch(() => { modalResearchPromptRow.style.display = 'none'; });
    }

    modalOpenResearchBtn.addEventListener('click', () => {
        if (!pendingPromptIdForModal) return;
        document.getElementById('detailsModal').classList.add('hidden');
        // Switch to the Research Prompts tab and load the matched prompt
        const targetTab = document.querySelector('.tab[data-target="promptsPanel"]');
        if (targetTab) targetTab.click();
        openPromptWithLeadContext(pendingPromptIdForModal, activeModalItem);
    });

    document.getElementById('proceedAiBtn').addEventListener('click', async () => {
        document.getElementById('tokenWarnModal').classList.add('hidden');
        triggerAIBtn.classList.add('hidden'); // hide while processing

        // Change UI of all elements in the targeted queue to scanning
        aiAnalysisQueue.forEach(item => {
            const prefix = item._isHighConf ? 'high-item-' : 'cog-item-';
            const el = document.getElementById(prefix + item.OrigIdx);
            if (el) {
                el.style.borderLeft = "3px solid var(--accent)";
                el.innerHTML = `<div class="spinner" style="width:14px; height:14px; margin:0; border-width:2px; display:inline-block;"></div> <span style="font-size:0.85rem; color:var(--text-muted);">Analyzing via ${(AI_PROVIDER_INFO[aiProvider] || {label:'AI'}).label}...</span>`;
            }
        });

        const loadingMsg = document.getElementById('loadingMsg');
        loadingMsg.textContent = "Establishing AI Data Stream...";

        try {
            const response = await fetch('/api/analyze-stream', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    provider: aiProvider,
                    project: (projectSelect && projectSelect.value) ? projectSelect.value : '',
                    contextMode: getCtxMode(),
                    apiKey: savedApiKey, 
                    modelId: document.getElementById('modelSelect').value,
                    queue: aiAnalysisQueue.map(stripPriorAnalysis) 
                })
            });

            if (!response.ok) {
                 throw new Error("HTTP Status " + response.status);
            }

            // Object map to quickly find and mutate specific elements in array layout
            let domIndex = 0;

            const reader = response.body.getReader();
            const decoder = new TextDecoder("utf-8");
            let buffer = "";

            while (true) {
                const { done, value } = await reader.read();
                if (done) break;

                buffer += decoder.decode(value, { stream: true });
                let lines = buffer.split('\n\n');
                
                // Keep last incomplete chunk in buffer
                buffer = lines.pop();

                for (const line of lines) {
                    if (line.startsWith('data: ')) {
                        const payload = JSON.parse(line.substring(6));
                        
                        if (payload.type === 'chunk') {
                            
                            for (let i = 0; i < payload.items.length; i++) {
                                const resolvedItem = payload.items[i] || {};
                                
                                // Match by OrigIdx first, falling back to positional domIndex with bounds check
                                let queueEntry = null;
                                if (typeof resolvedItem.OrigIdx === 'number') {
                                    queueEntry = aiAnalysisQueue.find(q => q.OrigIdx === resolvedItem.OrigIdx && Boolean(q._isHighConf) === Boolean(resolvedItem._isHighConf))
                                              || aiAnalysisQueue.find(q => q.OrigIdx === resolvedItem.OrigIdx);
                                }
                                if (!queueEntry && domIndex < aiAnalysisQueue.length) {
                                    queueEntry = aiAnalysisQueue[domIndex];
                                }
                                domIndex++;
                                if (!queueEntry) continue;

                                const targetIdx = queueEntry.OrigIdx;
                                const isHighConfTarget = Boolean(queueEntry._isHighConf);
                                const mergedItem = {
                                    ...queueEntry,
                                    ...resolvedItem,
                                    OrigIdx: targetIdx,
                                    _isHighConf: isHighConfTarget
                                };
                                if (queueEntry._origHint === undefined) mergedItem._origHint = String(queueEntry.Hint || '');
                                if (queueEntry._origDetailedReason === undefined) mergedItem._origDetailedReason = String(queueEntry.DetailedReason || '');
                                
                                let targetDiv;
                                if (isHighConfTarget) {
                                    dataHighConf[targetIdx] = mergedItem; // preserve HighConf properties + AI Hint
                                    targetDiv = document.getElementById('high-item-' + targetIdx);
                                } else {
                                    dataCognitive[targetIdx] = mergedItem; // override Cognitive memory array
                                    targetDiv = document.getElementById('cog-item-' + targetIdx);
                                }
                                
                                // visually update the specific card in real-time
                                if (targetDiv) {
                                    targetDiv.style.background = "rgba(94, 106, 210, 0.1)";
                                    targetDiv.style.borderLeft = "3px solid #50fa7b";
                                    targetDiv.style.transform = "scale(1.02)";
                                    
                                    const summaryText = mergedItem.Hint && mergedItem.Hint.length > 60
                                        ? mergedItem.Hint.substring(0, 60) + '...'
                                        : (mergedItem.Hint || 'Deduction logged');
                                    targetDiv.innerHTML = `
                                        <div class="badge" style="background:rgba(80, 250, 123, 0.2); color:#50fa7b; border:1px solid #50fa7b;">AI Analyzed</div>
                                        <div class="item-details">
                                            <span class="item-type" style="color:#fff;">${escapeHtml(summaryText)}</span>
                                            <span class="item-path">${escapeHtml(mergedItem.Path)}</span>
                                        </div>
                                    `;
                                    // animate reset
                                    setTimeout(() => { targetDiv.style.transform = "scale(1)"; targetDiv.style.background = "var(--bg-card)"; }, 400);

                                    // Re-bind modal click preserving whether this was a High-Confidence or Cognitive item
                                    targetDiv.onclick = () => openModal(mergedItem, !isHighConfTarget);
                                }
                            }
                        } else if (payload.type === 'error') {
                            console.error("Stream Error:", payload.message);
                            alert("AI Stream Error: " + payload.message + "\n\nPlease check DevTools console for raw details.");
                            const loadingMsg = document.getElementById('loadingMsg');
                            if(loadingMsg) loadingMsg.textContent = "Stream interrupted by API Error.";
                        } else if (payload.type === 'done') {
                            let oldTotal = parseInt(localStorage.getItem('ai_tokens_used')) || 0;
                            let newTotal = oldTotal + payload.finalTokens;
                            localStorage.setItem('ai_tokens_used', newTotal);
                            tokensUsedStat.textContent = newTotal.toLocaleString();
                            if (payload.estimatedCostUsd) {
                                costUsed += payload.estimatedCostUsd;
                                localStorage.setItem('ai_cost_usd', costUsed);
                                if (costUsedStat) costUsedStat.textContent = '$' + costUsed.toFixed(4);
                            }
                            triggerAIBtn.classList.remove('hidden');
                            
                            // Synchronize newly analyzed state back to disk
                            fetch('/api/save-state', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({
                                    project: projectSelect.value,
                                    highConfidence: dataHighConf,
                                    cognitiveQueue: dataCognitive
                                })
                            }).catch(e => console.error("Could not persist AI response:", e));

                            // Re-render from the data arrays so a completed item can never remain
                            // stuck on a spinner (tab/project switches replace these DOM nodes).
                            try {
                                if (typeof applyHighConfFilters === 'function') applyHighConfFilters();
                                if (typeof renderList === 'function') renderList(cognitiveList, cognitiveView, true);
                            } catch (e) { console.error("Re-render after AI failed:", e); }
                        }
                    }
                }
            }
        } catch(e) {
            loadingOverlay.classList.add('hidden');
            alert("Error streaming AI context: " + e.message);
            triggerAIBtn.classList.remove('hidden');
        }
    });

});
