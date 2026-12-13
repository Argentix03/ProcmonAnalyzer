const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { spawn, execFileSync } = require('child_process');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const app = express();
const port = Number(process.env.PORT) || 3000;

// Setup directories
const ROOT_DIR = path.resolve(__dirname, '..');
const UPLOAD_DIR = path.join(ROOT_DIR, 'ui_uploads');
const PROJECTS_DIR = path.join(ROOT_DIR, 'projects');

if (!fs.existsSync(UPLOAD_DIR)) {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}
if (!fs.existsSync(PROJECTS_DIR)) {
    fs.mkdirSync(PROJECTS_DIR, { recursive: true });
}

const sanitizeProjectName = (name) => {
    const raw = String(name || 'Default_Project').trim();
    return raw.replace(/[^a-zA-Z0-9_-]/g, '_') || 'Default_Project';
};

const sanitizeFileName = (name) => {
    const base = path.basename(String(name || 'file'));
    return base.replace(/[^a-zA-Z0-9._-]/g, '_') || 'file';
};

// Multer config for file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOAD_DIR),
    filename: (req, file, cb) => cb(null, `upload_${Date.now()}_${sanitizeFileName(file.originalname)}`)
});
const upload = multer({ storage });

// Serve static UI files
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.json({ limit: '50mb' }));

// Helper to reliably read JSON as an array
const readSafeJson = (filePath) => {
    try {
        if (fs.existsSync(filePath)) {
            const raw = fs.readFileSync(filePath, 'utf8');
            const cleanRaw = raw.replace(/^\uFEFF/, '').trim();

            // If the file was just created as a 0-byte physical shell, return safely
            if (!cleanRaw) return [];

            let parsed = JSON.parse(cleanRaw);

            // Force PowerShell JSON outputs to remain arrays when they only have 1 item
            if (!Array.isArray(parsed)) {
                if (parsed && typeof parsed === 'object' && Object.keys(parsed).length > 0) {
                    parsed = [parsed];
                } else {
                    parsed = [];
                }
            }
            return parsed;
        }
    } catch (e) {
        console.error(`Error reading ${filePath}:`, e);
    }
    return [];
};
// Point-in-time device-handle audit (admin -> all processes, user -> own). Non-fatal: a failure
// just means the analysis runs without handle evidence.
const DEVICE_HANDLE_SCRIPT = path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'Get-DeviceHandleOwners.ps1');
const HID_CATALOG_SCRIPT = path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'Probe-HidSurface.ps1');

// The handle audit needs a catalog: a HID handle resolves to an opaque PDO name, so without the
// PDO -> DeviceKey map every device handle is filtered out. Reuse the project copy, else the
// repo copy, else build one.
function ensureHidCatalog(projDir) {
    const local = path.join(projDir, 'hid_device_catalog.json');
    if (fs.existsSync(local)) return local;
    const rootCopy = path.join(ROOT_DIR, 'hid_device_catalog.json');
    if (fs.existsSync(rootCopy)) { try { fs.copyFileSync(rootCopy, local); return local; } catch (e) { } }
    try {
        execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', HID_CATALOG_SCRIPT,
            '-OutputPath', local, '-Silent'], { cwd: ROOT_DIR, timeout: 120000, windowsHide: true });
        return fs.existsSync(local) ? local : null;
    } catch (e) {
        console.error('[HidCatalog] failed:', e.message);
        return null;
    }
}

// Auto-enrichment preferences (persisted outside the project workspaces).
const SCANS_REGISTRY_FILE = path.join(ROOT_DIR, 'skills', 'Misc-Scans', 'scans.json');
const UI_SETTINGS_FILE    = path.join(PROJECTS_DIR, '_ui_settings.json');

function scanDefaults() {
    const out = {};
    try {
        const reg = JSON.parse(fs.readFileSync(SCANS_REGISTRY_FILE, 'utf8').replace(/^\uFEFF/, ''));
        for (const s of (reg.scans || [])) out[s.id] = !!s.autoOnUpload;
    } catch (e) { console.error('[AutoScans] registry read failed:', e.message); }
    return out;
}

function loadAutoScanSettings() {
    const out = scanDefaults();
    try {
        if (fs.existsSync(UI_SETTINGS_FILE)) {
            const saved = JSON.parse(fs.readFileSync(UI_SETTINGS_FILE, 'utf8').replace(/^\uFEFF/, ''));
            for (const k of Object.keys(out)) if (k in saved) out[k] = !!saved[k];
        }
    } catch (e) { console.error('[AutoScans] settings read failed:', e.message); }
    return out;
}

function saveAutoScanSettings(settings) {
    try { fs.writeFileSync(UI_SETTINGS_FILE, JSON.stringify(settings, null, 4)); } catch (e) { console.error('[AutoScans] settings write failed:', e.message); }
}
function runDeviceHandleAudit(projDir, opts) {
    const outPath = path.join(projDir, 'device_handles.json');
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', DEVICE_HANDLE_SCRIPT,
        '-OutputPath', outPath, '-Silent'];
    const catalogFile = path.join(projDir, 'hid_device_catalog.json');
    const catalog = (opts && opts.catalog === false)
        ? (fs.existsSync(catalogFile) ? catalogFile : null)
        : ensureHidCatalog(projDir);
    if (catalog) { args.push('-DeviceCatalogPath', catalog); }
    try {
        execFileSync('powershell.exe', args, { cwd: ROOT_DIR, timeout: 120000, windowsHide: true });
        return fs.existsSync(outPath) ? outPath : null;
    } catch (e) {
        console.error('[DeviceHandleAudit] failed:', e.message);
        return null;
    }
}

// Helper to read a JSON object (e.g. _research_state.json) without wrapping it in an array
const readSafeObject = (filePath) => {
    try {
        if (fs.existsSync(filePath)) {
            const raw = fs.readFileSync(filePath, 'utf8');
            const cleanRaw = raw.replace(/^\uFEFF/, '').trim();
            if (!cleanRaw) return null;
            return JSON.parse(cleanRaw);
        }
    } catch (e) {
        console.error(`Error reading object ${filePath}:`, e);
    }
    return null;
};

// API: List Projects
app.get('/api/projects', (req, res) => {
    try {
        const folders = fs.readdirSync(PROJECTS_DIR, { withFileTypes: true })
            .filter(dirent => dirent.isDirectory())
            .map(dirent => dirent.name);
        res.json({ success: true, projects: folders });
    } catch (e) {
        res.json({ success: false, projects: [] });
    }
});

// API: Create Project
app.post('/api/projects', (req, res) => {
    let { name } = req.body || {};
    if (!name) return res.status(400).json({ error: "Name required" });
    name = sanitizeProjectName(name);

    const projPath = path.join(PROJECTS_DIR, name);
    if (!fs.existsSync(projPath)) fs.mkdirSync(projPath, { recursive: true });

    res.json({ success: true, project: name });
});
// API: Delete Project
app.delete('/api/projects', (req, res) => {
    let { name } = req.body || {};
    if (!name) return res.status(400).json({ error: "Name required" });
    name = sanitizeProjectName(name);

    // Prevent deleting fundamental default framework
    if (name.toLowerCase() === 'default_project') {
        return res.status(400).json({ error: "Cannot delete Default_Project" });
    }

    const projPath = path.join(PROJECTS_DIR, name);
    if (fs.existsSync(projPath)) {
        fs.rmSync(projPath, { recursive: true, force: true });
    }
    res.json({ success: true });
});
// API: Auto-inject existing JSONs from a project
app.post('/api/auto-inject', (req, res) => {
    const project = sanitizeProjectName((req.body || {}).project);

    const projPath = path.join(PROJECTS_DIR, project);
    const highConf = readSafeJson(path.join(projPath, 'high_confidence_leads.json'));
    const cognitive = readSafeJson(path.join(projPath, 'cognitive_review_queue.json'));

    res.json({
        success: true,
        highConfidence: highConf,
        cognitiveQueue: cognitive
    });
});

// API: Process File Upload (JSON or CSV)
app.post('/api/upload', upload.single('reportFile'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    const ext = path.extname(req.file.originalname).toLowerCase();

    // Identify output project immediately
    const activeProject = sanitizeProjectName(req.body.project);
    const projPath = path.join(PROJECTS_DIR, activeProject);
    if (!fs.existsSync(projPath)) fs.mkdirSync(projPath, { recursive: true });

    // If it's pure JSON, merge it into the active project to persist state
    if (ext === '.json') {
        const data = readSafeJson(req.file.path);

        let hcPath = path.join(projPath, 'high_confidence_leads.json');
        let cgPath = path.join(projPath, 'cognitive_review_queue.json');

        const existingHc = readSafeJson(hcPath);
        const existingCg = readSafeJson(cgPath);

        let hcUpdated = false;
        let cgUpdated = false;

        if (data.length > 0) {
            // Deduce the schema to route it to the correct queue
            if (data[0].DetailedReason) {
                const merged = [...data, ...existingHc];
                fs.writeFileSync(hcPath, JSON.stringify(merged, null, 4));
                hcUpdated = true;
            } else if (data[0].Hint) {
                const merged = [...data, ...existingCg];
                fs.writeFileSync(cgPath, JSON.stringify(merged, null, 4));
                cgUpdated = true;
            } else {
                // If the user drops raw unanalyzed properties json, we skip for safety
                console.log("[!] Unknown JSON schema uploaded.");
            }
        }

        fs.unlinkSync(req.file.path); // Cleanup the raw incoming dump

        return res.json({
            success: true,
            isRawJson: false, // Fakes a standard pipeline response to the UI
            highConfidence: hcUpdated ? readSafeJson(hcPath) : existingHc,
            cognitiveQueue: cgUpdated ? readSafeJson(cgPath) : existingCg
        });
    }



    // If it's a CSV, we run the massive pipeline!
    if (ext === '.csv') {
        const csvPath = req.file.path;
        console.log(`[+] Received CSV ProcMon payload routing to Project: ${activeProject}`);

        const parseScript = path.join(ROOT_DIR, 'skills', 'Parse-ProcmonWriteables', 'scripts', 'ParseProcmonTraceTestWritablePaths.ps1');
        const analyzeScript = path.join(ROOT_DIR, 'skills', 'Analyze-ExecutionLeads', 'scripts', 'AnalyzeExecutionLeads.ps1');

        // Prevent OS/Express buffering so chunks immediately flush to the UI
        res.setHeader('Content-Type', 'application/x-ndjson');
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        res.flushHeaders();

        res.write(JSON.stringify({ status: "streaming", message: "Starting powershell sequence..." }) + "\n");

        // 1. Run Parser
        const psParse = spawn('powershell.exe', [
            '-ExecutionPolicy', 'Bypass',
            '-File', parseScript,
            '-CsvPath', csvPath,
            '-OutputPath', projPath,
            '-Silent'
        ], { cwd: ROOT_DIR });

        let parserBuffer = "";
        psParse.stdout.on('data', (data) => {
            parserBuffer += data.toString();
            let lines = parserBuffer.split('\n');
            parserBuffer = lines.pop();

            for (let str of lines) {
                const match = str.match(/\[PROGRESS\] (\d+)\s*\/\s*(\d+)(?:\s+(.+))?/);
                if (match) {
                    const payloadOut = JSON.stringify({ type: 'progress', current: parseInt(match[1]), total: parseInt(match[2]), label: match[3] || '' }) + "\n";
                    res.write(payloadOut);
                } else if (str.includes('[STATUS]')) {
                    res.write(JSON.stringify({ status: "streaming", message: str.replace('[STATUS]', '').trim() }) + "\n");
                }
            }
        });
        psParse.stderr.on('data', (data) => console.error(`[Parser Error]: ${data}`));

        psParse.on('error', (err) => {
            if (!res.writableEnded) {
                res.end(JSON.stringify({ error: `Parser spawn error: ${err.message}` }));
            }
        });

        psParse.on('close', (code) => {
            if (code !== 0) {
                console.log(`Parser failed with code ${code}`);
                return res.end(JSON.stringify({ error: "Parser failed" }));
            }

            console.log(`[+] Parser complete. Moving to Analyzer...`);
            // 2. Device-handle audit (point-in-time host state): who has a HID device open now.
            const autoScans = loadAutoScanSettings();
            res.write(JSON.stringify({ status: "streaming", message: "Device handle audit..." }) + "\n");
            const deviceHandlesPath = (autoScans['device-handles'] === false) ? null : runDeviceHandleAudit(projPath, { catalog: autoScans['hid-surface'] !== false });
            res.write(JSON.stringify({ status: "streaming", message: deviceHandlesPath ? "Device handle audit complete." : "Device handle audit skipped (no device handles / not permitted)." }) + "\n");
            if (autoScans['credential-readability'] !== false) {
            try {
                execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ENRICH_SCRIPTS.readSurfaces,
                    '-OutputPath', path.join(projPath, 'read_surfaces_audit.json'), '-Silent'], { cwd: ROOT_DIR, timeout: 120000, windowsHide: true });
                res.write(JSON.stringify({ status: "streaming", message: "Read-surface enrichment complete." }) + "\n");
            } catch (e) {
                console.error('[ReadSurfacesEnrich] failed:', e.message);
            }
            }

            // USB inventory (Phase 5 P1): devices, interfaces, drivers, port locations.
            if (autoScans['usb-inventory'] !== false) {
                res.write(JSON.stringify({ status: "streaming", message: "USB inventory..." }) + "\n");
                try {
                    execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ENRICH_SCRIPTS.usb,
                        '-OutputPath', path.join(projPath, 'usb_inventory.json'), '-Silent'], { cwd: ROOT_DIR, timeout: 120000, windowsHide: true });
                    res.write(JSON.stringify({ status: "streaming", message: "USB inventory complete." }) + "\n");
                } catch (e) {
                    console.error('[UsbInventory] failed:', e.message);
                }
            }
            // Subsystem DACL enrichment (WMI/COM/service/task/process SDs) - the analyzer
            // auto-detects system_permissions_audit.json next to the feed.
            res.write(JSON.stringify({ status: "streaming", message: "Subsystem DACL enrichment..." }) + "\n");
            if (autoScans['system-permissions'] !== false) {
            try {
                execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ENRICH_SCRIPTS.systemPermissions,
                    '-OutputPath', path.join(projPath, 'system_permissions_audit.json'), '-SkipWmi', '-Silent'], { cwd: ROOT_DIR, timeout: 180000, windowsHide: true });
                res.write(JSON.stringify({ status: "streaming", message: "Subsystem DACL enrichment complete." }) + "\n");
            } catch (e) {
                console.error('[SystemPermissionsEnrich] failed:', e.message);
            }
            }

            res.write(JSON.stringify({ status: "streaming", message: "Initializing Heuristic Analyzer..." }) + "\n");
            // 3. Run Analyzer on the newly generated writable_paths.json (+ handle audit)
            const writableJson = path.join(projPath, 'writable_paths.json');

            const analyzerArgs = [
                '-ExecutionPolicy', 'Bypass',
                '-File', analyzeScript,
                '-JsonFeed', writableJson,
                '-Silent'
            ];
            if (deviceHandlesPath) { analyzerArgs.push('-DeviceHandleAuditPath', deviceHandlesPath); }
            const psAnalyze = spawn('powershell.exe', analyzerArgs, { cwd: ROOT_DIR });

            psAnalyze.stdout.on('data', (data) => {
                const str = data.toString();
                if (str.includes('[STATUS]')) {
                    res.write(JSON.stringify({ status: "streaming", message: str.replace('[STATUS]', '').trim() }) + "\n");
                }
            });
            psAnalyze.stderr.on('data', (data) => console.error(`[Analyzer Error]: ${data}`));

            psAnalyze.on('error', (err) => {
                if (!res.writableEnded) {
                    res.end(JSON.stringify({ error: `Analyzer spawn error: ${err.message}` }));
                }
            });

            psAnalyze.on('close', (acode) => {
                if (acode !== 0) {
                    return res.end(JSON.stringify({ error: "Analyzer failed" }));
                }

                console.log(`[+] Analyzer complete. Fetching generated queues...`);
                res.write(JSON.stringify({ status: "streaming", message: "Fetching generated intelligence..." }) + "\n");
                // Send back final outputs!
                const highConf = readSafeJson(path.join(projPath, 'high_confidence_leads.json'));
                const cognitive = readSafeJson(path.join(projPath, 'cognitive_review_queue.json'));

                res.end(JSON.stringify({
                    success: true,
                    isRawJson: false,
                    highConfidence: highConf,
                    cognitiveQueue: cognitive
                }));
            });
        });

        return; // We stream responses back inside the callbacks
    }

    // Unsupported format
    try { fs.unlinkSync(req.file.path); } catch (ex) { }
    res.status(400).json({ error: 'Unsupported file format. Please upload .json or .csv' });
});

// ── AI provider abstraction ──────────────────────────────────────────────────
// Gemini keeps its SDK; OpenAI/DeepSeek share the OpenAI-compatible chat API; Anthropic uses
// its messages API. Keys can come from the request (UI) or the environment.
const AI_PROVIDERS = {
    gemini: {
        id: 'gemini', label: 'Google Gemini', keyEnv: 'GEMINI_API_KEY',
        models: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash']
    },
    openai: {
        id: 'openai', label: 'OpenAI', keyEnv: 'OPENAI_API_KEY', base: 'https://api.openai.com/v1',
        models: ['gpt-4o-mini', 'gpt-4o', 'gpt-4.1-mini', 'gpt-4.1']
    },
    anthropic: {
        id: 'anthropic', label: 'Anthropic Claude', keyEnv: 'ANTHROPIC_API_KEY', base: 'https://api.anthropic.com/v1',
        models: ['claude-sonnet-4-5', 'claude-haiku-4-5', 'claude-opus-4-1', 'claude-3-5-sonnet-latest']
    },
    deepseek: {
        id: 'deepseek', label: 'DeepSeek', keyEnv: 'DEEPSEEK_API_KEY', base: 'https://api.deepseek.com/v1',
        models: ['deepseek-chat', 'deepseek-reasoner']
    }
};

function resolveProvider(name) {
    return Object.prototype.hasOwnProperty.call(AI_PROVIDERS, name) ? name : 'gemini';
}

function providerKey(provider, apiKey) {
    return (apiKey && String(apiKey).trim()) || process.env[AI_PROVIDERS[provider].keyEnv] || '';
}

// Published list prices, USD per 1M tokens. Estimates only - providers change these.
const AI_PRICING = {
    gemini: {
        'gemini-2.5-flash': { in: 0.30, out: 2.50 },
        'gemini-2.5-pro':   { in: 1.25, out: 10.00 },
        'gemini-2.0-flash': { in: 0.10, out: 0.40 }
    },
    openai: {
        'gpt-4o-mini':  { in: 0.15, out: 0.60 },
        'gpt-4o':       { in: 2.50, out: 10.00 },
        'gpt-4.1-mini': { in: 0.40, out: 1.60 },
        'gpt-4.1':      { in: 2.00, out: 8.00 }
    },
    anthropic: {
        'claude-sonnet-4-5':       { in: 3.00, out: 15.00 },
        'claude-haiku-4-5':        { in: 1.00, out: 5.00 },
        'claude-opus-4-1':         { in: 15.00, out: 75.00 },
        'claude-3-5-sonnet-latest': { in: 3.00, out: 15.00 }
    },
    deepseek: {
        'deepseek-chat':     { in: 0.27, out: 1.10 },
        'deepseek-reasoner': { in: 0.55, out: 2.19 }
    }
};

function estimateCostUsd(provider, model, inputTokens, outputTokens) {
    const table = AI_PRICING[provider] || {};
    const price = table[model] || Object.values(table)[0] || { in: 0, out: 0 };
    return ((inputTokens || 0) / 1e6) * price.in + ((outputTokens || 0) / 1e6) * price.out;
}

function approxTokens(text) { return Math.max(1, Math.ceil(String(text || '').length / 4)); }

// Streams provider output through onDelta and returns
// { text, tokens, inputTokens, outputTokens }. Throws an Error carrying .status on HTTP failure
// so the existing 429/backoff loop keeps working across providers.
async function callAI(provider, apiKey, modelId, prompt, onDelta) {
    const cfg = AI_PROVIDERS[provider];
    const model = modelId || cfg.models[0];
    const emit = (t) => { if (t && typeof onDelta === 'function') onDelta(t); };

    if (provider === 'gemini') {
        const genAI = new GoogleGenerativeAI(apiKey);
        const gm = genAI.getGenerativeModel({ model });
        const streamResult = await gm.generateContentStream(prompt);
        let text = '';
        for await (const chunk of streamResult.stream) {
            const t = chunk.text();
            if (t) { text += t; emit(t); }
        }
        const final = await streamResult.response;
        const um = (final && final.usageMetadata) || {};
        const inputTokens = um.promptTokenCount || approxTokens(prompt);
        const outputTokens = um.candidatesTokenCount || approxTokens(text);
        return { text, tokens: inputTokens + outputTokens, inputTokens, outputTokens };
    }

    if (provider === 'anthropic') {
        const res = await fetch(`${cfg.base}/messages`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-api-key': apiKey,
                'anthropic-version': '2023-06-01'
            },
            body: JSON.stringify({ model, max_tokens: 8192, stream: true, messages: [{ role: 'user', content: prompt }] })
        });
        if (!res.ok) {
            const e = new Error(`${cfg.label} API ${res.status}: ${(await res.text()).slice(0, 300)}`);
            e.status = res.status;
            throw e;
        }
        let text = '';
        let inputTokens = 0, outputTokens = 0;
        for await (const line of sseLines(res.body)) {
            if (!line.startsWith('data:')) continue;
            let evt;
            try { evt = JSON.parse(line.slice(5).trim()); } catch { continue; }
            if (evt.type === 'content_block_delta' && evt.delta && evt.delta.text) {
                text += evt.delta.text; emit(evt.delta.text);
            } else if (evt.type === 'message_start' && evt.message && evt.message.usage) {
                inputTokens = evt.message.usage.input_tokens || inputTokens;
            } else if (evt.type === 'message_delta' && evt.usage) {
                outputTokens = evt.usage.output_tokens || outputTokens;
            }
        }
        if (!inputTokens) inputTokens = approxTokens(prompt);
        if (!outputTokens) outputTokens = approxTokens(text);
        return { text, tokens: inputTokens + outputTokens, inputTokens, outputTokens };
    }

    // OpenAI-compatible (OpenAI, DeepSeek), streamed.
    const res = await fetch(`${cfg.base}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
        body: JSON.stringify({
            model,
            temperature: 0,
            stream: true,
            stream_options: { include_usage: true },
            messages: [{ role: 'user', content: prompt }]
        })
    });
    if (!res.ok) {
        const e = new Error(`${cfg.label} API ${res.status}: ${(await res.text()).slice(0, 300)}`);
        e.status = res.status;
        throw e;
    }
    let text = '';
    let inputTokens = 0, outputTokens = 0;
    for await (const line of sseLines(res.body)) {
        if (!line.startsWith('data:')) continue;
        const payload = line.slice(5).trim();
        if (payload === '[DONE]') break;
        let evt;
        try { evt = JSON.parse(payload); } catch { continue; }
        const delta = evt.choices && evt.choices[0] && evt.choices[0].delta && evt.choices[0].delta.content;
        if (delta) { text += delta; emit(delta); }
        if (evt.usage) {
            inputTokens = evt.usage.prompt_tokens || inputTokens;
            outputTokens = evt.usage.completion_tokens || outputTokens;
        }
    }
    if (!inputTokens) inputTokens = approxTokens(prompt);
    if (!outputTokens) outputTokens = approxTokens(text);
    return { text, tokens: inputTokens + outputTokens, inputTokens, outputTokens };
}

// Minimal SSE line reader over a fetch body (Node 18 web stream).
async function* sseLines(body) {
    if (!body) return;
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    for await (const chunk of body) {
        buffer += decoder.decode(chunk, { stream: true });
        let idx;
        while ((idx = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, idx).replace(/\r$/, '');
            buffer = buffer.slice(idx + 1);
            if (line) yield line;
        }
    }
    if (buffer.trim()) yield buffer.trim();
}
const MISC_SCAN_SCRIPT = path.join(ROOT_DIR, 'skills', 'Misc-Scans', 'scripts', 'Invoke-MiscScan.ps1');
const MISC_SCAN_REGISTRY = path.join(ROOT_DIR, 'skills', 'Misc-Scans', 'scans.json');

// API: list the opt-in host-state scans (context only - never a lead source).
app.get('/api/misc-scans', (req, res) => {
    try {
        const reg = JSON.parse(fs.readFileSync(MISC_SCAN_REGISTRY, 'utf8').replace(/^\uFEFF/, ''));
        const scans = (reg.scans || []).map(s => ({
            id: s.id, title: s.title, description: s.description,
            requiredPrivilege: s.requiredPrivilege, classification: s.classification || 'scan', autoOnUpload: !!s.autoOnUpload, mutating: !!s.mutating
        }));
        res.json({ success: true, scans });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});

// API: run one scan through the dispatcher into <project>/misc_scans (or the repo root).
// Turn a scan's JSON into a small table the UI can render (max 50 rows).
function summarizeScanOutput(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return null;
    let data;
    try { data = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }

    if (Array.isArray(data.DeviceHandles)) {
        return {
            kind: 'device-handles',
            columns: ['Process', 'Integrity', 'Session', 'Read', 'Device'],
            rows: data.DeviceHandles.slice(0, 50).map(h => [
                h.ProcessName + ' (' + h.ProcessId + ')',
                h.Integrity,
                (h.SessionId === undefined ? '' : h.SessionId) + (h.SameSessionAsConsole === true ? ' (console)' : (h.SameSessionAsConsole === false ? ' (cross)' : '')),
                h.ReadAccess ? 'yes' : 'no',
                h.DeviceKey || h.ObjectName
            ])
        };
    }
    if (Array.isArray(data.ReadSurfaces) && data.ReadSurfaces.length && data.ReadSurfaces[0].DeviceKey !== undefined) {
        return {
            kind: 'hid-catalog',
            columns: ['Device', 'Usage', 'Class', 'Mirror', 'Can read'],
            rows: data.ReadSurfaces.slice(0, 50).map(e => [
                e.DeviceKey, String(e.UsagePage) + '/' + String(e.Usage), e.TlcClass || '', e.MirrorSignature ? 'yes' : 'no', e.CanRead ? 'yes' : 'no'
            ])
        };
    }
    if (Array.isArray(data.DirectLeads)) {
        return {
            kind: 'leads',
            columns: ['Severity', 'Primitive', 'Class / Path'],
            rows: data.DirectLeads.slice(0, 50).map(l => [l.Severity, l.ExploitPrimitive, l.SecretClass || l.Path || ''])
        };
    }
    if (Array.isArray(data.ReadSurfaces)) {
        return {
            kind: 'read-surfaces',
            columns: ['Kind', 'Class', 'Readable from', 'Path'],
            rows: data.ReadSurfaces.slice(0, 50).map(e => [e.SurfaceKind || '', e.SecretClass || '', e.ReadableFrom || '', e.Path || ''])
        };
    }
    return null;
}

// API: run one scan through the dispatcher, streaming progress and returning a table summary.
app.post('/api/misc-scans/run', (req, res) => {
    const id = String((req.body || {}).id || '');
    if (!id) return res.status(400).json({ success: false, error: 'Missing scan id' });
    const project = sanitizeProjectName(String((req.body || {}).project || ''));
    const outDir = project ? path.join(PROJECTS_DIR, project, 'misc_scans') : path.join(ROOT_DIR, 'misc_scans');
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', MISC_SCAN_SCRIPT,
        '-Scan', id, '-OutputDirectory', outDir];

    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Cache-Control', 'no-cache');
    res.flushHeaders();
    res.write(JSON.stringify({ status: 'Starting ' + id + '...' }) + '\n');

    const child = spawn('powershell.exe', args, { cwd: ROOT_DIR });
    let buf = '';
    child.stdout.on('data', (data) => {
        buf += data.toString();
        const lines = buf.split('\n');
        buf = lines.pop();
        for (const line of lines) {
            const t = line.trim();
            if (/^\[[*+!]\]/.test(t)) { res.write(JSON.stringify({ status: t.replace(/^\[[*+!]\]\s*/, '') }) + '\n'); }
        }
    });
    child.stderr.on('data', () => {});
    child.on('error', (e) => { if (!res.writableEnded) { res.write(JSON.stringify({ done: true, success: false, error: e.message }) + '\n'); res.end(); } });
    child.on('close', (code) => {
        let meta = null;
        let summary = null;
        const scanRoot = path.join(outDir, id);
        if (fs.existsSync(scanRoot)) {
            const runs = fs.readdirSync(scanRoot).sort();
            const newest = runs[runs.length - 1];
            if (newest) {
                const runDir = path.join(scanRoot, newest);
                const metaPath = path.join(runDir, 'scan.meta.json');
                if (fs.existsSync(metaPath)) { try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8').replace(/^\uFEFF/, '')); } catch { } }
                const outPath = path.join(runDir, id + '.json');
                summary = summarizeScanOutput(outPath);
            }
        }
        if (!res.writableEnded) {
            res.write(JSON.stringify({ done: true, success: code === 0, meta, summary }) + '\n');
            res.end();
        }
    });
});
const WPP_DECODER_SCRIPT = path.join(ROOT_DIR, 'skills', 'Decode-HidWpp', 'scripts', 'Decode-HidWppTrace.ps1');

// API: decode an uploaded HID WPP ETL (captured with -IncludeHidWpp / -HidOnly).
app.post('/api/wpp/decode', upload.single('etlFile'), (req, res) => {
    if (!req.file) return res.status(400).json({ success: false, error: 'No ETL uploaded' });

    let etlPath = req.file.path;
    try {
        if (!/\.etl$/i.test(etlPath)) { const renamed = etlPath + '.etl'; fs.renameSync(etlPath, renamed); etlPath = renamed; }
    } catch (e) {
        return res.status(500).json({ success: false, error: e.message });
    }

    // Stream step lines back to the browser while the decoder runs.
    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Cache-Control', 'no-cache');
    res.flushHeaders();

    const outDir = path.join(ROOT_DIR, 'projects', '_wpp_decode', Date.now().toString());
    fs.mkdirSync(outDir, { recursive: true });
    const outTxt = path.join(outDir, 'decoded.txt');
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', WPP_DECODER_SCRIPT,
        '-EtlPath', etlPath, '-OutputPath', outTxt, '-WorkDir', path.join(ROOT_DIR, 'projects', '_wpp_decode', '_work')];

    res.write(JSON.stringify({ status: 'Starting decoder...' }) + '\n');
    const child = spawn('powershell.exe', args, { cwd: ROOT_DIR });
    let buf = '';
    child.stdout.on('data', (data) => {
        buf += data.toString();
        const lines = buf.split('\n');
        buf = lines.pop();
        for (const line of lines) {
            const t = line.trim();
            if (/^\[[*+!]\]/.test(t)) {
                res.write(JSON.stringify({ status: t.replace(/^\[[*+!]\]\s*/, '') }) + '\n');
            }
        }
    });
    child.stderr.on('data', () => {});
    child.on('error', (e) => {
        if (!res.writableEnded) { res.write(JSON.stringify({ done: true, success: false, error: e.message }) + '\n'); res.end(); }
    });
    child.on('close', (code) => {
        const summaryPath = path.join(path.dirname(etlPath), path.basename(etlPath, '.etl') + '.decode.json');
        const summary = fs.existsSync(summaryPath)
            ? JSON.parse(fs.readFileSync(summaryPath, 'utf8').replace(/^\uFEFF/, ''))
            : null;

        const preview = [];
        if (fs.existsSync(outTxt)) {
            const fd = fs.openSync(outTxt, 'r');
            try {
                const total = fs.fstatSync(fd).size;
                const buffer = Buffer.alloc(1 << 20);
                let pos = 0, carry = '';
                const rx = /\[(hidclass|hidusb)\]/;
                while (preview.length < 120 && pos < total) {
                    const n = fs.readSync(fd, buffer, 0, buffer.length, pos);
                    if (n <= 0) break;
                    pos += n;
                    const chunk = carry + buffer.toString('utf8', 0, n);
                    const lines = chunk.split('\n');
                    carry = lines.pop();
                    for (const line of lines) {
                        if (rx.test(line)) { preview.push(line.trim()); if (preview.length >= 120) break; }
                    }
                }
            } finally { fs.closeSync(fd); }
        }

        if (!res.writableEnded) {
            res.write(JSON.stringify({ done: true, success: code === 0, summary, preview, decodedPath: outTxt }) + '\n');
            res.end();
        }
    });
});
// API: resolve a trace file name to its absolute path inside a project (validated, no traversal).
app.get('/api/trace-path', (req, res) => {
    const project = sanitizeProjectName(String((req.query || {}).project || ''));
    const name = path.basename(String((req.query || {}).file || ''));
    if (!project || !name) return res.status(400).json({ success: false, error: 'Missing project or file' });
    const projectPath = path.join(PROJECTS_DIR, project, name);
    const uploadPath = path.join(UPLOAD_DIR, name);
    const exists = fs.existsSync(projectPath) || fs.existsSync(uploadPath);
    const full = fs.existsSync(projectPath) ? projectPath : uploadPath;
    res.json({ success: true, project, file: name, exists, path: full });
});
// API: the compact host-state context the cognitive prompt receives (for inspection).
app.get('/api/host-context', (req, res) => {
    const project = sanitizeProjectName(String((req.query || {}).project || ''));
    if (!project) return res.status(400).json({ success: false, error: 'Missing project' });
    res.json({ success: true, project, context: loadHostContext(project) });
});

// API: published list prices used by the UI's cost estimate.
app.get('/api/ai/pricing', (req, res) => {
    res.json({ success: true, unit: 'USD per 1M tokens', pricing: AI_PRICING, note: 'Estimates only; providers change list prices.' });
});

// API: provider catalog for the settings modal.
app.get('/api/ai/providers', (req, res) => {
    res.json({
        success: true,
        providers: Object.values(AI_PROVIDERS).map(p => ({ id: p.id, label: p.label, models: p.models }))
    });
});
app.post('/api/models', async (req, res) => {
    const provider = resolveProvider(req.body.provider);
    const apiKey = providerKey(provider, req.body.apiKey);
    if (!apiKey) return res.status(401).json({ error: "Missing API Key" });

    try {
        if (provider === 'gemini') {
            const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${apiKey}`);
            if (!response.ok) throw new Error("API Error: Valid Key Required");
            const data = await response.json();
            const validModels = (data.models || [])
                .filter(m => m.supportedGenerationMethods && m.supportedGenerationMethods.includes('generateContent'))
                .map(m => ({ id: m.name.replace('models/', ''), name: m.displayName || m.name, version: m.version }));
            return res.json({ success: true, provider, models: validModels });
        }

        const cfg = AI_PROVIDERS[provider];
        const headers = provider === 'anthropic'
            ? { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' }
            : { 'Authorization': `Bearer ${apiKey}` };
        const response = await fetch(`${cfg.base}/models`, { headers });
        if (!response.ok) throw new Error(`${cfg.label} API Error: valid key required (HTTP ${response.status})`);
        const data = await response.json();
        const list = (data.data || data.models || []).map(m => ({
            id: m.id || m.name,
            name: m.display_name || m.displayName || m.id || m.name
        }));
        const validModels = list.length ? list : cfg.models.map(id => ({ id, name: id }));
        res.json({ success: true, provider, models: validModels });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Compact host-state context for the cognitive prompt (never leads on its own).
function loadHostContext(project, full) {
    if (!project) return null;
    const dir = path.join(PROJECTS_DIR, project);
    const readJson = (name) => {
        const fp = path.join(dir, name);
        if (!fs.existsSync(fp)) return null;
        try { return JSON.parse(fs.readFileSync(fp, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }
    };
    const handles = readJson('device_handles.json');
    const surfaces = readJson('read_surfaces_audit.json');
    const sys = readJson('system_permissions_audit.json');
    const catalog = readJson('hid_device_catalog.json');
    if (!handles && !surfaces && !sys && !catalog) return null;

    const ctx = {};
    if (handles && Array.isArray(handles.DeviceHandles)) {
        ctx.deviceHandles = handles.DeviceHandles.slice(0, full ? 2000 : 20).map(h => ({
            process: h.ProcessName, pid: h.ProcessId, integrity: h.Integrity,
            session: h.SessionId, user: h.SessionUser, read: h.ReadAccess,
            access: h.GrantedAccess, device: h.DeviceKey || h.ObjectName
        }));
    }
    if (surfaces && Array.isArray(surfaces.DirectLeads)) {
        ctx.readSurfaceLeads = surfaces.DirectLeads.slice(0, full ? 2000 : 20).map(l => ({
            severity: l.Severity, primitive: l.ExploitPrimitive, readableFrom: l.ReadableFrom, path: l.Path
        }));
    }
    if (sys && Array.isArray(sys.DirectLeads)) {
        ctx.systemPermissionLeads = sys.DirectLeads.slice(0, full ? 2000 : 20).map(l => ({
            severity: l.Severity, primitive: l.ExploitPrimitive, path: l.Path, principal: l.EffectivePrincipal
        }));
    }
    if (catalog && Array.isArray(catalog.ReadSurfaces)) {
        ctx.hidMirrorCollections = catalog.ReadSurfaces.filter(e => e.MirrorSignature === true).slice(0, full ? 2000 : 10).map(e => ({
            device: e.DeviceKey, usage: String(e.UsagePage) + '/' + String(e.Usage), canRead: e.CanRead
        }));
    }
    return ctx;
}

// Single source of truth for the cognitive prompt (used by both the analysis and the preview).
// Strip a previous AI verdict from the fields the model will see, so a re-analysis is not
// anchored on its own earlier output. When the UI kept the pre-AI text, reuse it.
function sanitizeQueueForPrompt(queue) {
    const isAi = (v) => /\[VERDICT:/.test(String(v || ''));
    return queue.map(item => {
        const copy = { ...item };
        if (isAi(copy.Hint) || isAi(copy.DetailedReason)) {
            copy.Hint = copy._origHint !== undefined ? copy._origHint : '';
            copy.DetailedReason = copy._origDetailedReason !== undefined ? copy._origDetailedReason : '';
        }
        delete copy._origHint;
        delete copy._origDetailedReason;
        return copy;
    });
}
function buildPrompt(chunk, hostContextText) {
    return `You are a skeptical, elite Security Researcher analyzing Sysinternals Procmon / ETW telemetry.
You are hunting for Local Privilege Escalation (LPE), UAC Bypasses, Admin-to-SYSTEM escalations, DLL/COM Hijacking, oplock arbitrary-write primitives, NTLM coercion vectors, and read-side information disclosure (sensitive input capture, readable credentials, privileged memory/data reads).

CRITICAL INSTRUCTIONS:
1. BE CREATIVE BUT SKEPTICAL: Think like a Red Teamer and a Security Researcher. Consider all execution vectors (DLL sideloading, oplock + NTFS junction arbitrary write, REG_LINK redirection, COM hijacking, environment variable hijacking, scheduled tasks, coerced authentication). Do NOT simply assume every interaction is a vulnerability.
2. CALL OUT FALSE POSITIVES: High-privileged processes (e.g. MsMpEng.exe, SearchIndexer.exe, svchost.exe) routinely map or read user files purely for scanning, indexing, or telemetry. Check 'FilterReason' (e.g. 'PagingIO_or_KernelAttribution', 'OpenReparsePoint_AlwaysSet', 'OpenLink_AlwaysSet', 'BenignReaderOnly', 'Same_Level', 'PrivilegedActor_NoRuleMatched', 'PersistenceBinary_NoPrivilegedConsumer') and 'OpenReparsePoint'/'AllOpenReparsePoint'/'OpenLink'/'AllOpenLink'. If it looks like a benign operation or a typical AV scan, explicitly declare it a False Positive and explain why.
3. PERSPECTIVE & INTEGRITY RULES: Evaluate 'WritableFrom' ('LowPriv', 'MediumILAdmin', 'HighILAdmin'), 'IntegrityLabel', 'Integrity' / 'HighestIntegrity', and 'EffectivePrincipal'.
   - 'LowPriv' writable + 'High'/'System' consumer = LPE candidate.
   - 'MediumILAdmin' writable + 'High' auto-elevating consumer = UAC Bypass candidate.
   - 'HighILAdmin' writable + 'System' consumer = Admin-to-SYSTEM candidate (NOT a low-priv LPE).
   - If the consumer Integrity is 'Low', 'Medium', 'Medium Plus', or 'AppContainer' and no privileged actor is involved, state clearly that it is NOT a standalone LPE (unless it is a latent persistence binary that a privileged service/task later loads).
4. PROVIDE A CONFIDENCE VERDICT: Prefix your analysis string ('Hint' or 'DetailedReason') with an explicit confidence verdict tag: "[VERDICT: HIGH CONFIDENCE LPE]", "[VERDICT: HIGH CONFIDENCE HIJACKING]", "[VERDICT: HIGH CONFIDENCE DISCLOSURE]" (read-side leads), "[VERDICT: LIKELY FALSE POSITIVE]", "[VERDICT: AMBIGUOUS - NEEDS REVERSING]", or "[VERDICT: NEEDS DYNAMIC VERIFICATION]" (the trace cannot settle it).
5. IMPERSONATION & SQOS CONTEXT: Use 'Impersonating', 'EffectivePrincipal', 'SqosLevel', 'Operation', 'OperationDirection', and 'Detail' to justify your verdict.
6. PRESERVE SCHEMA: Keep every input field intact (especially 'OrigIdx' and 'Path') and update 'Hint' (and 'DetailedReason' if present) with your analysis.
7. SIGNATURE-ONLY TRUST IS NOT AUTHENTICATION: if a privileged consumer accepts a request because the caller's image is signed, do not treat that as a mitigation. Flag the bypass routes: a lower-integrity signed host, injection into a signed (non-PPL) process, a sideloaded DLL in an old/unrelated signed binary, or attacker-controlled arguments to a signed proxy.
8. READ-SIDE LEADS ARE DISCLOSURE, NOT ESCALATION: for primitives like Device_Handle_Read, Hid_Device_Handle_Read or CredentialFile_Readable, and for any lead carrying ReadableFrom/ReadableBy* fields, answer "can a lower-integrity or different-session principal read this data?", not "does this escalate to SYSTEM?". A read handle held by a privileged process (System svchost, a vendor service) is the normal steady state and does NOT refute the lead. Use LIKELY FALSE POSITIVE only when a lower-privilege probe/DACL shows the data cannot be read, or the data class is provably non-sensitive. Otherwise use [VERDICT: NEEDS DYNAMIC VERIFICATION] and list the exact tests, e.g. read one report while typing at the console, read from another session/user, verify secure-desktop coverage, and identify the data class from the usage page/usage. A keyboard-capable collection (usage page 0x01 / usage 0x06) or a vendor mirror matching keystroke state is high value even when the current holder is System; consumer-control (0x0C) media/volume keys are lower value. Use the catalog usage page/usage and MirrorSignature to say which it is.

${hostContextText}Input JSON:
${JSON.stringify(chunk)}

Return a raw JSON array of objects with the exact same fields as input, replacing 'Hint' with your advanced deductive analysis. Do NOT use markdown codeblock wrappers (\`\`\`json). Return STRICTLY JSON.`;
}
// API: build the exact prompt a request would send, for the confirmation modal.
app.post('/api/preview-prompt', (req, res) => {
    try {
        const queue = req.body.queue;
        if (!Array.isArray(queue) || queue.length === 0) return res.status(400).json({ success: false, error: 'Invalid queue' });
        const project = sanitizeProjectName(String(req.body.project || ''));
        const mode = String(req.body.contextMode || 'compact') === 'full' ? 'full' : 'compact';
        const chunk = sanitizeQueueForPrompt(queue).slice(0, 150);
        const toText = (ctx) => ctx
            ? 'HOST-STATE CONTEXT (context only - correlate with the leads, never invent a lead from it):\n' + JSON.stringify(ctx)
            : '';
        const compactPrompt = buildPrompt(chunk, toText(loadHostContext(project, false)));
        const fullPrompt = buildPrompt(chunk, toText(loadHostContext(project, true)));
        const prompt = mode === 'full' ? fullPrompt : compactPrompt;
        const LIMIT_CHARS = 400000;
        res.json({
            success: true,
            mode,
            prompt,
            chars: prompt.length,
            approxTokens: Math.ceil(prompt.length / 4),
            chunkSize: chunk.length,
            compact: { chars: compactPrompt.length, approxTokens: Math.ceil(compactPrompt.length / 4) },
            full: { chars: fullPrompt.length, approxTokens: Math.ceil(fullPrompt.length / 4), tooLarge: fullPrompt.length > LIMIT_CHARS }
        });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});
app.post('/api/analyze-stream', async (req, res) => {
    const provider = resolveProvider(req.body.provider);
    const apiKey = providerKey(provider, req.body.apiKey);
    const { modelId, queue, project } = req.body;
    if (!apiKey) return res.status(401).json({ error: "Missing API Key" });
    if (!queue || !Array.isArray(queue)) return res.status(400).json({ error: "Invalid queue array" });
    const contextMode = String(req.body.contextMode || 'compact') === 'full' ? 'full' : 'compact';
    const hostContext = loadHostContext(sanitizeProjectName(String(project || '')), contextMode === 'full');
    const hostContextText = hostContext
        ? 'HOST-STATE CONTEXT (context only - correlate with the leads, never invent a lead from it):\n' + JSON.stringify(hostContext)
        : '';

    // Setup Server-Sent Events
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    try {
        // Provider is selected in the UI; the prompt below is provider-agnostic.

        // Chunking the queue into larger groups of 150 to heavily preserve rate limits (15 RPM free tier)
        let tokensUsed = 0;
        let tokensIn = 0;
        let tokensOut = 0;
        let costUsd = 0;
        const modelUsed = modelId || AI_PROVIDERS[provider].models[0];
        const chunkSize = 150;

        for (let i = 0; i < queue.length; i += chunkSize) {
            const chunk = queue.slice(i, i + chunkSize);

            const prompt = buildPrompt(sanitizeQueueForPrompt(chunk), hostContextText);

            let retries = 0;
            let success = false;

            while (!success && retries < 3) {
                try {
                    const aiResult = await callAI(provider, apiKey, modelId, prompt, (delta) => {
                        res.write(`data: ${JSON.stringify({ type: 'stream', chars: String(delta).length })}\n\n`);
                    });
                    let responseText = String(aiResult.text || '').trim();
                    tokensUsed += (aiResult.tokens || 150);
                    tokensIn += (aiResult.inputTokens || 0);
                    tokensOut += (aiResult.outputTokens || 0);
                    costUsd += estimateCostUsd(provider, modelUsed, aiResult.inputTokens || 0, aiResult.outputTokens || 0);
                    let jsonStr = responseText;
                    
                    // Fallback to strip markdown if present
                    if (jsonStr.startsWith('```json')) {
                        jsonStr = jsonStr.replace(/^```json\n/, '').replace(/\n```$/, '');
                    }

                    // Systematically yank out the JSON array ignoring all conversational filler
                    const arrayMatch = jsonStr.match(/\[\s*\{[\s\S]*\}\s*\]/);
                    if (arrayMatch) {
                        jsonStr = arrayMatch[0];
                    }

                    const jsonArray = JSON.parse(jsonStr);

                    // Send the chunk update
                    res.write(`data: ${JSON.stringify({ type: 'chunk', items: jsonArray, currentTokensUsed: tokensUsed })}\n\n`);
                    success = true; // Loop break indicator
                } catch (err) {
                    // Check explicitly for Free Tier RPM 429
                    if ((err.status === 429 || err.message.includes('429')) && retries < 2) {
                        res.write(`data: ${JSON.stringify({ type: 'error', message: "[QUOTA REACHED] Going to sleep for 60 seconds natively to reset Free Tier limits..." })}\n\n`);
                        await new Promise(resolve => setTimeout(resolve, 61000));
                        retries++;
                    } else {
                        res.write(`data: ${JSON.stringify({ type: 'error', message: "Failed segment: " + err.message })}\n\n`);
                        break;
                    }
                }
            }
        }

        res.write(`data: ${JSON.stringify({
            type: 'done',
            finalTokens: tokensUsed,
            tokensIn,
            tokensOut,
            estimatedCostUsd: Number(costUsd.toFixed(6)),
            provider,
            model: modelUsed
        })}\n\n`);
        res.end();
    } catch (e) {
        res.write(`data: ${JSON.stringify({ type: 'error', message: 'Fatal API Error: ' + e.message })}\n\n`);
        res.end();
    }
});

// --- MARKDOWN REPORT MANAGEMENT API ---

// API: Upload .md Report
app.post('/api/upload-report', upload.single('reportFile'), (req, res) => {
    const activeProject = sanitizeProjectName(req.body.project);
    const projReports = path.join(PROJECTS_DIR, activeProject, 'reports');
    if (!fs.existsSync(projReports)) fs.mkdirSync(projReports, { recursive: true });

    if (!req.file || path.extname(req.file.originalname).toLowerCase() !== '.md') {
        if (req.file) {
            try { fs.unlinkSync(req.file.path); } catch (ex) { }
        }
        return res.status(400).json({ error: 'Must be an .md file' });
    }

    const safeName = sanitizeFileName(req.file.originalname);
    const targetPath = path.join(projReports, safeName);
    fs.renameSync(req.file.path, targetPath);
    res.json({ success: true });
});

// API: Fetch and Parse Reports
app.post('/api/reports', (req, res) => {
    const activeProject = sanitizeProjectName((req.body || {}).project);
    const projReports = path.join(PROJECTS_DIR, activeProject, 'reports');

    if (!fs.existsSync(projReports)) {
        return res.json({ success: true, reports: [] });
    }

    const reports = [];
    const files = fs.readdirSync(projReports).filter(f => f.endsWith('.md'));

    for (const f of files) {
        const content = fs.readFileSync(path.join(projReports, f), 'utf8');
        const lines = content.split('\n');
        const findings = [];
        let curFinding = null;

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const matchUnchecked = line.match(/^\s*-\s*\[ \]\s*(.*)/);
            const matchChecked = line.match(/^\s*-\s*\[[xX]\]\s*(.*)/);

            if (matchUnchecked || matchChecked) {
                if (curFinding) findings.push(curFinding);
                curFinding = {
                    id: i, // index of line to easily rewrite it later
                    text: (matchUnchecked ? matchUnchecked[1] : matchChecked[1]).trim(),
                    checked: !!matchChecked,
                    details: []
                };
            } else if (curFinding && line.trim().startsWith('-')) {
                curFinding.details.push(line.trim());
            }
        }
        if (curFinding) findings.push(curFinding);

        reports.push({ file: f, findings });
    }

    res.json({ success: true, reports });
});

// API: Toggle findings inside the MD natively!
app.post('/api/toggle-report', (req, res) => {
    const { project, file, lineIndex, checkState } = req.body || {};
    if (!file) return res.status(400).json({ error: 'Missing file name' });
    const activeProject = sanitizeProjectName(project);
    const safeFile = sanitizeFileName(file);
    const reportsRoot = path.join(PROJECTS_DIR, activeProject, 'reports');
    const filePath = path.join(reportsRoot, safeFile);
    if (!filePath.startsWith(reportsRoot) || !fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'File not found' });
    }

    const lines = fs.readFileSync(filePath, 'utf8').split('\n');
    if (lineIndex >= 0 && lineIndex < lines.length) {
        if (checkState) {
            lines[lineIndex] = lines[lineIndex].replace(/-\s*\[ \]/, '- [x]');
        } else {
            lines[lineIndex] = lines[lineIndex].replace(/-\s*\[[xX]\]/, '- [ ]');
        }
        fs.writeFileSync(filePath, lines.join('\n'));
        res.json({ success: true });
    } else {
        res.status(400).json({ error: 'Invalid line index' });
    }
});

// --- RESEARCH PROMPTS API ---

// Catalog of agentic research prompts (Markdown files at the project root).
// Each entry maps an exploitation primitive class to the prompt that an
// operator should hand to a downstream research agent (Claude Code,
// Antigravity, etc.).
const RESEARCH_PROMPTS = [
    {
        id: 'lpe',
        title: 'LPE (Local Privilege Escalation)',
        file: 'LPE_Research_Prompt.md',
        categories: ['LPE'],
        description: 'Reparse-point / REG_LINK / NTLM-coercion / oplock-junction primitives — medium IL → SYSTEM chains via privileged consumers of user-controllable namespaces.',
        primitives: [
            'SMB_Coercion', 'Oplock_ArbitraryWrite', 'Pipe_Plant_Redirect', 'Pipe_Hijack',
            'Pipe_Instance_Squat', 'Pipe_Client_IPC_Sink',
            'Registry_Coercion', 'Registry_BufferOverflow_TOCTOU', 'Registry_Data_Path_Reference',
            'Binary_Plant_HighPriv', 'Binary_Plant_UserSpace', 'File_DeleteChild_Recreate',
            'SxS_DotLocal', 'Dependency_Hijack', 'Config_Poison', 'AppExecAlias_Plant',
            'PowerShell_Profile', 'Electron_AsarTamper', 'ACL_WriteDac_WriteOwner',
            'Arbitrary_DACL_Overwrite', 'Arbitrary_Delete_ConfigMsi_LPE', 'Arbitrary_Move_FileRename',
            'Parent_Directory_Reparse_Bypass', 'BackupSemantics_DACL_Bypass', 'Signature_TOCTOU_Bypass',
            'CheckThenUse_Reparse_TOCTOU', 'COM_HKLM_Hijack', 'RPC_Unauthenticated_PathSink',
            'DCOM_Privileged_Activation', 'WMI_LocalSystemHost_Sink', 'Service_OnDemand_Trigger_Chain',
            'ScheduledTask_OnDemand_Run', 'Leaked_Privileged_Handle', 'SharedSection_MemoryTamper'
        ]
    },
    {
        id: 'sandbox_escape',
        title: 'Sandbox Escape (AppContainer / LPAC / Low-IL)',
        file: 'SandboxEscape_Research_Prompt.md',
        categories: ['Sandbox_Escape'],
        description: 'AppContainer (S-1-15-2-1), LPAC (S-1-15-2-2), Capability SID (S-1-15-3-*), and Low-IL escape surfaces into Medium/High/System consumers.',
        primitives: ['AppContainer_Sandbox_Escape']
    },
    {
        id: 'uac',
        title: 'UAC Bypass',
        file: 'UAC_Bypass_Research_Prompt.md',
        categories: ['UAC_Bypass'],
        description: 'Auto-elevating Microsoft binaries that consume user-controllable HKCU keys / env vars / per-user COM registrations, plus UIPI High-IL interactive window sinks.',
        primitives: ['COM_Hijack_HKCU', 'Env_Hijack_HKCU', 'UIPI_HighIL_MessageSink']
    },
    {
        id: 'rce_lateral',
        title: 'RCE / Lateral Movement',
        file: 'RCE_LateralMovement_Research_Prompt.md',
        categories: ['RCE_Lateral'],
        description: 'NTLM coercion + relay, credential capture, deserialization sinks, framework-config poisoning, web-shell planting.',
        primitives: ['URL_NTLM_Coerce', 'Theme_NTLM_Coerce', 'DesktopIni_Coerce', 'WebShell_Plant', 'LNK_Hijack', 'Cert_Plant']
    },
    {
        id: 'proxy',
        title: 'Proxy Execution / LOLBins',
        file: 'ProxyExecution_LOLBin_Research_Prompt.md',
        categories: ['Proxy_Execution'],
        description: 'Living-off-the-Land binary abuse: signed Microsoft binaries parsing writable files in ways that yield code execution past WDAC / AppLocker / SAC.',
        primitives: ['LOLBin_Proxy', 'AutoRun_Persistence']
    },
    {
        id: 'admin_kernel',
        title: 'Admin → SYSTEM / Kernel',
        file: 'AdminToSystemKernel_Research_Prompt.md',
        categories: ['Admin_To_System'],
        description: 'High-IL admin → SYSTEM token, and SYSTEM → kernel primitives. Service hijacks, IFEO/AeDebug, scheduled-task plant, BYOVD, kernel device IOCTL surfaces.',
        primitives: ['Service_BinaryPath', 'IFEO_Debugger', 'AeDebug', 'ScheduledTask_Plant', 'Kernel_Device_IOCTL_Surface']
    },
    {
        id: 'device_read',
        title: 'Read-Side Disclosure (Input Capture / Credentials / Device Reads)',
        file: 'DeviceRead_Research_Prompt.md',
        categories: ['Credential_Capture', 'Information_Disclosure', 'Persistence'],
        description: 'Read-side primitives: readable credential files/registry values, HID vendor-collection key-state mirrors, OS-exclusive HID invariant breaks, PROCESS_VM_READ cross-IL, console injection and shared sections. Escalates by credential reuse, not code execution.',
        primitives: [
            'CredentialFile_Readable', 'RegistrySecret_Readable',
            'Hid_InputCapture_SharedTLC', 'Hid_InputCapture_SystemTLC',
            'Hid_DeviceStateLeak', 'Hid_CommandChannel_Write', 'Hid_Device_Handle_Read', 'Device_Handle_Read', 'Device_Read_Observed',
            'ConDrv_InputInjection', 'ConDrv_ConsoleRead',
            'ProcessMemory_Read_CrossIL', 'Section_Read_CrossIL',
            'DeviceDirectOpen_Bypass', 'Pipe_Client_Read'
        ]
    }
];

// API: List available research prompts (catalog only — no body payload)
// API: read-surface audits (read_surfaces_audit.json / device_read_surfaces.json / read_surfaces.json).
// Static, read-only: serves whatever the Enrich-ReadSurfaces / Probe-HidSurface / parser stages produced.
const ENRICH_SCRIPTS = {
    catalog: path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'Probe-HidSurface.ps1'),
    handles: DEVICE_HANDLE_SCRIPT,
    readSurfaces: path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'EnrichReadSurfaces.ps1'),
    wireless: path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'Get-WirelessInventory.ps1'),
    usb: path.join(ROOT_DIR, 'skills', 'Enrich-ReadSurfaces', 'scripts', 'Get-UsbInventory.ps1'),
    systemPermissions: path.join(ROOT_DIR, 'skills', 'Enrich-SystemPermissions', 'scripts', 'EnrichSystemPermissions.ps1')
};

// Runs the read-side enrichers into a project dir. Each step is independent: a failure is
// reported, not fatal.
function runEnrichment(dir, opts) {
    const results = [];
    const step = (name, script, args, timeout) => {
        const t0 = Date.now();
        try {
            execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script, ...args], { cwd: ROOT_DIR, timeout, windowsHide: true });
            results.push({ step: name, ok: true, seconds: Math.round((Date.now() - t0) / 1000) });
        } catch (e) {
            results.push({ step: name, ok: false, seconds: Math.round((Date.now() - t0) / 1000), error: String(e.message).slice(0, 300) });
        }
    };
    step('hid_catalog', ENRICH_SCRIPTS.catalog, ['-OutputPath', path.join(dir, 'hid_device_catalog.json'), '-Silent'], 120000);
    step('device_handles', ENRICH_SCRIPTS.handles, ['-OutputPath', path.join(dir, 'device_handles.json'), '-DeviceCatalogPath', path.join(dir, 'hid_device_catalog.json'), '-Silent'], 200000);
    step('read_surfaces', ENRICH_SCRIPTS.readSurfaces, ['-OutputPath', path.join(dir, 'read_surfaces_audit.json'), '-Silent'], 180000);
    step('wireless_inventory', ENRICH_SCRIPTS.wireless, ['-OutputPath', path.join(dir, 'wireless_inventory.json'), '-Silent'], 120000);
    if (opts && opts.systemPermissions) {
        step('system_permissions', ENRICH_SCRIPTS.systemPermissions, ['-OutputPath', path.join(dir, 'system_permissions_audit.json'), '-SkipWmi', '-Silent'], 180000);
    }
    return results;
}

const ENRICH_STEPS = [
    { id: 'hid_catalog', label: 'HID catalog', script: ENRICH_SCRIPTS.catalog, timeout: 120000,
      args: (dir) => ['-OutputPath', path.join(dir, 'hid_device_catalog.json'), '-Silent'] },
    { id: 'device_handles', label: 'device handle audit', script: ENRICH_SCRIPTS.handles, timeout: 300000,
      args: (dir) => ['-OutputPath', path.join(dir, 'device_handles.json'), '-DeviceCatalogPath', path.join(dir, 'hid_device_catalog.json')] },
    { id: 'read_surfaces', label: 'read-surface audit', script: ENRICH_SCRIPTS.readSurfaces, timeout: 180000,
      args: (dir) => ['-OutputPath', path.join(dir, 'read_surfaces_audit.json'), '-Silent'] },
    { id: 'usb_inventory', label: 'USB inventory', script: ENRICH_SCRIPTS.usb, timeout: 120000,
      args: (dir) => ['-OutputPath', path.join(dir, 'usb_inventory.json'), '-Silent'] },
    { id: 'wireless_inventory', label: 'wireless inventory', script: ENRICH_SCRIPTS.wireless, timeout: 120000,
      args: (dir) => ['-OutputPath', path.join(dir, 'wireless_inventory.json'), '-Silent'] },
    { id: 'system_permissions', label: 'subsystem DACL audit', script: ENRICH_SCRIPTS.systemPermissions, timeout: 180000, optional: true,
      args: (dir) => ['-OutputPath', path.join(dir, 'system_permissions_audit.json'), '-SkipWmi', '-Silent'] }
];

// Streams one status line per step (and any [*] lines the scripts print) instead of blocking.
app.post('/api/enrich', (req, res) => {
    const project = sanitizeProjectName(String((req.body || {}).project || ''));
    const dir = project ? path.join(PROJECTS_DIR, project) : ROOT_DIR;
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const withSys = !!(req.body || {}).systemPermissions;

    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Cache-Control', 'no-cache');
    res.flushHeaders();
    res.write(JSON.stringify({ status: 'Starting enrichments...' }) + '\n');

    const results = [];
    let index = 0;
    const next = () => {
        const step = ENRICH_STEPS[index];
        if (!step || (step.optional && !withSys)) return finish();
        const t0 = Date.now();
        res.write(JSON.stringify({ status: 'Running ' + step.label + '...' }) + '\n');
        let settled = false;
        const child = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', step.script, ...step.args(dir)], { cwd: ROOT_DIR });
        let buf = '';
        child.stdout.on('data', (data) => {
            buf += data.toString();
            const lines = buf.split('\n');
            buf = lines.pop();
            for (const line of lines) {
                const t = line.trim();
                if (/^\[[*+!]\]/.test(t)) res.write(JSON.stringify({ status: t.replace(/^\[[*+!]\]\s*/, '') }) + '\n');
            }
        });
        child.stderr.on('data', () => {});
        const settle = (ok, error) => {
            if (settled) return;
            settled = true;
            results.push({ step: step.id, ok, seconds: Math.round((Date.now() - t0) / 1000), error });
            res.write(JSON.stringify({ step: step.id, ok, seconds: results[results.length - 1].seconds }) + '\n');
            index++;
            next();
        };
        child.on('error', (e) => settle(false, e.message));
        child.on('close', (code) => settle(code === 0, code === 0 ? undefined : ('exit ' + code)));
    };
    const finish = () => {
        if (!res.writableEnded) {
            res.write(JSON.stringify({ done: true, success: results.every(r => r.ok), dir, results }) + '\n');
            res.end();
        }
    };
    next();
});
const ANALYZE_SCRIPT = path.join(ROOT_DIR, 'skills', 'Analyze-ExecutionLeads', 'scripts', 'AnalyzeExecutionLeads.ps1');

// Re-run the analyzer over an existing project (no re-parse). Picks up a fresh device-handle
// audit and read-surface feeds without re-uploading the trace.
app.post('/api/reanalyze', (req, res) => {
    try {
        const project = sanitizeProjectName(String((req.body || {}).project || ''));
        if (!project) return res.status(400).json({ success: false, error: 'Missing project' });
        const dir = path.join(PROJECTS_DIR, project);
        const feed = path.join(dir, 'writable_paths.json');
        if (!fs.existsSync(feed)) return res.status(404).json({ success: false, error: 'Project has no parsed feed (upload a trace first)' });
        const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ANALYZE_SCRIPT, '-JsonFeed', feed, '-OutputPath', dir, '-Silent'];
        const dha = path.join(dir, 'device_handles.json');
        if (fs.existsSync(dha)) { args.push('-DeviceHandleAuditPath', dha); }
        execFileSync('powershell.exe', args, { cwd: ROOT_DIR, timeout: 900000, windowsHide: true });
        const hc = readSafeJson(path.join(dir, 'high_confidence_leads.json'));
        const cg = readSafeJson(path.join(dir, 'cognitive_review_queue.json'));
        res.json({ success: true, leads: Array.isArray(hc) ? hc.length : 0, cognitive: Array.isArray(cg) ? cg.length : 0 });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});
app.get('/api/read-surfaces', (req, res) => {
    const project = sanitizeProjectName(String((req.query || {}).project || ''));
    const dirs = [];
    if (project) dirs.push(path.join(PROJECTS_DIR, project));
    dirs.push(ROOT_DIR);
    const feeds = {};
    for (const dir of dirs) {
        for (const name of ['read_surfaces_audit.json', 'device_read_surfaces.json', 'read_surfaces.json', 'hid_device_catalog.json', 'device_handles.json', 'wireless_inventory.json']) {
            if (feeds[name]) continue;
            const filePath = path.join(dir, name);
            if (!fs.existsSync(filePath)) continue;
            try {
                feeds[name] = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
            } catch (e) {
                feeds[name] = { error: e.message };
            }
        }
    }
    res.json({ success: true, project: project || null, feeds });
});
// API: run the point-in-time device-handle audit on demand.
app.post('/api/device-handles/audit', (req, res) => {
    try {
        const target = path.join(ROOT_DIR, 'device_handles.json');
        const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', DEVICE_HANDLE_SCRIPT, '-OutputPath', target, '-Silent'];
        const catalog = path.join(ROOT_DIR, 'hid_device_catalog.json');
        if (fs.existsSync(catalog)) { args.push('-DeviceCatalogPath', catalog); }
        execFileSync('powershell.exe', args, { cwd: ROOT_DIR, timeout: 120000, windowsHide: true });
        res.json({ success: true, audit: JSON.parse(fs.readFileSync(target, 'utf8').replace(/^\uFEFF/, '')) });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});
app.get('/api/research-prompts', (req, res) => {
    const list = RESEARCH_PROMPTS.map(p => {
        const filePath = path.join(ROOT_DIR, p.file);
        return {
            id: p.id,
            title: p.title,
            file: p.file,
            description: p.description,
            categories: p.categories || [],
            primitives: p.primitives,
            available: fs.existsSync(filePath)
        };
    });
    res.json({ success: true, prompts: list });
});

// API: Fetch one prompt's body. Hardened to disallow ../ traversal.
app.get('/api/research-prompts/:id', (req, res) => {
    const entry = RESEARCH_PROMPTS.find(p => p.id === req.params.id);
    if (!entry) return res.status(404).json({ error: 'Unknown prompt id' });

    const filePath = path.join(ROOT_DIR, entry.file);
    if (!filePath.startsWith(ROOT_DIR)) {
        return res.status(400).json({ error: 'Path traversal denied' });
    }
    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'Prompt file missing on disk' });
    }
    try {
        const content = fs.readFileSync(filePath, 'utf8');
        res.json({ success: true, id: entry.id, title: entry.title, file: entry.file, content });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// API: Map an ExploitPrimitive (or list of them) → the best matching prompt id.
// Used by the UI's "open research prompt for this lead" button.
//
// Multi-tag leads pass `categories` (ordered, primary first). Category routing
// wins because it is what the analyzer/Research-Lead pipeline uses; the
// primitive map is kept as a fallback for single-tag producers and older JSON.
app.post('/api/research-prompts/match', (req, res) => {
    const { primitive, categories } = req.body || {};
    const catList = Array.isArray(categories)
        ? categories.map(c => String(c || '').trim()).filter(Boolean)
        : [];
    if (!primitive && catList.length === 0) {
        return res.status(400).json({ error: 'Missing primitive or categories' });
    }

    const matches = [];
    for (const cat of catList) {
        const entry = RESEARCH_PROMPTS.find(p => (p.categories || []).includes(cat));
        if (!entry) continue;
        if (matches.some(m => m.id === entry.id)) continue;
        matches.push({ category: cat, id: entry.id, title: entry.title, file: entry.file });
    }

    if (matches.length > 0) {
        return res.json({
            success: true,
            matches,
            id: matches[0].id,
            title: matches[0].title,
            fallback: false
        });
    }

    const target = String(primitive || '').trim();
    const byPrimitive = target ? RESEARCH_PROMPTS.find(p => p.primitives.includes(target)) : null;
    if (byPrimitive) {
        return res.json({
            success: true,
            matches: [{ category: catList[0] || null, id: byPrimitive.id, title: byPrimitive.title, file: byPrimitive.file }],
            id: byPrimitive.id,
            title: byPrimitive.title,
            fallback: false
        });
    }

    // Fallback: LPE prompt is the universal default for ambiguous leads.
    const fallback = RESEARCH_PROMPTS.find(p => p.id === 'lpe');
    res.json({
        success: true,
        matches: [{ category: catList[0] || null, id: fallback.id, title: fallback.title, file: fallback.file }],
        id: fallback.id,
        title: fallback.title,
        fallback: true
    });
});

// --- RESEARCH-LEAD SKILL API ---
// Stages per-lead Execution_Lead_N\ workspaces by invoking
// skills/Research-Lead/scripts/Start-LeadResearch.ps1. Hard-gated: requires
// `confirmed: true`, a snapshot string, and a guiDriver string in the body.
// Refuses to run otherwise. Does NOT execute exploitation steps; only stages
// the workspace + manifests. The actual research is performed by an agent
// reading each lead's manifest.json.
app.post('/api/research/stage', (req, res) => {
    const { project, confirmed, snapshot, guiDriver, minSeverity, maxLeads } = req.body || {};
    if (!confirmed) {
        return res.status(400).json({
            error: 'Confirmation required. Set confirmed:true after the user has read the destructive-action warning, and supply snapshot + guiDriver.'
        });
    }
    if (!snapshot || !guiDriver) {
        return res.status(400).json({ error: 'Both snapshot and guiDriver are required when confirmed:true.' });
    }

    const activeProject = sanitizeProjectName(project);
    const projPath = path.join(PROJECTS_DIR, activeProject);
    const leadsJson = path.join(projPath, 'high_confidence_leads.json');
    if (!fs.existsSync(leadsJson)) {
        return res.status(404).json({ error: 'high_confidence_leads.json not found for this project.' });
    }

    const script = path.join(ROOT_DIR, 'skills', 'Research-Lead', 'scripts', 'Start-LeadResearch.ps1');
    if (!fs.existsSync(script)) {
        return res.status(500).json({ error: 'Research-Lead skill is missing. Did you pull the latest skills/ tree?' });
    }

    const allowedSeverities = ['Critical', 'High', 'Medium', 'Low'];
    const safeMinSeverity = allowedSeverities.includes(minSeverity) ? minSeverity : 'High';
    const safeMaxLeads = Math.max(1, Math.min(50, parseInt(maxLeads, 10) || 10));

    const args = [
        '-ExecutionPolicy', 'Bypass',
        '-File', script,
        '-LeadsJson', leadsJson,
        '-OutputRoot', projPath,
        '-MinSeverity', safeMinSeverity,
        '-MaxLeads', String(safeMaxLeads),
        '-Snapshot', String(snapshot),
        '-GuiDriver', String(guiDriver),
        '-Confirmed'
    ];

    const ps = spawn('powershell.exe', args, { cwd: ROOT_DIR });
    let stdout = '';
    let stderr = '';
    ps.stdout.on('data', d => stdout += d.toString());
    ps.stderr.on('data', d => stderr += d.toString());
    ps.on('close', (code) => {
        if (code !== 0) {
            return res.status(500).json({ error: 'Stage script failed.', code, stdout, stderr });
        }
        const statePath = path.join(projPath, '_research_state.json');
        const state = readSafeObject(statePath);
        res.json({ success: true, code, stdout, stderr, state });
    });
});

// API: Save raw memory states back to disk
app.post('/api/save-state', (req, res) => {
    const { project, highConfidence, cognitiveQueue } = req.body || {};
    if (!project) return res.status(400).json({ error: 'Missing project name' });

    const activeProject = sanitizeProjectName(project);
    const projPath = path.join(PROJECTS_DIR, activeProject);
    if (!fs.existsSync(projPath)) fs.mkdirSync(projPath, { recursive: true });

    if (Array.isArray(highConfidence)) {
        // Strip out the internal UI metadata props before saving
        const cleanHc = highConfidence.map(({ OrigIdx, _isHighConf, ...rest }) => rest);
        fs.writeFileSync(path.join(projPath, 'high_confidence_leads.json'), JSON.stringify(cleanHc, null, 4));
    }

    if (Array.isArray(cognitiveQueue)) {
        const cleanCg = cognitiveQueue.map(({ OrigIdx, _isHighConf, ...rest }) => rest);
        fs.writeFileSync(path.join(projPath, 'cognitive_review_queue.json'), JSON.stringify(cleanCg, null, 4));
    }

    res.json({ success: true });
});

// API: automatic enrichment toggles (defaults from scans.json autoOnUpload).
app.get('/api/settings/auto-scans', (req, res) => {
    try {
        const reg = JSON.parse(fs.readFileSync(SCANS_REGISTRY_FILE, 'utf8').replace(/^\uFEFF/, ''));
        const current = loadAutoScanSettings();
        res.json({
            success: true,
            scans: (reg.scans || []).map(s => ({ id: s.id, title: s.title, enabled: current[s.id] !== false }))
        });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});

app.post('/api/settings/auto-scans', (req, res) => {
    try {
        const incoming = (req.body || {}).scans || {};
        const current = loadAutoScanSettings();
        for (const key of Object.keys(current)) {
            if (key in incoming) current[key] = !!incoming[key];
        }
        saveAutoScanSettings(current);
        res.json({ success: true, scans: current });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});
app.listen(port, () => {
    console.log(`[+] Web Dashboard running on http://localhost:${port}`);
    console.log(`[+] Awaiting connections...`);
});
