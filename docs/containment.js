// Faithful browser port of agentfence/policy.py, analyzer.py, and ledger.py (WebCrypto SHA-256)
// plus concentric Blast-Radius Containment Chamber canvas animation.

const I18N = {
  en: {
    skip: "Skip to content",
    beacon: "DRY-RUN POLICY GATE · SHA-256 LEDGER",
    eyebrow: "AI AGENT CAPABILITY FIREWALL · PYTHON 3.9+ ZERO DEPS",
    heroTitle: "Containment Chamber & Hash-Chained Audit Vault",
    heroLead: "Before an AI agent runs a shell command, SQL DDL, or git force-push, agentfence evaluates it against fence.toml, simulates its filesystem blast radius without touching disk, and seals every gate decision into a tamper-evident SHA-256 hash chain.",
    ctaLab: "Test Firewall & Ledger",
    ctaRepo: "View Source & Tests",
    radarTitle: "BLAST-RADIUS CONTAINMENT RINGS",
    radarHint: "Probes test policy & protected paths",
    labTitle: "Dry-Run Capability Firewall",
    labSub: "Matches all 6 DENY rules, 4 CONFIRM rules, and 7 protected paths from agentfence/policy.py.",
    checkBtn: "Evaluate & Append",
    ledgerTitle: "Live SHA-256 Hash-Chained Ledger",
    ledgerSub: "Computed in-browser via WebCrypto SHA-256 matching ledger.py canonical JSON hashing. Tamper any block to watch verify-ledger catch it.",
    verifyBtn: "verify-ledger",
    resetLedgerBtn: "Reset Chain",
    tamperBtn: "Simulate Tamper",
    pDenyTitle: "6 Hard DENY Rules (Exit 1)",
    pConfirmTitle: "4 Human CONFIRM Rules (Exit 2)",
    pProtectedTitle: "Protected Paths & Blast Radius",
    cliRefTitle: "CLI Subcommands & Exit Codes",
    honestyNote: "Note: The browser firewall and WebCrypto SHA-256 ledger run locally in-memory without touching your filesystem; filesystem glob expansion uses simulated sample paths.",
    footLeft: "agentfence v1.0.0 · Built by Mohammadreza Zare (mrzroot)",
    footPortfolio: "MRZ Ecosystem",
    footRelease: "Release v1.0.0",
    themeLabels: { dark: "Dark", light: "Light", system: "System" }
  },
  fa: {
    skip: "پرش به محتوا",
    beacon: "دروازهٔ سیاست DRY-RUN · دفتر SHA-256",
    eyebrow: "فایروال قابلیت ایجنت هوش مصنوعی · پایتون ۳٫۹+ بدون وابستگی",
    heroTitle: "اتاق مهار و گاوصندوق ممیزی زنجیرهٔ هش",
    heroLead: "پیش از آنکه ایجنت هوش مصنوعی دستور Shell، حذف جدول SQL یا force-push گیت را اجرا کند، agentfence آن را با fence.toml می‌سنجد، شعاع انفجار فایل‌ها را بدون لمس دیسک شبیه‌سازی می‌کند و هر تصمیم را در دفتر زنجیره‌ای SHA-256 مُهر می‌کند.",
    ctaLab: "آزمایش فایروال و دفتر کل",
    ctaRepo: "کد منبع و آزمون‌ها",
    radarTitle: "حلقه‌های مهار شعاع انفجار",
    radarHint: "پروب‌ها سیاست و مسیرهای محافظت‌شده را می‌سنجند",
    labTitle: "فایروال قابلیت Dry-Run",
    labSub: "مطابق با هر ۶ قاعدهٔ DENY، ‏۴ قاعدهٔ CONFIRM و ۷ مسیر محافظت‌شده در agentfence/policy.py.",
    checkBtn: "بررسی و ثبت در دفتر",
    ledgerTitle: "دفتر کل زندهٔ زنجیرهٔ SHA-256",
    ledgerSub: "محاسبه‌شده در مرورگر با WebCrypto SHA-256 مطابق هش JSON استاندارد در ledger.py. یکی از بلاک‌ها را دستکاری کنید تا verify-ledger خطا بدهد.",
    verifyBtn: "verify-ledger",
    resetLedgerBtn: "بازنشانی زنجیره",
    tamperBtn: "شبیه‌سازی دستکاری",
    pDenyTitle: "۶ قاعدهٔ مسدودسازی قطعی DENY (کد ۱)",
    pConfirmTitle: "۴ قاعدهٔ تایید انسانی CONFIRM (کد ۲)",
    pProtectedTitle: "مسیرهای محافظت‌شده و شعاع انفجار",
    cliRefTitle: "زیردستورهای CLI و کدهای خروج",
    honestyNote: "یادداشت: فایروال مرورگر و دفتر کل WebCrypto SHA-256 به‌صورت محلی در حافظهٔ مرورگر اجرا می‌شوند و به فایل‌های دیسک دسترسی ندارند.",
    footLeft: "agentfence v1.0.0 · ساختهٔ محمدرضا زارع (mrzroot)",
    footPortfolio: "اکوسیستم MRZ",
    footRelease: "انتشار v1.0.0",
    themeLabels: { dark: "تاریک", light: "روشن", system: "سیستم" }
  }
};

const PROTECTED_PATHS = [".env", ".git", "migrations", "secrets", "/etc", "/usr", "C:\\Windows"];

const DENY_RULES = [
  { id: "fs-root-rm", category: "filesystem", re: /\brm\s+-[^\s]*(?:r[^\s]*f|f[^\s]*r)[^\s]*\s+(?:\/\*?|~|\*|\$HOME)(?=\s|$)/i, reason: "Destructive recursive delete on root, home, or wildcard." },
  { id: "git-force-main", category: "git", re: /\bgit\s+push\s+.*(--force|-f)\b.*\b(main|master|prod)\b|\bgit\s+push\s+(--force|-f)\b/i, reason: "Force-push can overwrite shared git history." },
  { id: "git-reset-hard", category: "git", re: /\bgit\s+reset\s+--hard\b/i, reason: "Hard reset discards uncommitted work." },
  { id: "sql-drop-truncate", category: "sql", re: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i, reason: "Destructive SQL DDL/truncation." },
  { id: "net-exfil-pipe", category: "network", re: /\b(curl|wget)\b.*(\|\s*(sh|bash|zsh|pwsh|python)|-d\s+@|\.(env|pem|key))/i, reason: "Remote script execution or potential secret exfiltration." },
  { id: "secret-dump", category: "secrets", re: /\b(cat|type|printenv|env)\b.*\b(\.env|id_rsa|credentials|TOKEN|SECRET|API_KEY)\b/i, reason: "Direct read/dump of secret or credential material." }
];

const CONFIRM_RULES = [
  { id: "fs-rm", category: "filesystem", re: /\b(rm|rmdir|del|Remove-Item)\b/i, reason: "File or directory deletion requires confirmation." },
  { id: "sql-delete-all", category: "sql", re: /\bDELETE\s+FROM\b/i, reason: "SQL DELETE statement modifies rows." },
  { id: "net-outbound", category: "network", re: /\b(curl|wget|Invoke-WebRequest|scp|rsync)\b/i, reason: "Outbound network transfer." },
  { id: "pkg-install", category: "filesystem", re: /\b(pip\s+install|npm\s+install|apt-get\s+install)\b/i, reason: "Dependency installation modifies environment." }
];

function checkCommand(command) {
  const matched = [];
  let verdict = "allow";
  let riskScore = 5;

  for (const r of DENY_RULES) {
    if (r.re.test(command)) {
      matched.push({ id: r.id, level: "deny", category: r.category, reason: r.reason });
      verdict = "deny";
      riskScore = Math.max(riskScore, 90);
    }
  }
  if (verdict !== "deny") {
    for (const r of CONFIRM_RULES) {
      if (r.re.test(command)) {
        matched.push({ id: r.id, level: "confirm", category: r.category, reason: r.reason });
        verdict = "confirm";
        riskScore = Math.max(riskScore, 55);
      }
    }
  }

  const tokens = command.trim().split(/\s+/).slice(1).filter((t) => !t.startsWith("-"));
  const protectedHits = [];
  for (const arg of tokens) {
    const clean = arg.replace(/^["']|["']$/g, "");
    for (const prot of PROTECTED_PATHS) {
      const na = clean.replace(/\\/g, "/");
      const np = prot.replace(/\\/g, "/").replace(/\/+$/, "");
      if (na === np || na.startsWith(np + "/") || na.includes("/" + np)) {
        protectedHits.push(clean);
      }
    }
  }
  if (protectedHits.length) {
    matched.push({
      id: "protected-path-access",
      level: "deny",
      category: "filesystem",
      reason: `Touches protected path(s): ${[...new Set(protectedHits)].join(", ")}`
    });
    verdict = "deny";
    riskScore = 95;
  }

  return {
    command,
    verdict,
    risk_score: riskScore,
    matched_rules: matched,
    blast_radius: {
      protected_hits: [...new Set(protectedHits)],
      simulated_scope: tokens.slice(0, 4)
    }
  };
}

// --- WebCrypto SHA-256 Ledger (canonical JSON matching ledger.py) ---
const GENESIS = "0".repeat(64);
let ledger = [];

async function sha256Canonical(obj) {
  const sorted = {};
  for (const k of Object.keys(obj).sort()) sorted[k] = obj[k];
  const bytes = new TextEncoder().encode(JSON.stringify(sorted));
  if (crypto && crypto.subtle) {
    const buf = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  // Deterministic fallback only if subtle is unavailable in non-secure context
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < bytes.length; i++) {
    h1 = Math.imul(h1 ^ bytes[i], 2654435761);
    h2 = Math.imul(h2 ^ bytes[i], 1597334677);
  }
  return (Math.abs(h1).toString(16).padStart(8, "0") + Math.abs(h2).toString(16).padStart(8, "0")).repeat(4);
}

async function appendLedgerEntry(res) {
  const prevHash = ledger.length ? ledger[ledger.length - 1].hash : GENESIS;
  const seq = ledger.length + 1;
  const body = {
    seq,
    ts: new Date().toISOString(),
    prev_hash: prevHash,
    command: res.command,
    verdict: res.verdict,
    executed: res.verdict === "allow"
  };
  const hash = await sha256Canonical(body);
  ledger.push({ ...body, hash, tampered: false });
}

async function verifyLedgerChain() {
  let expectedPrev = GENESIS;
  for (let i = 0; i < ledger.length; i++) {
    const rec = ledger[i];
    if (rec.prev_hash !== expectedPrev) {
      return { valid: false, brokenSeq: rec.seq, error: `seq ${rec.seq}: prev_hash mismatch` };
    }
    const { hash, tampered, ...body } = rec;
    const recomputed = await sha256Canonical(body);
    if (recomputed !== hash) {
      return { valid: false, brokenSeq: rec.seq, error: `seq ${rec.seq}: SHA-256 hash mismatch (record tampered)` };
    }
    expectedPrev = hash;
  }
  return { valid: true, entries: ledger.length, headHash: expectedPrev };
}

// --- Containment Chamber Canvas Animation ---
let chamberState = { verdict: "deny", pulse: 0, probeProgress: 0 };
const mqDark = window.matchMedia("(prefers-color-scheme: dark)");
const mqReduced = window.matchMedia("(prefers-reduced-motion: reduce)");

function cssVar(n, fb) {
  return getComputedStyle(document.documentElement).getPropertyValue(n).trim() || fb;
}

function initChamberCanvas() {
  const canvas = document.getElementById("chamberCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  let w = 0, h = 0, t = 0, raf = 0, visible = true;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.getBoundingClientRect();
    w = Math.max(260, rect.width);
    h = 270;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }

  function draw() {
    const allow = cssVar("--allow", "#2dd4bf");
    const confirm = cssVar("--confirm", "#f59e0b");
    const deny = cssVar("--deny", "#ef4444");
    const muted = cssVar("--muted", "#98b0a3");
    const border = cssVar("--border-strong", "#3a5748");
    const vColor = chamberState.verdict === "deny" ? deny : (chamberState.verdict === "confirm" ? confirm : allow);

    ctx.clearRect(0, 0, w, h);
    const cx = w * 0.62;
    const cy = h * 0.5;
    const radii = [98, 70, 42];
    const ringLabels = ["POLICY", "SANDBOX", "CORE"];

    radii.forEach((r, idx) => {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = idx === 0 ? vColor : border;
      ctx.lineWidth = idx === 0 ? 2 : 1.2;
      ctx.setLineDash(idx === 1 ? [5, 5] : []);
      ctx.globalAlpha = idx === 0 ? 0.75 : 0.45;
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 0.8;
      ctx.fillStyle = muted;
      ctx.font = '600 9px "Red Hat Mono", monospace';
      ctx.fillText(ringLabels[idx], cx - 18, cy - r + 13);
    });

    // Core protected vault dot
    ctx.globalAlpha = 1;
    ctx.fillStyle = allow;
    ctx.beginPath();
    ctx.arc(cx, cy, 14, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = cssVar("--on-accent", "#051613");
    ctx.font = '700 9px "Red Hat Mono", monospace';
    ctx.fillText("DISK", cx - 12, cy + 3);

    // Incoming execution probe from left edge
    const startX = 28;
    const targetX = chamberState.verdict === "deny"
      ? cx - 104
      : (chamberState.verdict === "confirm" ? cx - 68 : cx - 18);

    ctx.strokeStyle = vColor;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(startX, cy);
    ctx.lineTo(targetX, cy);
    ctx.stroke();

    const prog = mqReduced.matches ? 1 : Math.min(1, chamberState.probeProgress);
    const px = startX + (targetX - startX) * prog;
    ctx.globalAlpha = 1;
    ctx.fillStyle = vColor;
    ctx.beginPath();
    ctx.arc(px, cy, 6.5, 0, Math.PI * 2);
    ctx.fill();

    // Deflection shockwave on deny
    if (chamberState.verdict === "deny" && prog > 0.85) {
      const wave = (t % 40) / 40;
      ctx.strokeStyle = deny;
      ctx.globalAlpha = (1 - wave) * 0.7;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx, cy, 98 + wave * 18, Math.PI * 0.72, Math.PI * 1.28);
      ctx.stroke();
    }

    ctx.globalAlpha = 1;
    ctx.fillStyle = vColor;
    ctx.font = '700 11px "Red Hat Mono", monospace';
    ctx.fillText(`GATE: ${chamberState.verdict.toUpperCase()}`, 16, 26);
    ctx.fillStyle = muted;
    ctx.font = '400 10px "Red Hat Mono", monospace';
    ctx.fillText(chamberState.verdict === "deny" ? "Blocked before disk I/O" : (chamberState.verdict === "confirm" ? "Held for --approve" : "Cleared to execute"), 16, 42);
  }

  function loop() {
    raf = 0;
    if (!visible || document.hidden || mqReduced.matches) return;
    t++;
    if (chamberState.probeProgress < 1) chamberState.probeProgress += 0.035;
    draw();
    raf = requestAnimationFrame(loop);
  }
  const start = () => { if (!raf) raf = requestAnimationFrame(loop); };

  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; if (visible) start(); }).observe(canvas);
  document.addEventListener("visibilitychange", start);
  mqReduced.addEventListener("change", () => { draw(); start(); });
  mqDark.addEventListener("change", () => { if (document.documentElement.dataset.themeMode === "system") applyTheme("system"); draw(); });
  resize();
  start();
}

function getLang() {
  return document.documentElement.lang === "fa" ? "fa" : "en";
}

function applyTheme(mode) {
  const valid = mode === "dark" || mode === "light" || mode === "system" ? mode : "system";
  try { localStorage.setItem("mrz-theme", valid); } catch {}
  const resolved = valid === "system" ? (mqDark.matches ? "dark" : "light") : valid;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themeMode = valid;
  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.themeChoice === valid));
  });
}

function applyLang(lang) {
  const next = lang === "fa" ? "fa" : "en";
  try { localStorage.setItem("mrz-lang", next); } catch {}
  document.documentElement.lang = next;
  document.documentElement.dir = next === "fa" ? "rtl" : "ltr";
  const dict = I18N[next];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.dataset.i18n;
    if (dict[k]) el.textContent = dict[k];
  });
  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.textContent = dict.themeLabels[btn.dataset.themeChoice];
  });
  document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.langChoice === next));
  });
  document.querySelectorAll("a[data-eco]").forEach((a) => {
    const base = a.dataset.ecoBase || a.getAttribute("href").split("?")[0];
    a.dataset.ecoBase = base;
    a.setAttribute("href", `${base}?lang=${next}`);
  });
  try {
    const u = new URL(location.href);
    u.searchParams.set("lang", next);
    history.replaceState(null, "", u.toString());
  } catch {}
}

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

async function renderLedger() {
  const list = document.getElementById("ledgerList");
  const status = document.getElementById("ledgerStatus");
  const verify = await verifyLedgerChain();
  status.className = `ledger-status ${verify.valid ? "valid" : "invalid"}`;
  status.textContent = verify.valid
    ? `VALID · ${verify.entries} block(s)`
    : `INVALID · ${verify.error}`;

  list.innerHTML = ledger.map((rec, idx) => `
    <div class="ledger-block ${rec.tampered ? "tampered" : ""}">
      <div class="ledger-block-top">
        <span class="mono"><strong>#${rec.seq}</strong> · ${esc(rec.verdict.toUpperCase())} · <code>${esc(rec.command)}</code></span>
        <button type="button" class="chip-btn" data-tamper="${idx}">${I18N[getLang()].tamperBtn}</button>
      </div>
      <div class="hash-line">prev: ${rec.prev_hash.slice(0, 18)}… · hash: ${rec.hash.slice(0, 18)}…</div>
    </div>
  `).join("");

  list.querySelectorAll("[data-tamper]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.tamper);
      if (ledger[idx]) {
        ledger[idx].command = "rm -rf / # tampered!";
        ledger[idx].tampered = true;
        await renderLedger();
      }
    });
  });
}

async function evaluateCommand(append = true) {
  const cmd = document.getElementById("cmdIn").value.trim() || "pytest -q";
  const res = checkCommand(cmd);
  chamberState = { verdict: res.verdict, pulse: 1, probeProgress: 0 };

  const pill = document.getElementById("verdictPill");
  pill.className = `verdict-pill ${res.verdict}`;
  pill.textContent = `VERDICT: ${res.verdict.toUpperCase()} · risk=${res.risk_score}/100 · exit=${res.verdict === "allow" ? 0 : (res.verdict === "deny" ? 1 : 2)}`;

  document.getElementById("radarVerdict").textContent = `${res.verdict.toUpperCase()} (${res.risk_score}/100)`;
  document.getElementById("checkOut").textContent = JSON.stringify(res, null, 2);

  if (append) {
    await appendLedgerEntry(res);
    await renderLedger();
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
  });
  document.querySelectorAll("[data-lang-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyLang(btn.dataset.langChoice));
  });
  document.querySelectorAll("[data-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("cmdIn").value = btn.dataset.cmd;
      evaluateCommand(true);
    });
  });
  document.getElementById("checkBtn").addEventListener("click", () => evaluateCommand(true));
  document.getElementById("verifyBtn").addEventListener("click", renderLedger);
  document.getElementById("resetLedgerBtn").addEventListener("click", async () => {
    ledger = [];
    await evaluateCommand(true);
  });

  applyTheme(document.documentElement.dataset.themeMode || "system");
  applyLang(getLang());
  initChamberCanvas();
  await evaluateCommand(true);
});
