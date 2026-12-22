/* Finance Vault — AES-256-GCM Encrypted Offline-First Asset Tracker */

const LS_VAULT_KEY = "fv_encrypted_vault_v1";
const LS_SYNC_KEY = "fv_sync_cfg_v1";
const SS_PAT_KEY = "fv_gh_pat_session";
const LS_PAT_KEY = "fv_gh_pat_persist";

const FD_RATES_URL = "https://vardaan11.github.io/fd-rate-tracker/data/fd_rates.json";
const METALS_URL = "https://vardaan11.github.io/fd-rate-tracker/data/metals.json";
const MFAPI_BASE = "https://api.mfapi.in/mf";
const DEFAULT_BANKS = ["SBI", "ICICI", "HDFC", "UBI", "PNB"];

let VAULT = null;
let MASTER_KEY = null;
let SALT_BYTES = null;
let CURRENT_TAB = "overview";
let OWNER_FILTER = "ALL";
let METAL_MODE = "melt"; // "melt" | "resale"
let AUTO_LOCK_TIMER = null;

// -------------------- UTILITIES --------------------
const $ = (id) => document.getElementById(id);
const uid = (prefix) => `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (m) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[m]));
}

function fmtINR(val) {
  const n = Number(val) || 0;
  return new Intl.NumberFormat("en-IN", {
    style: "currency", currency: "INR", maximumFractionDigits: 0,
  }).format(n);
}

function fmtNum(val, dec = 2) {
  return (Number(val) || 0).toFixed(dec);
}

function todayISO() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function parseDate(iso) {
  return iso ? new Date(`${iso}T12:00:00`) : null;
}

function daysBetween(isoA, isoB) {
  const a = parseDate(isoA), b = parseDate(isoB);
  if (!a || !b) return 0;
  return Math.round((b - a) / 86400000);
}

function currentFYBounds() {
  const now = new Date();
  const y = now.getMonth() >= 3 ? now.getFullYear() : now.getFullYear() - 1;
  return { start: `${y}-04-01`, end: `${y + 1}-03-31`, label: `FY ${y}-${String(y + 1).slice(-2)}` };
}

function toast(msg, ms = 3000) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), ms);
}

function bytesToB64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// -------------------- DEFAULT SCHEMA --------------------
function createDefaultVault() {
  const today = todayISO();
  const ym = today.slice(0, 7);
  return {
    schemaVersion: 1,
    updatedAt: new Date().toISOString(),
    settings: {
      autoLockMinutes: 5,
      banks: [...DEFAULT_BANKS],
      owners: ["Self"],
      tdsGeneral: 50000,
      tdsSenior: 100000,
      tdsRateWithPan: 10,
      ppfAnnualRate: 7.1,
      ppfAnnualCap: 150000,
      epfAnnualRate: 8.25,
      goldResaleHaircutPct: 2.0,
      silverResaleHaircutPct: 5.0,
    },
    bankAccounts: DEFAULT_BANKS.map((bank) => ({
      id: `bank_${bank.toLowerCase()}`,
      bank,
      owner: "Self",
      label: "Savings Account",
      balance: 0,
      updatedAt: today,
    })),
    fds: [],
    mutualFunds: [],
    metals: [],
    ppf: {
      openDate: "",
      maturityDate: "",
      openingBalance: 0,
      openingAsOf: today,
      deposits: [],
    },
    epf: {
      anchorMonth: ym,
      anchorEmployeeBalance: 0,
      anchorEmployerBalance: 0,
      rules: [
        { effectiveFrom: ym, employeeMonthly: 0, employerEpfMonthly: 0, epsMonthly: 0, vpfMonthly: 0 },
      ],
      overrides: {},
    },
    marketCache: {
      fdRates: { asOf: "", data: null },
      metals: { asOf: "", goldPerGram: { "24K": 0, "22K": 0, "18K": 0 }, silverPerGram: { "999": 0, "925": 0 } },
      mfNavs: {},
    },
    monthlySnapshots: [],
  };
}

// -------------------- WEB CRYPTO (AES-256-GCM) --------------------
async function deriveKey(password, saltBytes, iterations = 250000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptVaultObj(obj, key, saltBytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new TextEncoder().encode(JSON.stringify(obj));
  const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
  return {
    v: 1,
    alg: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iter: 250000,
    salt: bytesToB64(saltBytes),
    iv: bytesToB64(iv),
    ct: bytesToB64(new Uint8Array(ctBuf)),
    updatedAt: obj.updatedAt || new Date().toISOString(),
  };
}

async function decryptVaultEnvelope(env, password) {
  const saltBytes = b64ToBytes(env.salt);
  const iv = b64ToBytes(env.iv);
  const ct = b64ToBytes(env.ct);
  const key = await deriveKey(password, saltBytes, env.iter || 250000);
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
  return { vault: parsed, key, saltBytes };
}

async function saveVaultLocal() {
  if (!VAULT || !MASTER_KEY || !SALT_BYTES) return;
  VAULT.updatedAt = new Date().toISOString();
  const env = await encryptVaultObj(VAULT, MASTER_KEY, SALT_BYTES);
  localStorage.setItem(LS_VAULT_KEY, JSON.stringify(env));
  updateSyncBadge();
}

// -------------------- PRIVATE GITHUB SYNC --------------------
function getSyncCfg() {
  try {
    return JSON.parse(localStorage.getItem(LS_SYNC_KEY) || "{}");
  } catch {
    return {};
  }
}

function saveSyncCfg(cfg) {
  localStorage.setItem(LS_SYNC_KEY, JSON.stringify(cfg));
  updateSyncBadge();
}

function getPat() {
  return sessionStorage.getItem(SS_PAT_KEY) || localStorage.getItem(LS_PAT_KEY) || "";
}

function setPat(pat, persist) {
  sessionStorage.removeItem(SS_PAT_KEY);
  localStorage.removeItem(LS_PAT_KEY);
  if (!pat) return;
  if (persist) localStorage.setItem(LS_PAT_KEY, pat);
  else sessionStorage.setItem(SS_PAT_KEY, pat);
}

function updateSyncBadge() {
  const cfg = getSyncCfg();
  const el = $("syncStatusBadge");
  if (!cfg.owner || !cfg.repo) {
    el.textContent = "Local Only";
    el.className = "pill pill-muted";
    return;
  }
  const hasPat = Boolean(getPat());
  el.textContent = hasPat ? `Sync Ready (${cfg.repo})` : `Sync Locked (No PAT)`;
  el.className = hasPat ? "pill pill-good" : "pill pill-warn";
}

async function ghFetchRemote() {
  const cfg = getSyncCfg();
  const pat = getPat();
  if (!cfg.owner || !cfg.repo || !pat) throw new Error("Configure repo + PAT in Settings first.");
  const path = cfg.path || "vault.enc.json";
  const branch = cfg.branch || "main";
  const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/contents/${path}?ref=${encodeURIComponent(branch)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${pat}`, Accept: "application/vnd.github+json" },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub GET failed (${res.status})`);
  const json = await res.json();
  const decoded = new TextDecoder().decode(b64ToBytes(json.content.replace(/\n/g, "")));
  return { sha: json.sha, envelope: JSON.parse(decoded) };
}

async function ghPushVault(force = false) {
  const cfg = getSyncCfg();
  const pat = getPat();
  if (!cfg.owner || !cfg.repo || !pat) throw new Error("Configure repo + PAT in Settings first.");
  await saveVaultLocal();
  const rawEnv = localStorage.getItem(LS_VAULT_KEY);
  const remote = await ghFetchRemote();

  if (remote && cfg.lastSha && remote.sha !== cfg.lastSha && !force) {
    throw new Error("CONFLICT: Remote vault changed on another device. Pull first or use Force Push.");
  }

  const path = cfg.path || "vault.enc.json";
  const branch = cfg.branch || "main";
  const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/contents/${path}`;
  const body = {
    message: `vault: sync ${new Date().toISOString()}`,
    content: bytesToB64(new TextEncoder().encode(rawEnv)),
    branch,
  };
  if (remote?.sha) body.sha = remote.sha;

  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${pat}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`GitHub PUT failed (${res.status})`);
  const out = await res.json();
  saveSyncCfg({ ...cfg, lastSha: out.content.sha });
  toast("Encrypted vault pushed to GitHub.");
}

async function ghPullVault(password) {
  const remote = await ghFetchRemote();
  if (!remote) throw new Error("No remote vault file found yet.");
  const dec = await decryptVaultEnvelope(remote.envelope, password);
  VAULT = dec.vault;
  MASTER_KEY = dec.key;
  SALT_BYTES = dec.saltBytes;
  localStorage.setItem(LS_VAULT_KEY, JSON.stringify(remote.envelope));
  const cfg = getSyncCfg();
  saveSyncCfg({ ...cfg, lastSha: remote.sha });
  populateOwnerFilter();
  renderCurrentTab();
  toast("Pulled & decrypted latest vault from GitHub.");
}

// -------------------- FINANCIAL MATH ENGINES --------------------
function fdMaturityAmount(principal, ratePct, days, compounding = "quarterly") {
  const P = Number(principal) || 0;
  const r = (Number(ratePct) || 0) / 100;
  const d = Math.max(0, Number(days) || 0);
  if (d < 180 || compounding === "simple") {
    return P * (1 + r * (d / 365));
  }
  const n = compounding === "monthly" ? 12 : compounding === "annual" ? 1 : 4;
  return P * Math.pow(1 + r / n, n * (d / 365));
}

function fdFYInterest(fd, fy = currentFYBounds()) {
  const start = fd.startDate > fy.start ? fd.startDate : fy.start;
  const end = fd.maturityDate < fy.end ? fd.maturityDate : fy.end;
  const overlapDays = daysBetween(start, end);
  if (overlapDays <= 0) return 0;
  const totalDays = Math.max(1, daysBetween(fd.startDate, fd.maturityDate));
  const totalInterest = fdMaturityAmount(fd.principal, fd.rate, totalDays, fd.compounding) - Number(fd.principal);
  return totalInterest * (overlapDays / totalDays);
}

function getLiveFdRate(bankCode, days, tier = "general") {
  const banks = VAULT.marketCache?.fdRates?.data?.banks || {};
  const entry = Object.entries(banks).find(([k, b]) => (b.bank_code || k).toUpperCase() === bankCode.toUpperCase());
  if (!entry) return null;
  const rates = entry[1].rates || [];
  const matches = rates.filter((r) => days >= r.min_days && days <= r.max_days);
  if (!matches.length) return null;
  const pick = matches.sort((a, b) => b.general_rate - a.general_rate)[0];
  if (tier === "super_senior") return pick.super_senior_rate ?? pick.senior_rate;
  if (tier === "senior") return pick.senior_rate;
  return pick.general_rate;
}

function getBestMarketFdRate(days, tier = "general") {
  const banks = VAULT.marketCache?.fdRates?.data?.banks || {};
  let best = null;
  Object.entries(banks).forEach(([k, b]) => {
    const code = (b.bank_code || k).toUpperCase();
    (b.rates || []).forEach((r) => {
      if (days >= r.min_days && days <= r.max_days) {
        const rate = tier === "super_senior" ? (r.super_senior_rate ?? r.senior_rate) : tier === "senior" ? r.senior_rate : r.general_rate;
        if (!best || rate > best.rate) best = { bank: code, rate, raw_tenure: r.raw_tenure };
      }
    });
  });
  return best;
}

function computeBreakEvenSwitch(fd) {
  const today = todayISO();
  const totalDays = daysBetween(fd.startDate, fd.maturityDate);
  const elapsedDays = Math.max(0, daysBetween(fd.startDate, today));
  const remDays = Math.max(0, daysBetween(today, fd.maturityDate));
  if (remDays < 15) return { viable: false, msg: "FD matures in under 15 days — hold to maturity." };

  const holdMaturity = fdMaturityAmount(fd.principal, fd.rate, totalDays, fd.compounding);
  // Premature rate: lower of card rate for elapsed period (if known) or booked rate, minus penalty
  const cardElapsedRate = getLiveFdRate(fd.bank, Math.max(7, elapsedDays), fd.holderTier);
  const baseElapsed = cardElapsedRate !== null ? Math.min(fd.rate, cardElapsedRate) : fd.rate;
  const penalizedRate = Math.max(0, baseElapsed - (Number(fd.penaltyPct) || 0));
  const payoutToday = elapsedDays < 7 ? Number(fd.principal) : fdMaturityAmount(fd.principal, penalizedRate, elapsedDays, fd.compounding);

  const bestNew = getBestMarketFdRate(remDays, fd.holderTier);
  if (!bestNew) return { viable: false, msg: "Refresh live FD rates first to evaluate switch options." };

  const switchedMaturity = fdMaturityAmount(payoutToday, bestNew.rate, remDays, "quarterly");
  const netGain = switchedMaturity - holdMaturity;

  return {
    viable: true,
    elapsedDays,
    remDays,
    penalizedRate,
    payoutToday,
    holdMaturity,
    bestNew,
    switchedMaturity,
    netGain,
  };
}

function computePpfProjection() {
  const ppf = VAULT.ppf;
  const rate = (Number(VAULT.settings.ppfAnnualRate) || 7.1) / 100;
  const fy = currentFYBounds();
  const fyDeposits = (ppf.deposits || []).filter((d) => d.date >= fy.start && d.date <= fy.end);
  const fyTotal = fyDeposits.reduce((s, d) => s + (Number(d.amount) || 0), 0);

  // Monthly running simulation from FY start (or openingAsOf) to FY end
  const startMonth = fy.start.slice(0, 7);
  let bal = Number(ppf.openingBalance) || 0;
  // Add deposits strictly before FY start if they occurred after openingAsOf
  (ppf.deposits || []).forEach((d) => {
    if (d.date > (ppf.openingAsOf || "1900-01-01") && d.date < fy.start) bal += Number(d.amount) || 0;
  });

  let estFyInterest = 0;
  const startYear = parseInt(startMonth.slice(0, 4), 10);
  for (let i = 0; i < 12; i++) {
    const mIdx = (3 + i) % 12; // Apr=3 ... Mar=2
    const yr = mIdx >= 3 ? startYear : startYear + 1;
    const ym = `${yr}-${String(mIdx + 1).padStart(2, "0")}`;
    const monthDeps = fyDeposits.filter((d) => d.date.slice(0, 7) === ym);
    let onOrBefore5 = 0, after5 = 0;
    monthDeps.forEach((d) => {
      const day = parseInt(d.date.slice(8, 10), 10);
      if (day <= 5) onOrBefore5 += Number(d.amount) || 0;
      else after5 += Number(d.amount) || 0;
    });
    const minBal = bal + onOrBefore5;
    estFyInterest += (minBal * rate) / 12;
    bal += onOrBefore5 + after5;
  }

  return {
    currentBalance: bal,
    fyTotal,
    remainingCap: Math.max(0, (Number(VAULT.settings.ppfAnnualCap) || 150000) - fyTotal),
    estFyInterest,
    projectedYearEnd: bal + estFyInterest,
    fyLabel: fy.label,
  };
}

function nextMonth(ym) {
  let [y, m] = ym.split("-").map(Number);
  m += 1;
  if (m > 12) { m = 1; y += 1; }
  return `${y}-${String(m).padStart(2, "0")}`;
}

function computeEpfLedger(monthsAhead = 6) {
  const epf = VAULT.epf;
  const rate = (Number(VAULT.settings.epfAnnualRate) || 8.25) / 100;
  const todayYm = todayISO().slice(0, 7);
  const rules = [...(epf.rules || [])].sort((a, b) => a.effectiveFrom.localeCompare(b.effectiveFrom));

  let endYm = todayYm;
  for (let i = 0; i < monthsAhead; i++) endYm = nextMonth(endYm);

  let empBal = Number(epf.anchorEmployeeBalance) || 0;
  let erBal = Number(epf.anchorEmployerBalance) || 0;
  let curYm = epf.anchorMonth || todayYm;
  let accruedFyInterest = 0;
  const rows = [];
  let currentBalance = empBal + erBal;
  let totalEps = 0;

  // Safeguard max 120 months
  for (let step = 0; step < 120 && curYm < endYm; step++) {
    curYm = nextMonth(curYm);
    const ov = epf.overrides?.[curYm];
    let emp = 0, er = 0, eps = 0, vpf = 0, status = "Projected";

    if (ov) {
      emp = Number(ov.employeeMonthly) || 0;
      er = Number(ov.employerEpfMonthly) || 0;
      eps = Number(ov.epsMonthly) || 0;
      vpf = Number(ov.vpfMonthly) || 0;
      status = "Verified";
    } else {
      const applicable = rules.filter((r) => r.effectiveFrom <= curYm).pop();
      if (applicable) {
        emp = Number(applicable.employeeMonthly) || 0;
        er = Number(applicable.employerEpfMonthly) || 0;
        eps = Number(applicable.epsMonthly) || 0;
        vpf = Number(applicable.vpfMonthly) || 0;
      }
    }

    empBal += emp + vpf;
    erBal += er;
    totalEps += eps;
    const running = empBal + erBal;
    const mInt = (running * rate) / 12;
    accruedFyInterest += mInt;

    let credited = 0;
    if (curYm.endsWith("-03")) {
      credited = accruedFyInterest;
      empBal += credited / 2;
      erBal += credited / 2;
      accruedFyInterest = 0;
    }

    if (curYm <= todayYm) {
      currentBalance = empBal + erBal;
    }

    rows.push({
      ym: curYm,
      status,
      employee: emp + vpf,
      employer: er,
      eps,
      monthlyInterest: mInt,
      creditedInterest: credited,
      closingBalance: empBal + erBal,
      isFuture: curYm > todayYm,
    });
  }

  return {
    currentBalance,
    accruedInterestToDate: accruedFyInterest,
    projectedEndBalance: empBal + erBal + accruedFyInterest,
    totalEpsTracked: totalEps,
    rows: rows.reverse(),
  };
}

function metalLotValue(lot, mode = METAL_MODE) {
  const cache = VAULT.marketCache.metals || {};
  const perGram = lot.metal === "gold"
    ? Number(cache.goldPerGram?.[lot.purity] || 0)
    : Number(cache.silverPerGram?.[lot.purity] || 0);
  const gross = (Number(lot.weightGrams) || 0) * perGram;
  if (mode === "melt") return gross;
  const haircut = lot.metal === "gold"
    ? (Number(VAULT.settings.goldResaleHaircutPct) || 0)
    : (Number(VAULT.settings.silverResaleHaircutPct) || 0);
  return gross * (1 - haircut / 100);
}

// -------------------- AGGREGATION FOR OVERVIEW --------------------
function filterOwner(list) {
  if (OWNER_FILTER === "ALL") return list || [];
  return (list || []).filter((x) => (x.owner || "Self") === OWNER_FILTER);
}

function computeTotals() {
  const banksTotal = filterOwner(VAULT.bankAccounts).reduce((s, a) => s + (Number(a.balance) || 0), 0);
  const activeFds = filterOwner(VAULT.fds);
  const fdPrincipal = activeFds.reduce((s, f) => s + (Number(f.principal) || 0), 0);
  const fdCurrentVal = activeFds.reduce((s, f) => {
    const elapsed = Math.max(0, Math.min(daysBetween(f.startDate, todayISO()), daysBetween(f.startDate, f.maturityDate)));
    return s + fdMaturityAmount(f.principal, f.rate, elapsed, f.compounding);
  }, 0);

  const mfs = filterOwner(VAULT.mutualFunds);
  const mfInvested = mfs.reduce((s, m) => s + (Number(m.invested) || 0), 0);
  const mfCurrent = mfs.reduce((s, m) => {
    const nav = Number(m.manualNav || VAULT.marketCache.mfNavs?.[m.schemeCode]?.nav || 0);
    return s + (nav > 0 ? (Number(m.units) || 0) * nav : Number(m.invested) || 0);
  }, 0);

  const metals = filterOwner(VAULT.metals);
  const goldVal = metals.filter((m) => m.metal === "gold").reduce((s, m) => s + metalLotValue(m), 0);
  const silverVal = metals.filter((m) => m.metal === "silver").reduce((s, m) => s + metalLotValue(m), 0);

  const includeLocked = OWNER_FILTER === "ALL" || OWNER_FILTER === "Self";
  const ppfVal = includeLocked ? computePpfProjection().currentBalance : 0;
  const epfVal = includeLocked ? computeEpfLedger(0).currentBalance : 0;

  const liquidTotal = banksTotal + fdCurrentVal + mfCurrent + goldVal + silverVal;
  const grandTotal = liquidTotal + ppfVal + epfVal;

  return { banksTotal, fdPrincipal, fdCurrentVal, mfInvested, mfCurrent, goldVal, silverVal, ppfVal, epfVal, liquidTotal, grandTotal };
}

// -------------------- LIVE MARKET REFRESH --------------------
async function refreshAllMarketData() {
  const btn = $("refreshMarketBtn");
  btn.disabled = true;
  btn.textContent = "↻ Refreshing...";
  const statuses = [];

  // 1. Live FD Rates from fd-rate-tracker
  try {
    const res = await fetch(`${FD_RATES_URL}?t=${Date.now()}`);
    if (!res.ok) throw new Error(res.status);
    const data = await res.json();
    VAULT.marketCache.fdRates = { asOf: data.last_checked_at || new Date().toISOString(), data };
    statuses.push("FDs OK");
  } catch {
    statuses.push("FDs cached");
  }

  // 2. Mutual Fund NAVs from api.mfapi.in
  const codes = [...new Set((VAULT.mutualFunds || []).map((m) => m.schemeCode).filter(Boolean))];
  if (codes.length) {
    let okCount = 0;
    await Promise.all(codes.map(async (code) => {
      try {
        const res = await fetch(`${MFAPI_BASE}/${encodeURIComponent(code)}/latest`);
        if (!res.ok) return;
        const json = await res.json();
        const latest = json?.data?.[0];
        if (latest?.nav) {
          VAULT.marketCache.mfNavs[code] = { nav: parseFloat(latest.nav), date: latest.date || todayISO() };
          okCount++;
        }
      } catch {}
    }));
    statuses.push(`MFs ${okCount}/${codes.length}`);
  }

  // 3. Optional Metals feed (activates automatically once data/metals.json exists)
  try {
    const res = await fetch(`${METALS_URL}?t=${Date.now()}`);
    if (res.ok) {
      const m = await res.json();
      if (m.goldPerGram || m.silverPerGram) {
        VAULT.marketCache.metals = {
           asOf: m.asOf || new Date().toISOString(),
           source: m.source || "Live Feed",
           rateDate: m.rateDate || "",
           goldPerGram: { ...VAULT.marketCache.metals.goldPerGram, ...(m.goldPerGram || {}) },
           silverPerGram: { ...VAULT.marketCache.metals.silverPerGram, ...(m.silverPerGram || {}) },
         };
        statuses.push("Metals OK");
      }
    }
  } catch {}

  await saveVaultLocal();
  renderCurrentTab();
  btn.disabled = false;
  btn.textContent = "↻ Refresh Rates";
  toast(`Market refresh: ${statuses.join(" · ")}`);
}

// -------------------- MODAL HELPER --------------------
function openModal(title, html, onMount) {
  $("modalTitle").textContent = title;
  $("modalBody").innerHTML = html;
  $("modalBackdrop").classList.remove("hidden");
  if (onMount) onMount($("modalBody"));
}

function closeModal() {
  $("modalBackdrop").classList.add("hidden");
  $("modalBody").innerHTML = "";
}

// -------------------- TAB RENDERERS --------------------
function renderOverview() {
  const t = computeTotals();
  const segments = [
    { label: "Banks", val: t.banksTotal, color: "#38bdf8" },
    { label: "FDs", val: t.fdCurrentVal, color: "#818cf8" },
    { label: "Mutual Funds", val: t.mfCurrent, color: "#22c55e" },
    { label: "Gold & Silver", val: t.goldVal + t.silverVal, color: "#f59e0b" },
    { label: "PPF", val: t.ppfVal, color: "#ec4899" },
    { label: "EPF", val: t.epfVal, color: "#14b8a6" },
  ];
  const barHtml = t.grandTotal > 0
    ? segments.filter((s) => s.val > 0).map((s) => `<div class="alloc-seg" style="width:${(s.val / t.grandTotal) * 100}%;background:${s.color}" title="${s.label}: ${fmtINR(s.val)}"></div>`).join("")
    : "";

  const upcomingFds = filterOwner(VAULT.fds)
    .map((f) => ({ ...f, daysLeft: daysBetween(todayISO(), f.maturityDate) }))
    .filter((f) => f.daysLeft >= 0 && f.daysLeft <= 60)
    .sort((a, b) => a.daysLeft - b.daysLeft);

  const snaps = [...(VAULT.monthlySnapshots || [])].reverse().slice(0, 6);

  $("tabContent").innerHTML = `
    <div class="section-head">
      <h2>Net Worth Overview</h2>
      <button class="btn btn-ghost btn-sm" id="takeSnapshotBtn">+ Record Monthly Snapshot</button>
    </div>

    <div class="grid grid-2">
      <div class="card card-hero">
        <div class="card-title">Liquid &amp; Market-Linked Net Worth</div>
        <div class="big-val accent">${fmtINR(t.liquidTotal)}</div>
        <div class="sub-val">Banks + FDs (accrued) + Mutual Funds + Physical Metals</div>
      </div>
      <div class="card card-hero">
        <div class="card-title">Total Net Worth (Incl. Locked Retirement)</div>
        <div class="big-val good">${fmtINR(t.grandTotal)}</div>
        <div class="sub-val">Includes PPF (${fmtINR(t.ppfVal)}) + EPF (${fmtINR(t.epfVal)})</div>
      </div>
    </div>

    <div class="card card-gap">
      <div class="card-title">Asset Allocation</div>
      <div class="alloc-bar">${barHtml}</div>
      <div class="legend">
        ${segments.map((s) => {
          const pct = t.grandTotal > 0 ? ((s.val / t.grandTotal) * 100).toFixed(1) : "0.0";
          return `<span class="legend-item"><span class="swatch" style="background:${s.color}"></span>${s.label}: <strong>${fmtINR(s.val)}</strong> (${pct}%)</span>`;
        }).join("")}
      </div>
    </div>

    <div class="grid grid-2 card-gap">
      <div class="card">
        <div class="card-title">Upcoming FD Maturities (Next 60 Days)</div>
        ${upcomingFds.length ? `
          <div style="margin-top:0.65rem">
            ${upcomingFds.map((f) => `
              <div style="display:flex;justify-content:space-between;padding:0.45rem 0;border-bottom:1px solid var(--border)">
                <div><strong>${esc(f.bank)}</strong> · ${fmtINR(f.principal)} @ ${fmtNum(f.rate)}%<br/><span class="muted small">Matures ${esc(f.maturityDate)} (${esc(f.owner)})</span></div>
                <span class="pill ${f.daysLeft <= 14 ? "pill-danger" : "pill-warn"}">${f.daysLeft}d left</span>
              </div>
            `).join("")}
          </div>
        ` : `<p class="muted" style="margin-top:0.6rem">No FDs maturing in the next 60 days.</p>`}
      </div>

      <div class="card">
        <div class="card-title">Recent Monthly Snapshots</div>
        ${snaps.length ? `
          <div style="margin-top:0.65rem">
            ${snaps.map((s) => `
              <div style="display:flex;justify-content:space-between;padding:0.45rem 0;border-bottom:1px solid var(--border)">
                <span class="mono">${esc(s.month)}</span>
                <span class="mono"><strong>${fmtINR(s.grandTotal)}</strong> <span class="muted small">(Liquid: ${fmtINR(s.liquidTotal)})</span></span>
              </div>
            `).join("")}
          </div>
        ` : `<p class="muted" style="margin-top:0.6rem">Click "Record Monthly Snapshot" to log your monthly progression.</p>`}
      </div>
    </div>
  `;

  $("takeSnapshotBtn").onclick = async () => {
    const month = todayISO().slice(0, 7);
    const snap = { month, recordedAt: new Date().toISOString(), ...computeTotals() };
    VAULT.monthlySnapshots = (VAULT.monthlySnapshots || []).filter((s) => s.month !== month);
    VAULT.monthlySnapshots.push(snap);
    await saveVaultLocal();
    renderOverview();
    toast(`Snapshot recorded for ${month}`);
  };
}

function renderBanks() {
  const accounts = filterOwner(VAULT.bankAccounts);
  const total = accounts.reduce((s, a) => s + (Number(a.balance) || 0), 0);

  $("tabContent").innerHTML = `
    <div class="section-head">
      <div>
        <h2>Bank Savings Accounts</h2>
        <div class="muted">Total liquid cash across accounts: <strong class="accent">${fmtINR(total)}</strong></div>
      </div>
      <button class="btn btn-primary btn-sm" id="addBankBtn">+ Add Account</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Bank</th><th>Label</th><th>Owner</th><th>Updated</th><th class="right">Balance</th><th class="right">Actions</th></tr>
        </thead>
        <tbody>
          ${accounts.map((a) => {
            const stale = a.updatedAt && daysBetween(a.updatedAt, todayISO()) > 30;
            return `
              <tr>
                <td><strong>${esc(a.bank)}</strong></td>
                <td>${esc(a.label)}</td>
                <td><span class="pill pill-muted">${esc(a.owner || "Self")}</span></td>
                <td class="mono small">${esc(a.updatedAt || "—")} ${stale ? `<span class="pill pill-warn">Stale</span>` : ""}</td>
                <td class="right mono"><strong>${fmtINR(a.balance)}</strong></td>
                <td class="right">
                  <div class="row-actions">
                    <button class="btn btn-ghost btn-sm" data-edit-bank="${a.id}">Update</button>
                    <button class="btn btn-danger-ghost btn-sm" data-del-bank="${a.id}">Del</button>
                  </div>
                </td>
              </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;

  $("addBankBtn").onclick = () => openBankModal(null);
  document.querySelectorAll("[data-edit-bank]").forEach((btn) => {
    btn.onclick = () => openBankModal(VAULT.bankAccounts.find((x) => x.id === btn.dataset.editBank));
  });
  document.querySelectorAll("[data-del-bank]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm("Delete this savings account?")) return;
      VAULT.bankAccounts = VAULT.bankAccounts.filter((x) => x.id !== btn.dataset.delBank);
      await saveVaultLocal();
      renderBanks();
    };
  });
}

function openBankModal(acc) {
  const banks = VAULT.settings.banks || DEFAULT_BANKS;
  const owners = VAULT.settings.owners || ["Self"];
  openModal(acc ? `Update ${acc.bank}` : "Add Bank Account", `
    <form id="bankForm">
      <div class="form-row">
        <div>
          <label>Bank</label>
          <select name="bank">${banks.map((b) => `<option ${acc?.bank === b ? "selected" : ""}>${esc(b)}</option>`).join("")}</select>
        </div>
        <div>
          <label>Owner</label>
          <select name="owner">${owners.map((o) => `<option ${acc?.owner === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>
        </div>
      </div>
      <label>Account Label</label>
      <input name="label" value="${esc(acc?.label || "Savings Account")}" required />
      <label>Current Balance (₹)</label>
      <input name="balance" type="number" step="0.01" value="${acc?.balance ?? 0}" required />
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button type="submit" class="btn btn-primary">Save</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#bankForm").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const item = {
        id: acc?.id || uid("bank"),
        bank: fd.get("bank"),
        owner: fd.get("owner"),
        label: fd.get("label").trim(),
        balance: parseFloat(fd.get("balance")) || 0,
        updatedAt: todayISO(),
      };
      if (acc) Object.assign(acc, item);
      else VAULT.bankAccounts.push(item);
      await saveVaultLocal();
      closeModal();
      renderBanks();
      toast("Bank balance saved.");
    };
  });
}

function renderFds() {
  const fds = filterOwner(VAULT.fds);
  const fy = currentFYBounds();
  const totalP = fds.reduce((s, f) => s + (Number(f.principal) || 0), 0);
  const totalMat = fds.reduce((s, f) => s + fdMaturityAmount(f.principal, f.rate, daysBetween(f.startDate, f.maturityDate), f.compounding), 0);

  // FY TDS aggregation per (bank, owner)
  const tdsMap = new Map();
  fds.forEach((f) => {
    const k = `${f.bank}|${f.owner || "Self"}|${f.holderTier || "general"}`;
    const prev = tdsMap.get(k) || { bank: f.bank, owner: f.owner || "Self", tier: f.holderTier || "general", interest: 0, form121: true };
    prev.interest += fdFYInterest(f, fy);
    if (!f.form121Submitted) prev.form121 = false;
    tdsMap.set(k, prev);
  });

  const liveCache = VAULT.marketCache.fdRates || {};
  const liveAsOf = liveCache.asOf ? new Date(liveCache.asOf).toLocaleString("en-IN") : "Not fetched yet";

  $("tabContent").innerHTML = `
    <div class="section-head">
      <div>
        <h2>Fixed Deposits &amp; Live Optimiser</h2>
        <div class="muted">Active Principal: <strong>${fmtINR(totalP)}</strong> · Projected Maturity: <strong class="good">${fmtINR(totalMat)}</strong></div>
      </div>
      <button class="btn btn-primary btn-sm" id="addFdBtn">+ Add FD</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Bank / Owner</th><th>Principal</th><th>Rate</th><th>Period</th><th>Maturity Value</th><th>Status</th><th class="right">Actions</th></tr>
        </thead>
        <tbody>
          ${fds.length ? fds.map((f) => {
            const totalDays = daysBetween(f.startDate, f.maturityDate);
            const left = daysBetween(todayISO(), f.maturityDate);
            const matVal = fdMaturityAmount(f.principal, f.rate, totalDays, f.compounding);
            const pill = left < 0 ? `<span class="pill pill-muted">Matured</span>`
              : left <= 30 ? `<span class="pill pill-danger">${left}d left</span>`
              : left <= 60 ? `<span class="pill pill-warn">${left}d left</span>`
              : `<span class="pill pill-good">${left}d left</span>`;
            return `
              <tr>
                <td><strong>${esc(f.bank)}</strong> <span class="pill pill-muted">${esc(f.owner)}</span><br/><span class="muted small">${esc(f.holderTier)} · ${f.callable ? "Callable" : "Non-callable"}</span></td>
                <td class="mono">${fmtINR(f.principal)}</td>
                <td class="mono"><strong>${fmtNum(f.rate)}%</strong></td>
                <td class="mono small">${esc(f.startDate)} → ${esc(f.maturityDate)}<br/><span class="muted">${totalDays}d</span></td>
                <td class="mono"><strong>${fmtINR(matVal)}</strong></td>
                <td>${pill}</td>
                <td class="right">
                  <div class="row-actions">
                    ${f.callable && left >= 15 ? `<button class="btn btn-ghost btn-sm" data-switch-fd="${f.id}">Switch Check</button>` : ""}
                    <button class="btn btn-ghost btn-sm" data-edit-fd="${f.id}">Edit</button>
                    <button class="btn btn-danger-ghost btn-sm" data-del-fd="${f.id}">Del</button>
                  </div>
                </td>
              </tr>`;
          }).join("") : `<tr><td colspan="7" class="muted">No FDs logged yet. Add your active FDs to track maturities, TDS, and break-even switches.</td></tr>`}
        </tbody>
      </table>
    </div>

    ${tdsMap.size ? `
      <div class="card card-gap">
        <div class="card-title">${fy.label} Estimated Interest &amp; TDS Watch (Per Bank / Owner)</div>
        <div class="grid grid-3" style="margin-top:0.75rem">
          ${[...tdsMap.values()].map((x) => {
            const cap = x.tier === "general" ? VAULT.settings.tdsGeneral : VAULT.settings.tdsSenior;
            const pct = Math.min(100, (x.interest / cap) * 100);
            const over = x.interest > cap && !x.form121;
            return `
              <div style="background:var(--bg);padding:0.75rem;border-radius:10px;border:1px solid ${over ? "var(--danger)" : "var(--border)"}">
                <div style="display:flex;justify-content:space-between">
                  <strong>${esc(x.bank)} (${esc(x.owner)})</strong>
                  ${over ? `<span class="pill pill-danger">TDS Likely</span>` : x.form121 ? `<span class="pill pill-good">Form 121</span>` : `<span class="pill pill-muted">Under Cap</span>`}
                </div>
                <div class="mono small" style="margin-top:0.35rem">${fmtINR(x.interest)} / ${fmtINR(cap)}</div>
                <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
              </div>`;
          }).join("")}
        </div>
      </div>
    ` : ""}

    <div class="card card-gap">
      <div class="section-head" style="margin-bottom:0.6rem">
        <div>
          <div class="card-title">Live Best-Rate Finder (from fd-rate-tracker)</div>
          <div class="muted small">Rates as of: ${esc(liveAsOf)}</div>
        </div>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap">
          <select id="optTier" style="width:auto">
            <option value="general">General</option>
            <option value="senior">Senior (60+)</option>
            <option value="super_senior">Super Senior (80+)</option>
          </select>
          <input id="optDays" type="number" min="7" max="3650" placeholder="Tenure days (e.g. 444)" style="width:185px" />
        </div>
      </div>
      <div id="liveFdOutput"></div>
    </div>
  `;

  $("addFdBtn").onclick = () => openFdModal(null);
  document.querySelectorAll("[data-edit-fd]").forEach((b) => {
    b.onclick = () => openFdModal(VAULT.fds.find((x) => x.id === b.dataset.editFd));
  });
  document.querySelectorAll("[data-del-fd]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("Delete this FD?")) return;
      VAULT.fds = VAULT.fds.filter((x) => x.id !== b.dataset.delFd);
      await saveVaultLocal();
      renderFds();
    };
  });
  document.querySelectorAll("[data-switch-fd]").forEach((b) => {
    b.onclick = () => {
      const fd = VAULT.fds.find((x) => x.id === b.dataset.switchFd);
      const r = computeBreakEvenSwitch(fd);
      openModal(`Break-Even Switch Check · ${fd.bank}`, r.viable ? `
        <p class="muted">Evaluates closing this ${fmtINR(fd.principal)} FD today (after ${r.elapsedDays}d, ${fmtNum(fd.penaltyPct)}% penalty → net ${fmtNum(r.penalizedRate)}%) and reinvesting for the remaining ${r.remDays}d.</p>
        <div class="grid grid-2">
          <div class="card"><div class="card-title">Hold to Maturity</div><div class="big-val">${fmtINR(r.holdMaturity)}</div><div class="sub-val">${fmtNum(fd.rate)}% booked</div></div>
          <div class="card"><div class="card-title">Switch to ${esc(r.bestNew.bank)}</div><div class="big-val ${r.netGain > 0 ? "good" : "danger"}">${fmtINR(r.switchedMaturity)}</div><div class="sub-val">${fmtNum(r.bestNew.rate)}% (${esc(r.bestNew.raw_tenure)})</div></div>
        </div>
        <p style="margin-top:0.9rem"><strong>Verdict:</strong> ${r.netGain > 0
          ? `<span class="good">Switching gains ~${fmtINR(r.netGain)}</span> (pre-tax) before maturity.`
          : `<span class="warn">Hold existing FD</span> — switching loses ~${fmtINR(Math.abs(r.netGain))} after premature penalty.`}</p>
      ` : `<p class="muted">${esc(r.msg)}</p>`);
    };
  });

  const renderLiveFinder = () => {
    const banks = VAULT.marketCache.fdRates?.data?.banks;
    if (!banks) {
      $("liveFdOutput").innerHTML = `<p class="muted">Click <strong>↻ Refresh Rates</strong> in the top bar to load your live 5-bank FD rates.</p>`;
      return;
    }
    const tier = $("optTier").value;
    const daysVal = parseInt($("optDays").value, 10);
    const rows = [];
    Object.entries(banks).forEach(([k, b]) => {
      const code = (b.bank_code || k).toUpperCase();
      (b.rates || []).forEach((r) => {
        if (!Number.isNaN(daysVal) && !(daysVal >= r.min_days && daysVal <= r.max_days)) return;
        const nom = tier === "super_senior" ? (r.super_senior_rate ?? r.senior_rate) : tier === "senior" ? r.senior_rate : r.general_rate;
        const eff = r.min_days < 180 ? nom : ((Math.pow(1 + nom / 400, 4) - 1) * 100);
        rows.push({ code, tenure: r.raw_tenure, days: `${r.min_days}-${r.max_days}d`, nom, eff, wef: b.effective_date || "—" });
      });
    });
    rows.sort((a, b) => b.nom - a.nom);
    const top = rows.slice(0, 12);
    $("liveFdOutput").innerHTML = top.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Bank</th><th>Tenure</th><th>Days</th><th>Nominal</th><th>Eff. Yield</th><th>w.e.f.</th></tr></thead>
        <tbody>${top.map((r, i) => `
          <tr ${i === 0 ? `style="background:rgba(34,197,94,0.08)"` : ""}>
            <td><strong>${esc(r.code)}</strong></td><td>${esc(r.tenure)}</td><td class="mono small">${r.days}</td>
            <td class="mono"><strong>${fmtNum(r.nom)}%</strong></td><td class="mono">${fmtNum(r.eff)}%</td><td class="mono small">${esc(r.wef)}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<p class="muted">No rate slabs match ${daysVal} days.</p>`;
  };
  $("optTier").onchange = renderLiveFinder;
  $("optDays").oninput = renderLiveFinder;
  renderLiveFinder();
}

function openFdModal(fd) {
  const banks = VAULT.settings.banks || DEFAULT_BANKS;
  const owners = VAULT.settings.owners || ["Self"];
  openModal(fd ? "Edit FD" : "Add Fixed Deposit", `
    <form id="fdForm">
      <div class="form-row">
        <div><label>Bank</label><select name="bank">${banks.map((b) => `<option ${fd?.bank === b ? "selected" : ""}>${esc(b)}</option>`).join("")}</select></div>
        <div><label>Owner</label><select name="owner">${owners.map((o) => `<option ${fd?.owner === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></div>
        <div><label>Holder Tier</label>
          <select name="holderTier">
            <option value="general" ${fd?.holderTier === "general" ? "selected" : ""}>General</option>
            <option value="senior" ${fd?.holderTier === "senior" ? "selected" : ""}>Senior (60+)</option>
            <option value="super_senior" ${fd?.holderTier === "super_senior" ? "selected" : ""}>Super Senior (80+)</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <div><label>Principal (₹)</label><input name="principal" type="number" step="1" value="${fd?.principal ?? ""}" required /></div>
        <div><label>Booked Rate (% p.a.)</label><input name="rate" type="number" step="0.01" value="${fd?.rate ?? ""}" required /></div>
        <div><label>Premature Penalty (%)</label><input name="penaltyPct" type="number" step="0.1" value="${fd?.penaltyPct ?? 1.0}" /></div>
      </div>
      <div class="form-row">
        <div><label>Start Date</label><input name="startDate" type="date" value="${fd?.startDate || todayISO()}" required /></div>
        <div><label>Maturity Date</label><input name="maturityDate" type="date" value="${fd?.maturityDate || ""}" required /></div>
        <div><label>Compounding</label>
          <select name="compounding">
            <option value="quarterly" ${fd?.compounding === "quarterly" ? "selected" : ""}>Quarterly</option>
            <option value="simple" ${fd?.compounding === "simple" ? "selected" : ""}>Simple</option>
            <option value="monthly" ${fd?.compounding === "monthly" ? "selected" : ""}>Monthly</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <label class="check-row"><input type="checkbox" name="callable" ${fd?.callable !== false ? "checked" : ""} /> Callable (Premature exit allowed)</label>
        <label class="check-row"><input type="checkbox" name="autoRenew" ${fd?.autoRenew ? "checked" : ""} /> Auto-Renew Enabled</label>
        <label class="check-row"><input type="checkbox" name="form121Submitted" ${fd?.form121Submitted ? "checked" : ""} /> Form 121 Submitted</label>
      </div>
      <label>Notes</label>
      <input name="notes" value="${esc(fd?.notes || "")}" placeholder="e.g., FD number suffix or special scheme" />
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button type="submit" class="btn btn-primary">Save FD</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#fdForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const item = {
        id: fd?.id || uid("fd"),
        bank: d.get("bank"),
        owner: d.get("owner"),
        holderTier: d.get("holderTier"),
        principal: parseFloat(d.get("principal")) || 0,
        rate: parseFloat(d.get("rate")) || 0,
        penaltyPct: parseFloat(d.get("penaltyPct")) || 0,
        startDate: d.get("startDate"),
        maturityDate: d.get("maturityDate"),
        compounding: d.get("compounding"),
        callable: d.get("callable") === "on",
        autoRenew: d.get("autoRenew") === "on",
        form121Submitted: d.get("form121Submitted") === "on",
        notes: d.get("notes").trim(),
      };
      if (fd) Object.assign(fd, item);
      else VAULT.fds.push(item);
      await saveVaultLocal();
      closeModal();
      renderFds();
      toast("FD saved.");
    };
  });
}

function renderMutualFunds() {
  const mfs = filterOwner(VAULT.mutualFunds);
  const inv = mfs.reduce((s, m) => s + (Number(m.invested) || 0), 0);
  const cur = mfs.reduce((s, m) => {
    const nav = Number(m.manualNav || VAULT.marketCache.mfNavs?.[m.schemeCode]?.nav || 0);
    return s + (nav > 0 ? (Number(m.units) || 0) * nav : Number(m.invested) || 0);
  }, 0);
  const pnl = cur - inv;
  const pnlPct = inv > 0 ? (pnl / inv) * 100 : 0;

  $("tabContent").innerHTML = `
    <div class="section-head">
      <div>
        <h2>Mutual Funds (Live via api.mfapi.in)</h2>
        <div class="muted">Invested: <strong>${fmtINR(inv)}</strong> · Current: <strong class="accent">${fmtINR(cur)}</strong> · P&amp;L: <strong class="${pnl >= 0 ? "good" : "danger"}">${pnl >= 0 ? "+" : ""}${fmtINR(pnl)} (${fmtNum(pnlPct)}%)</strong></div>
      </div>
      <button class="btn btn-primary btn-sm" id="addMfBtn">+ Add Scheme</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Scheme</th><th class="right">Units</th><th class="right">NAV</th><th class="right">Invested</th><th class="right">Current</th><th class="right">P&amp;L</th><th class="right">Actions</th></tr>
        </thead>
        <tbody>
          ${mfs.length ? mfs.map((m) => {
            const cached = VAULT.marketCache.mfNavs?.[m.schemeCode];
            const nav = Number(m.manualNav || cached?.nav || 0);
            const val = nav > 0 ? (Number(m.units) || 0) * nav : Number(m.invested) || 0;
            const g = val - (Number(m.invested) || 0);
            const gPct = m.invested > 0 ? (g / m.invested) * 100 : 0;
            return `
              <tr>
                <td><strong>${esc(m.name)}</strong><br/><span class="muted small">Code: ${esc(m.schemeCode)} · ${esc(m.owner)}${m.sipAmount ? ` · SIP ${fmtINR(m.sipAmount)} (Day ${m.sipDay || 1})` : ""}</span></td>
                <td class="right mono">${fmtNum(m.units, 3)}</td>
                <td class="right mono">${nav ? `₹${fmtNum(nav, 2)}` : "—"}<br/><span class="muted small">${m.manualNav ? "Manual" : esc(cached?.date || "Refresh")}</span></td>
                <td class="right mono">${fmtINR(m.invested)}</td>
                <td class="right mono"><strong>${fmtINR(val)}</strong></td>
                <td class="right mono ${g >= 0 ? "good" : "danger"}">${g >= 0 ? "+" : ""}${fmtNum(gPct, 1)}%</td>
                <td class="right">
                  <div class="row-actions">
                    <button class="btn btn-ghost btn-sm" data-edit-mf="${m.id}">Edit</button>
                    <button class="btn btn-danger-ghost btn-sm" data-del-mf="${m.id}">Del</button>
                  </div>
                </td>
              </tr>`;
          }).join("") : `<tr><td colspan="7" class="muted">No Mutual Funds added yet. Click "+ Add Scheme" to search AMFI schemes directly.</td></tr>`}
        </tbody>
      </table>
    </div>
  `;

  $("addMfBtn").onclick = () => openMfModal(null);
  document.querySelectorAll("[data-edit-mf]").forEach((b) => {
    b.onclick = () => openMfModal(VAULT.mutualFunds.find((x) => x.id === b.dataset.editMf));
  });
  document.querySelectorAll("[data-del-mf]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("Delete this fund?")) return;
      VAULT.mutualFunds = VAULT.mutualFunds.filter((x) => x.id !== b.dataset.delMf);
      await saveVaultLocal();
      renderMutualFunds();
    };
  });
}

function openMfModal(mf) {
  const owners = VAULT.settings.owners || ["Self"];
  openModal(mf ? "Edit Mutual Fund" : "Add Mutual Fund", `
    <label>Search AMFI Scheme (Online)</label>
    <div style="display:flex;gap:0.5rem">
      <input id="mfSearchInput" placeholder="e.g. Parag Parikh Flexi Cap Direct Growth" />
      <button type="button" id="mfSearchBtn" class="btn btn-ghost btn-sm">Search</button>
    </div>
    <div id="mfSearchResults" class="search-list hidden"></div>

    <form id="mfForm">
      <div class="form-row">
        <div><label>AMFI Scheme Code</label><input id="mfCode" name="schemeCode" value="${esc(mf?.schemeCode || "")}" required /></div>
        <div><label>Owner</label><select name="owner">${owners.map((o) => `<option ${mf?.owner === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></div>
      </div>
      <label>Scheme Name</label>
      <input id="mfName" name="name" value="${esc(mf?.name || "")}" required />
      <div class="form-row">
        <div><label>Total Units</label><input name="units" type="number" step="0.0001" value="${mf?.units ?? ""}" required /></div>
        <div><label>Total Invested (₹)</label><input name="invested" type="number" step="0.01" value="${mf?.invested ?? ""}" required /></div>
      </div>
      <div class="form-row">
        <div><label>Monthly SIP (₹, optional)</label><input name="sipAmount" type="number" value="${mf?.sipAmount ?? 0}" /></div>
        <div><label>SIP Day (1-28)</label><input name="sipDay" type="number" min="1" max="28" value="${mf?.sipDay ?? 5}" /></div>
        <div><label>Manual NAV Override (optional)</label><input name="manualNav" type="number" step="0.0001" value="${mf?.manualNav || ""}" placeholder="Blank = live" /></div>
      </div>
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button type="submit" class="btn btn-primary">Save Scheme</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#mfSearchBtn").onclick = async () => {
      const q = body.querySelector("#mfSearchInput").value.trim();
      const box = body.querySelector("#mfSearchResults");
      if (q.length < 3) return toast("Enter at least 3 characters to search.");
      box.classList.remove("hidden");
      box.innerHTML = `<div class="search-item muted">Searching api.mfapi.in...</div>`;
      try {
        const res = await fetch(`${MFAPI_BASE}/search?q=${encodeURIComponent(q)}`);
        const list = (await res.json()).slice(0, 12);
        box.innerHTML = list.length ? list.map((s) => `
          <div class="search-item" data-code="${esc(s.schemeCode)}" data-name="${esc(s.schemeName)}">
            <strong>${esc(s.schemeName)}</strong> <span class="muted">(${esc(s.schemeCode)})</span>
          </div>`).join("") : `<div class="search-item muted">No matching schemes found.</div>`;
        box.querySelectorAll(".search-item[data-code]").forEach((el) => {
          el.onclick = () => {
            body.querySelector("#mfCode").value = el.dataset.code;
            body.querySelector("#mfName").value = el.dataset.name;
            box.classList.add("hidden");
          };
        });
      } catch {
        box.innerHTML = `<div class="search-item danger">Search failed (offline or API unavailable). Enter code manually.</div>`;
      }
    };

    body.querySelector("#mfForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const item = {
        id: mf?.id || uid("mf"),
        schemeCode: d.get("schemeCode").trim(),
        name: d.get("name").trim(),
        owner: d.get("owner"),
        units: parseFloat(d.get("units")) || 0,
        invested: parseFloat(d.get("invested")) || 0,
        sipAmount: parseFloat(d.get("sipAmount")) || 0,
        sipDay: parseInt(d.get("sipDay"), 10) || 5,
        manualNav: d.get("manualNav") ? parseFloat(d.get("manualNav")) : null,
      };
      if (mf) Object.assign(mf, item);
      else VAULT.mutualFunds.push(item);
      await saveVaultLocal();
      closeModal();
      renderMutualFunds();
      toast("Scheme saved. Click ↻ Refresh Rates to pull latest NAV.");
    };
  });
}

function renderMetals() {
  const lots = filterOwner(VAULT.metals);
  const mc = VAULT.marketCache.metals || { goldPerGram: {}, silverPerGram: {} };
  const totalGold = lots.filter((l) => l.metal === "gold").reduce((s, l) => s + metalLotValue(l), 0);
  const totalSilver = lots.filter((l) => l.metal === "silver").reduce((s, l) => s + metalLotValue(l), 0);

  $("tabContent").innerHTML = `
    <div class="section-head">
      <div>
        <h2>Physical Gold &amp; Silver</h2>
        <div class="muted">Gold: <strong class="warn">${fmtINR(totalGold)}</strong> · Silver: <strong class="accent">${fmtINR(totalSilver)}</strong> · Mode: <strong>${METAL_MODE === "melt" ? "Indicative Melt" : "Net Resale (after haircut)"}</strong></div>
      </div>
      <div style="display:flex;gap:0.45rem;flex-wrap:wrap">
        <button class="btn btn-ghost btn-sm" id="toggleMetalModeBtn">Switch to ${METAL_MODE === "melt" ? "Resale" : "Melt"} View</button>
        <button class="btn btn-ghost btn-sm" id="editMetalRatesBtn">Set Live/Manual ₹/g Rates</button>
        <button class="btn btn-primary btn-sm" id="addMetalBtn">+ Add Lot</button>
      </div>
    </div>

    <div class="grid grid-4" style="margin-bottom:1rem">
      <div class="card"><div class="card-title">Gold 24K (999)</div><div class="big-val warn">${fmtINR(mc.goldPerGram?.["24K"])}/g</div></div>
      <div class="card"><div class="card-title">Gold 22K (916)</div><div class="big-val warn">${fmtINR(mc.goldPerGram?.["22K"])}/g</div></div>
      <div class="card"><div class="card-title">Silver 999</div><div class="big-val accent">₹${fmtNum(mc.silverPerGram?.["999"], 2)}/g</div></div>
      <div class="card"><div class="card-title">Rates Updated</div><div class="sub-val" style="margin-top:0.45rem">${esc(mc.asOf ? new Date(mc.asOf).toLocaleString("en-IN") : "Manual / Not Set")}<br/><span>${esc(mc.source || "")}${mc.rateDate ? ` (${esc(mc.rateDate)})` : ""}</span></div></div>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Metal / Form</th><th>Purity</th><th class="right">Weight (g)</th><th class="right">Cost</th><th class="right">Valuation</th><th class="right">Actions</th></tr></thead>
        <tbody>
          ${lots.length ? lots.map((l) => {
            const val = metalLotValue(l);
            return `
              <tr>
                <td><strong>${l.metal === "gold" ? "Gold" : "Silver"}</strong> · ${esc(l.form)} <span class="pill pill-muted">${esc(l.owner)}</span><br/><span class="muted small">${esc(l.notes)}</span></td>
                <td>${esc(l.purity)}</td>
                <td class="right mono">${fmtNum(l.weightGrams, 3)} g</td>
                <td class="right mono">${l.purchaseCost ? fmtINR(l.purchaseCost) : "—"}</td>
                <td class="right mono"><strong>${fmtINR(val)}</strong></td>
                <td class="right">
                  <div class="row-actions">
                    <button class="btn btn-ghost btn-sm" data-edit-metal="${l.id}">Edit</button>
                    <button class="btn btn-danger-ghost btn-sm" data-del-metal="${l.id}">Del</button>
                  </div>
                </td>
              </tr>`;
          }).join("") : `<tr><td colspan="6" class="muted">No physical bullion or jewellery lots added yet.</td></tr>`}
        </tbody>
      </table>
    </div>
  `;

  $("toggleMetalModeBtn").onclick = () => { METAL_MODE = METAL_MODE === "melt" ? "resale" : "melt"; renderMetals(); };
  $("editMetalRatesBtn").onclick = () => {
    openModal("Set Gold & Silver Rates (₹ per gram)", `
      <form id="metalRateForm">
        <div class="form-row">
          <div><label>Gold 24K (₹/g)</label><input name="g24" type="number" step="0.01" value="${mc.goldPerGram?.["24K"] || 0}" /></div>
          <div><label>Gold 22K (₹/g)</label><input name="g22" type="number" step="0.01" value="${mc.goldPerGram?.["22K"] || 0}" /></div>
          <div><label>Gold 18K (₹/g)</label><input name="g18" type="number" step="0.01" value="${mc.goldPerGram?.["18K"] || 0}" /></div>
        </div>
        <div class="form-row">
          <div><label>Silver 999 (₹/g)</label><input name="s999" type="number" step="0.01" value="${mc.silverPerGram?.["999"] || 0}" /></div>
          <div><label>Silver 925 (₹/g)</label><input name="s925" type="number" step="0.01" value="${mc.silverPerGram?.["925"] || 0}" /></div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" onclick="closeModal()">Cancel</button>
          <button type="submit" class="btn btn-primary">Save Rates</button>
        </div>
      </form>
    `, (body) => {
      body.querySelector("#metalRateForm").onsubmit = async (e) => {
        e.preventDefault();
        const d = new FormData(e.target);
        VAULT.marketCache.metals = {
          asOf: new Date().toISOString(),
          goldPerGram: { "24K": +d.get("g24"), "22K": +d.get("g22"), "18K": +d.get("g18") },
          silverPerGram: { "999": +d.get("s999"), "925": +d.get("s925") },
        };
        await saveVaultLocal();
        closeModal();
        renderMetals();
        toast("Metal rates updated.");
      };
    });
  };
  $("addMetalBtn").onclick = () => openMetalLotModal(null);
  document.querySelectorAll("[data-edit-metal]").forEach((b) => {
    b.onclick = () => openMetalLotModal(VAULT.metals.find((x) => x.id === b.dataset.editMetal));
  });
  document.querySelectorAll("[data-del-metal]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("Delete this lot?")) return;
      VAULT.metals = VAULT.metals.filter((x) => x.id !== b.dataset.delMetal);
      await saveVaultLocal();
      renderMetals();
    };
  });
}

function openMetalLotModal(lot) {
  const owners = VAULT.settings.owners || ["Self"];
  openModal(lot ? "Edit Metal Lot" : "Add Gold / Silver Lot", `
    <form id="metalLotForm">
      <div class="form-row">
        <div><label>Metal</label>
          <select name="metal" id="mType">
            <option value="gold" ${lot?.metal === "gold" ? "selected" : ""}>Gold</option>
            <option value="silver" ${lot?.metal === "silver" ? "selected" : ""}>Silver</option>
          </select>
        </div>
        <div><label>Purity</label>
          <select name="purity" id="mPurity">
            <option value="24K" ${lot?.purity === "24K" ? "selected" : ""}>24K (999 Gold)</option>
            <option value="22K" ${lot?.purity === "22K" ? "selected" : ""}>22K (916 Gold)</option>
            <option value="18K" ${lot?.purity === "18K" ? "selected" : ""}>18K (750 Gold)</option>
            <option value="999" ${lot?.purity === "999" ? "selected" : ""}>999 Fine Silver</option>
            <option value="925" ${lot?.purity === "925" ? "selected" : ""}>925 Sterling Silver</option>
          </select>
        </div>
        <div><label>Owner</label><select name="owner">${owners.map((o) => `<option ${lot?.owner === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></div>
      </div>
      <div class="form-row">
        <div><label>Form</label>
          <select name="form">
            <option value="coin" ${lot?.form === "coin" ? "selected" : ""}>Coin</option>
            <option value="bar" ${lot?.form === "bar" ? "selected" : ""}>Bar / Biscuit</option>
            <option value="jewellery" ${lot?.form === "jewellery" ? "selected" : ""}>Jewellery</option>
          </select>
        </div>
        <div><label>Net Weight (grams)</label><input name="weightGrams" type="number" step="0.001" value="${lot?.weightGrams ?? ""}" required /></div>
        <div><label>Purchase Cost (₹, optional)</label><input name="purchaseCost" type="number" value="${lot?.purchaseCost ?? 0}" /></div>
      </div>
      <label>Notes</label>
      <input name="notes" value="${esc(lot?.notes || "")}" placeholder="e.g., MMTC-PAMP 10g coin" />
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button type="submit" class="btn btn-primary">Save Lot</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#metalLotForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const item = {
        id: lot?.id || uid("met"),
        metal: d.get("metal"),
        purity: d.get("purity"),
        owner: d.get("owner"),
        form: d.get("form"),
        weightGrams: parseFloat(d.get("weightGrams")) || 0,
        purchaseCost: parseFloat(d.get("purchaseCost")) || 0,
        notes: d.get("notes").trim(),
      };
      if (lot) Object.assign(lot, item);
      else VAULT.metals.push(item);
      await saveVaultLocal();
      closeModal();
      renderMetals();
      toast("Metal lot saved.");
    };
  });
}

function renderPpf() {
  const p = computePpfProjection();
  const cap = VAULT.settings.ppfAnnualCap || 150000;
  const pct = Math.min(100, (p.fyTotal / cap) * 100);
  const deps = [...(VAULT.ppf.deposits || [])].sort((a, b) => b.date.localeCompare(a.date));

  $("tabContent").innerHTML = `
    <div class="section-head">
      <h2>Public Provident Fund (PPF · ${fmtNum(VAULT.settings.ppfAnnualRate)}%)</h2>
      <div style="display:flex;gap:0.45rem">
        <button class="btn btn-ghost btn-sm" id="ppfAnchorBtn">Set Opening Balance</button>
        <button class="btn btn-primary btn-sm" id="ppfAddDepBtn">+ Log Deposit</button>
      </div>
    </div>

    <div class="grid grid-3">
      <div class="card"><div class="card-title">Current Principal + Prior Int.</div><div class="big-val accent">${fmtINR(p.currentBalance)}</div><div class="sub-val">Maturity: ${esc(VAULT.ppf.maturityDate || "Not set")}</div></div>
      <div class="card"><div class="card-title">${p.fyLabel} Deposits</div><div class="big-val">${fmtINR(p.fyTotal)}</div><div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div><div class="sub-val">Remaining room: ${fmtINR(p.remainingCap)}</div></div>
      <div class="card"><div class="card-title">Est. ${p.fyLabel} Interest (5th-of-Month Rule)</div><div class="big-val good">${fmtINR(p.estFyInterest)}</div><div class="sub-val">Projected Mar 31: ${fmtINR(p.projectedYearEnd)}</div></div>
    </div>

    <div class="table-wrap card-gap">
      <table>
        <thead><tr><th>Date</th><th>5th-of-Month Credit</th><th class="right">Amount</th><th class="right">Action</th></tr></thead>
        <tbody>
          ${deps.length ? deps.map((d) => {
            const day = parseInt(d.date.slice(8, 10), 10);
            return `
              <tr>
                <td class="mono">${esc(d.date)}</td>
                <td>${day <= 5 ? `<span class="pill pill-good">Earns this month</span>` : `<span class="pill pill-warn">Starts next month</span>`}</td>
                <td class="right mono"><strong>${fmtINR(d.amount)}</strong></td>
                <td class="right"><button class="btn btn-danger-ghost btn-sm" data-del-ppf="${d.id}">Del</button></td>
              </tr>`;
          }).join("") : `<tr><td colspan="4" class="muted">No PPF deposits recorded yet.</td></tr>`}
        </tbody>
      </table>
    </div>
  `;

  $("ppfAnchorBtn").onclick = () => openModal("PPF Opening Balance & Maturity", `
    <form id="ppfBaseForm">
      <label>Opening / Reconciled Balance (₹)</label>
      <input name="openingBalance" type="number" step="0.01" value="${VAULT.ppf.openingBalance || 0}" required />
      <div class="form-row">
        <div><label>Balance As Of Date</label><input name="openingAsOf" type="date" value="${VAULT.ppf.openingAsOf || todayISO()}" /></div>
        <div><label>Account Maturity Date</label><input name="maturityDate" type="date" value="${VAULT.ppf.maturityDate || ""}" /></div>
      </div>
      <div class="modal-footer"><button type="submit" class="btn btn-primary">Save</button></div>
    </form>
  `, (body) => {
    body.querySelector("#ppfBaseForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      VAULT.ppf.openingBalance = parseFloat(d.get("openingBalance")) || 0;
      VAULT.ppf.openingAsOf = d.get("openingAsOf");
      VAULT.ppf.maturityDate = d.get("maturityDate");
      await saveVaultLocal();
      closeModal();
      renderPpf();
    };
  });

  $("ppfAddDepBtn").onclick = () => openModal("Log PPF Deposit", `
    <form id="ppfDepForm">
      <label>Deposit Date (Deposit on/before 5th to earn current month's interest)</label>
      <input name="date" type="date" value="${todayISO()}" required />
      <label>Amount (₹)</label>
      <input name="amount" type="number" step="1" required />
      <div class="modal-footer"><button type="submit" class="btn btn-primary">Add Deposit</button></div>
    </form>
  `, (body) => {
    body.querySelector("#ppfDepForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      VAULT.ppf.deposits.push({ id: uid("ppf"), date: d.get("date"), amount: parseFloat(d.get("amount")) || 0 });
      await saveVaultLocal();
      closeModal();
      renderPpf();
    };
  });

  document.querySelectorAll("[data-del-ppf]").forEach((b) => {
    b.onclick = async () => {
      VAULT.ppf.deposits = VAULT.ppf.deposits.filter((x) => x.id !== b.dataset.delPpf);
      await saveVaultLocal();
      renderPpf();
    };
  });
}

function renderEpf() {
  const sim = computeEpfLedger(6);
  const rules = [...(VAULT.epf.rules || [])].sort((a, b) => b.effectiveFrom.localeCompare(a.effectiveFrom));

  $("tabContent").innerHTML = `
    <div class="section-head">
      <h2>EPF Tracker (Auto-Projected · ${fmtNum(VAULT.settings.epfAnnualRate)}%)</h2>
      <div style="display:flex;gap:0.45rem;flex-wrap:wrap">
        <button class="btn btn-ghost btn-sm" id="epfAnchorBtn">Set Passbook Anchor</button>
        <button class="btn btn-primary btn-sm" id="epfRuleBtn">+ Add Salary / PF Rule</button>
      </div>
    </div>

    <div class="grid grid-3">
      <div class="card"><div class="card-title">Estimated Current EPF Corpus</div><div class="big-val accent">${fmtINR(sim.currentBalance)}</div><div class="sub-val">Anchor: ${esc(VAULT.epf.anchorMonth)}</div></div>
      <div class="card"><div class="card-title">Uncredited FY Interest Accrued</div><div class="big-val good">${fmtINR(sim.accruedInterestToDate)}</div><div class="sub-val">Credits on March 31 (running balance)</div></div>
      <div class="card"><div class="card-title">+6 Month Projected Corpus</div><div class="big-val">${fmtINR(sim.projectedEndBalance)}</div><div class="sub-val">EPS Pension tracked separately: ${fmtINR(sim.totalEpsTracked)}</div></div>
    </div>

    <div class="card card-gap">
      <div class="card-title">Effective-Dated Monthly Contribution Rules</div>
      <div style="margin-top:0.65rem">
        ${rules.map((r, idx) => `
          <div style="display:flex;justify-content:space-between;align-items:center;padding:0.45rem 0;border-bottom:1px solid var(--border)">
            <div class="small"><strong>From ${esc(r.effectiveFrom)}</strong> · Emp: ${fmtINR(r.employeeMonthly)} · Er EPF: ${fmtINR(r.employerEpfMonthly)} · EPS: ${fmtINR(r.epsMonthly)} · VPF: ${fmtINR(r.vpfMonthly)}</div>
            ${rules.length > 1 ? `<button class="btn btn-danger-ghost btn-sm" data-del-rule="${idx}">Del</button>` : ""}
          </div>
        `).join("")}
      </div>
    </div>

    <div class="table-wrap card-gap">
      <table>
        <thead><tr><th>Month</th><th>Status</th><th class="right">Emp + VPF</th><th class="right">Employer EPF</th><th class="right">Est. Int</th><th class="right">Closing Bal</th><th class="right">Action</th></tr></thead>
        <tbody>
          ${sim.rows.slice(0, 18).map((r) => `
            <tr style="${r.isFuture ? "opacity:0.75" : ""}">
              <td class="mono">${esc(r.ym)}</td>
              <td><span class="pill ${r.status === "Verified" ? "pill-good" : "pill-muted"}">${r.status}</span></td>
              <td class="right mono">${fmtINR(r.employee)}</td>
              <td class="right mono">${fmtINR(r.employer)}</td>
              <td class="right mono small">${fmtINR(r.monthlyInterest)}${r.creditedInterest ? ` <span class="good">(+${fmtINR(r.creditedInterest)} cr)</span>` : ""}</td>
              <td class="right mono"><strong>${fmtINR(r.closingBalance)}</strong></td>
              <td class="right"><button class="btn btn-ghost btn-sm" data-ov-epf="${r.ym}">Override</button></td>
            </tr>`).join("")}
        </tbody>
      </table>
    </div>
  `;

  $("epfAnchorBtn").onclick = () => openModal("Set Reconciled EPF Passbook Anchor", `
    <form id="epfAnchorForm">
      <label>Last Verified Passbook Month (YYYY-MM)</label>
      <input name="anchorMonth" type="month" value="${esc(VAULT.epf.anchorMonth)}" required />
      <div class="form-row">
        <div><label>Employee Share Balance (₹)</label><input name="emp" type="number" step="0.01" value="${VAULT.epf.anchorEmployeeBalance || 0}" required /></div>
        <div><label>Employer Share Balance (₹)</label><input name="er" type="number" step="0.01" value="${VAULT.epf.anchorEmployerBalance || 0}" required /></div>
      </div>
      <div class="modal-footer"><button type="submit" class="btn btn-primary">Save Anchor</button></div>
    </form>
  `, (body) => {
    body.querySelector("#epfAnchorForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      VAULT.epf.anchorMonth = d.get("anchorMonth");
      VAULT.epf.anchorEmployeeBalance = parseFloat(d.get("emp")) || 0;
      VAULT.epf.anchorEmployerBalance = parseFloat(d.get("er")) || 0;
      await saveVaultLocal();
      closeModal();
      renderEpf();
    };
  });

  $("epfRuleBtn").onclick = () => openModal("Add Effective-Dated PF Contribution Rule", `
    <form id="epfRuleForm">
      <label>Effective From Month (does not alter earlier months)</label>
      <input name="effectiveFrom" type="month" value="${todayISO().slice(0, 7)}" required />
      <div class="form-row">
        <div><label>Employee EPF / mo (₹)</label><input name="employeeMonthly" type="number" required /></div>
        <div><label>Employer EPF / mo (₹)</label><input name="employerEpfMonthly" type="number" required /></div>
      </div>
      <div class="form-row">
        <div><label>EPS Pension / mo (non-interest)</label><input name="epsMonthly" type="number" value="1250" /></div>
        <div><label>VPF / mo (optional)</label><input name="vpfMonthly" type="number" value="0" /></div>
      </div>
      <div class="modal-footer"><button type="submit" class="btn btn-primary">Save Rule</button></div>
    </form>
  `, (body) => {
    body.querySelector("#epfRuleForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const eff = d.get("effectiveFrom");
      VAULT.epf.rules = VAULT.epf.rules.filter((x) => x.effectiveFrom !== eff);
      VAULT.epf.rules.push({
        effectiveFrom: eff,
        employeeMonthly: parseFloat(d.get("employeeMonthly")) || 0,
        employerEpfMonthly: parseFloat(d.get("employerEpfMonthly")) || 0,
        epsMonthly: parseFloat(d.get("epsMonthly")) || 0,
        vpfMonthly: parseFloat(d.get("vpfMonthly")) || 0,
      });
      await saveVaultLocal();
      closeModal();
      renderEpf();
    };
  });

  document.querySelectorAll("[data-del-rule]").forEach((b) => {
    b.onclick = async () => {
      const target = rules[parseInt(b.dataset.delRule, 10)];
      VAULT.epf.rules = VAULT.epf.rules.filter((x) => x !== target);
      await saveVaultLocal();
      renderEpf();
    };
  });

  document.querySelectorAll("[data-ov-epf]").forEach((b) => {
    b.onclick = () => {
      const ym = b.dataset.ovEpf;
      const cur = VAULT.epf.overrides?.[ym] || {};
      openModal(`Verify / Override EPF Month · ${ym}`, `
        <form id="epfOvForm">
          <div class="form-row">
            <div><label>Employee EPF (₹)</label><input name="emp" type="number" value="${cur.employeeMonthly ?? ""}" required /></div>
            <div><label>Employer EPF (₹)</label><input name="er" type="number" value="${cur.employerEpfMonthly ?? ""}" required /></div>
          </div>
          <div class="form-row">
            <div><label>EPS (₹)</label><input name="eps" type="number" value="${cur.epsMonthly ?? 1250}" /></div>
            <div><label>VPF (₹)</label><input name="vpf" type="number" value="${cur.vpfMonthly ?? 0}" /></div>
          </div>
          <div class="modal-footer">
            ${VAULT.epf.overrides?.[ym] ? `<button type="button" id="clrOvBtn" class="btn btn-danger-ghost">Clear Override</button>` : ""}
            <button type="submit" class="btn btn-primary">Mark Verified</button>
          </div>
        </form>
      `, (body) => {
        if (body.querySelector("#clrOvBtn")) {
          body.querySelector("#clrOvBtn").onclick = async () => {
            delete VAULT.epf.overrides[ym];
            await saveVaultLocal();
            closeModal();
            renderEpf();
          };
        }
        body.querySelector("#epfOvForm").onsubmit = async (e) => {
          e.preventDefault();
          const d = new FormData(e.target);
          VAULT.epf.overrides[ym] = {
            employeeMonthly: parseFloat(d.get("emp")) || 0,
            employerEpfMonthly: parseFloat(d.get("er")) || 0,
            epsMonthly: parseFloat(d.get("eps")) || 0,
            vpfMonthly: parseFloat(d.get("vpf")) || 0,
          };
          await saveVaultLocal();
          closeModal();
          renderEpf();
        };
      });
    };
  });
}

// -------------------- SETTINGS & SYNC MODAL --------------------
function openSettingsModal() {
  const s = VAULT.settings;
  const cfg = getSyncCfg();
  const hasPat = Boolean(getPat());

  openModal("Vault Settings, Backup & Private GitHub Sync", `
    <form id="settingsForm">
      <div class="card-title">Preferences &amp; Editable Defaults</div>
      <div class="form-row">
        <div><label>Auto-Lock (mins)</label><input name="autoLockMinutes" type="number" min="1" max="60" value="${s.autoLockMinutes}" /></div>
        <div><label>Owners (comma-separated)</label><input name="owners" value="${esc((s.owners || ["Self"]).join(", "))}" /></div>
      </div>
      <div class="form-row">
        <div><label>TDS General Cap (₹)</label><input name="tdsGeneral" type="number" value="${s.tdsGeneral}" /></div>
        <div><label>TDS Senior Cap (₹)</label><input name="tdsSenior" type="number" value="${s.tdsSenior}" /></div>
      </div>
      <div class="form-row">
        <div><label>PPF Rate (%)</label><input name="ppfAnnualRate" type="number" step="0.05" value="${s.ppfAnnualRate}" /></div>
        <div><label>EPF Rate (%)</label><input name="epfAnnualRate" type="number" step="0.05" value="${s.epfAnnualRate}" /></div>
      </div>
      <div class="form-row">
        <div><label>Gold Resale Haircut (%)</label><input name="goldHaircut" type="number" step="0.5" value="${s.goldResaleHaircutPct}" /></div>
        <div><label>Silver Resale Haircut (%)</label><input name="silverHaircut" type="number" step="0.5" value="${s.silverResaleHaircutPct}" /></div>
      </div>
      <div style="margin-top:0.75rem"><button type="submit" class="btn btn-primary btn-sm">Save Preferences</button></div>
    </form>

    <hr style="border:none;border-top:1px solid var(--border);margin:1.1rem 0" />

    <div class="card-title">Encrypted Backups</div>
    <div style="display:flex;gap:0.5rem;flex-wrap:wrap;margin-top:0.5rem">
      <button type="button" id="exportEncBtn" class="btn btn-ghost btn-sm">⬇ Export Encrypted (.enc.json)</button>
      <button type="button" id="importEncBtn" class="btn btn-ghost btn-sm">⬆ Import Encrypted Backup</button>
      <button type="button" id="downloadOfflineBtn" class="btn btn-ghost btn-sm">⬇ Download Offline App (.html)</button>
      <input type="file" id="settingsImportFile" accept=".json" class="hidden" />
    </div>

    <hr style="border:none;border-top:1px solid var(--border);margin:1.1rem 0" />

    <form id="syncForm">
      <div class="card-title">Private GitHub Repo Sync (Ciphertext Only)</div>
      <div class="form-row">
        <div><label>GitHub Owner</label><input name="owner" value="${esc(cfg.owner || "")}" placeholder="vardaan11" /></div>
        <div><label>Private Repo Name</label><input name="repo" value="${esc(cfg.repo || "")}" placeholder="finance-vault-data" /></div>
      </div>
      <div class="form-row">
        <div><label>Branch</label><input name="branch" value="${esc(cfg.branch || "main")}" /></div>
        <div><label>File Path</label><input name="path" value="${esc(cfg.path || "vault.enc.json")}" /></div>
      </div>
      <label>Fine-Grained PAT (Contents: Read &amp; Write on private repo only)</label>
      <input name="pat" type="password" placeholder="${hasPat ? "•••••••• (stored — leave blank to keep)" : "github_pat_..."}" />
      <label class="check-row"><input type="checkbox" name="rememberPat" ${cfg.rememberPat ? "checked" : ""} /> Remember PAT on this device (otherwise cleared when tab closes)</label>
      <div style="display:flex;gap:0.5rem;flex-wrap:wrap;margin-top:0.75rem">
        <button type="submit" class="btn btn-ghost btn-sm">Save Sync Config</button>
        <button type="button" id="pushGhBtn" class="btn btn-primary btn-sm">⬆ Push Vault</button>
        <button type="button" id="pullGhBtn" class="btn btn-ghost btn-sm">⬇ Pull Vault</button>
        <button type="button" id="forcePushGhBtn" class="btn btn-danger-ghost btn-sm">Force Push</button>
      </div>
    </form>

    <hr style="border:none;border-top:1px solid var(--border);margin:1.1rem 0" />

    <details>
      <summary class="small muted" style="cursor:pointer">Change Master Password</summary>
      <form id="pwForm" style="margin-top:0.6rem">
        <input name="newPw" type="password" minlength="6" placeholder="New master password (min 6 chars)" required />
        <input name="confirmPw" type="password" minlength="6" placeholder="Confirm new password" required style="margin-top:0.45rem" />
        <button type="submit" class="btn btn-danger-ghost btn-sm" style="margin-top:0.55rem">Re-encrypt Vault</button>
      </form>
    </details>
  `, (body) => {
    body.querySelector("#settingsForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const owners = d.get("owners").split(",").map((x) => x.trim()).filter(Boolean);
      VAULT.settings = {
        ...VAULT.settings,
        autoLockMinutes: Math.max(1, parseInt(d.get("autoLockMinutes"), 10) || 5),
        owners: owners.length ? owners : ["Self"],
        tdsGeneral: parseFloat(d.get("tdsGeneral")) || 50000,
        tdsSenior: parseFloat(d.get("tdsSenior")) || 100000,
        ppfAnnualRate: parseFloat(d.get("ppfAnnualRate")) || 7.1,
        epfAnnualRate: parseFloat(d.get("epfAnnualRate")) || 8.25,
        goldResaleHaircutPct: parseFloat(d.get("goldHaircut")) || 0,
        silverResaleHaircutPct: parseFloat(d.get("silverHaircut")) || 0,
      };
      await saveVaultLocal();
      populateOwnerFilter();
      resetAutoLock();
      renderCurrentTab();
      toast("Preferences saved.");
    };

    body.querySelector("#exportEncBtn").onclick = async () => {
      await saveVaultLocal();
      const blob = new Blob([localStorage.getItem(LS_VAULT_KEY)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `finance-vault-${todayISO()}.enc.json`;
      a.click();
      URL.revokeObjectURL(a.href);
    };

    body.querySelector("#downloadOfflineBtn").onclick = async () => {
      try {
        const [htmlRes, cssRes, jsRes] = await Promise.all([
          fetch("./index.html"),
          fetch("./styles.css"),
          fetch("./app.js"),
        ]);
        if (!htmlRes.ok || !cssRes.ok || !jsRes.ok) throw new Error("Must run from hosted server to bundle.");
        const [htmlTxt, cssTxt, jsTxt] = await Promise.all([htmlRes.text(), cssRes.text(), jsRes.text()]);
        const safeJs = jsTxt.replace(/<\/script>/gi, "<\\/script>");
        const bundled = htmlTxt
          .replace(/<link\s+rel="stylesheet"\s+href="\.\/styles\.css"\s*\/?>/i, `<style>\n${cssTxt}\n</style>`)
          .replace(/<script\s+src="\.\/app\.js"\s*><\/script>/i, `<script>\n${safeJs}\n</script>`);
        const blob = new Blob([bundled], { type: "text/html" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `finance-vault-offline-${todayISO()}.html`;
        a.click();
        URL.revokeObjectURL(a.href);
        toast("Standalone offline HTML downloaded.");
      } catch (err) {
        toast(`Offline bundle failed: ${err.message}`, 4000);
      }
    };

    body.querySelector("#importEncBtn").onclick = () => body.querySelector("#settingsImportFile").click();
    body.querySelector("#settingsImportFile").onchange = async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const pw = prompt("Enter the master password for this backup file:");
      if (!pw) return;
      try {
        const env = JSON.parse(await file.text());
        const dec = await decryptVaultEnvelope(env, pw);
        VAULT = dec.vault; MASTER_KEY = dec.key; SALT_BYTES = dec.saltBytes;
        localStorage.setItem(LS_VAULT_KEY, JSON.stringify(env));
        populateOwnerFilter();
        closeModal();
        renderCurrentTab();
        toast("Encrypted backup imported.");
      } catch {
        toast("Failed to decrypt backup — check password/file.");
      }
    };

    body.querySelector("#syncForm").onsubmit = (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const rememberPat = d.get("rememberPat") === "on";
      const patInput = d.get("pat").trim();
      saveSyncCfg({
        ...getSyncCfg(),
        owner: d.get("owner").trim(),
        repo: d.get("repo").trim(),
        branch: d.get("branch").trim() || "main",
        path: d.get("path").trim() || "vault.enc.json",
        rememberPat,
      });
      if (patInput) setPat(patInput, rememberPat);
      toast("Sync settings saved.");
    };

    body.querySelector("#pushGhBtn").onclick = async () => {
      try { await ghPushVault(false); } catch (err) { toast(err.message, 5000); }
    };
    body.querySelector("#forcePushGhBtn").onclick = async () => {
      if (!confirm("Overwrite remote vault even if modified elsewhere?")) return;
      try { await ghPushVault(true); } catch (err) { toast(err.message, 5000); }
    };
    body.querySelector("#pullGhBtn").onclick = async () => {
      const pw = prompt("Enter master password to decrypt remote vault:");
      if (!pw) return;
      try { await ghPullVault(pw); closeModal(); } catch (err) { toast(err.message, 5000); }
    };

    body.querySelector("#pwForm").onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      if (d.get("newPw") !== d.get("confirmPw")) return toast("Passwords do not match.");
      SALT_BYTES = crypto.getRandomValues(new Uint8Array(16));
      MASTER_KEY = await deriveKey(d.get("newPw"), SALT_BYTES);
      await saveVaultLocal();
      closeModal();
      toast("Vault re-encrypted with new master password.");
    };
  });
}

// -------------------- APP LIFECYCLE & AUTH --------------------
function populateOwnerFilter() {
  const sel = $("ownerFilter");
  const owners = VAULT?.settings?.owners || ["Self"];
  sel.innerHTML = `<option value="ALL">All Owners</option>` + owners.map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join("");
  sel.value = owners.includes(OWNER_FILTER) ? OWNER_FILTER : "ALL";
  OWNER_FILTER = sel.value;
}

function renderCurrentTab() {
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === CURRENT_TAB));
  const map = {
    overview: renderOverview,
    banks: renderBanks,
    fds: renderFds,
    mf: renderMutualFunds,
    metals: renderMetals,
    ppf: renderPpf,
    epf: renderEpf,
  };
  (map[CURRENT_TAB] || renderOverview)();
}

function lockVault() {
  VAULT = null;
  MASTER_KEY = null;
  SALT_BYTES = null;
  clearTimeout(AUTO_LOCK_TIMER);
  $("tabContent").innerHTML = "";
  closeModal();
  $("appShell").classList.add("hidden");
  $("authScreen").classList.remove("hidden");
  $("authPassword").value = "";
  $("authConfirm").value = "";
  $("authError").textContent = "";
  setupAuthScreen();
}

function resetAutoLock() {
  clearTimeout(AUTO_LOCK_TIMER);
  if (!VAULT) return;
  const mins = Number(VAULT.settings?.autoLockMinutes) || 5;
  AUTO_LOCK_TIMER = setTimeout(() => {
    lockVault();
    toast("Vault auto-locked due to inactivity.");
  }, mins * 60 * 1000);
}

function setupAuthScreen() {
  const hasLocal = Boolean(localStorage.getItem(LS_VAULT_KEY));
  $("authConfirmWrap").classList.toggle("hidden", hasLocal);
  $("authConfirm").required = !hasLocal;
  $("authResetBtn").classList.toggle("hidden", !hasLocal);
  $("authSubmitBtn").textContent = hasLocal ? "Unlock Vault" : "Create Encrypted Vault";
  $("authSubtitle").textContent = hasLocal
    ? "Enter your master password to decrypt your local vault."
    : "First run: create a master password to initialize your AES-256-GCM encrypted vault.";
}

function enterApp() {
  $("authScreen").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  populateOwnerFilter();
  updateSyncBadge();
  resetAutoLock();
  renderCurrentTab();
}

// -------------------- BOOTSTRAP --------------------
window.addEventListener("DOMContentLoaded", () => {
  setupAuthScreen();

  $("authForm").onsubmit = async (e) => {
    e.preventDefault();
    const pw = $("authPassword").value;
    const raw = localStorage.getItem(LS_VAULT_KEY);
    $("authError").textContent = "";

    try {
      if (raw) {
        const dec = await decryptVaultEnvelope(JSON.parse(raw), pw);
        VAULT = dec.vault;
        MASTER_KEY = dec.key;
        SALT_BYTES = dec.saltBytes;
      } else {
        if (pw !== $("authConfirm").value) {
          $("authError").textContent = "Passwords do not match.";
          return;
        }
        SALT_BYTES = crypto.getRandomValues(new Uint8Array(16));
        MASTER_KEY = await deriveKey(pw, SALT_BYTES);
        VAULT = createDefaultVault();
        await saveVaultLocal();
      }
      enterApp();
    } catch {
      $("authError").textContent = "Incorrect master password or corrupted vault.";
    }
  };

  $("authImportBtn").onclick = () => $("authImportFile").click();
  $("authImportFile").onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const env = JSON.parse(await file.text());
      if (!env.ct || !env.iv || !env.salt) throw new Error("Invalid format");
      localStorage.setItem(LS_VAULT_KEY, JSON.stringify(env));
      setupAuthScreen();
      toast("Encrypted file loaded. Enter its master password to unlock.");
    } catch {
      $("authError").textContent = "Invalid encrypted vault file.";
    }
  };

  $("authResetBtn").onclick = () => {
    if (!confirm("Permanently wipe the local encrypted vault from this browser?")) return;
    localStorage.removeItem(LS_VAULT_KEY);
    setupAuthScreen();
    toast("Local vault cleared.");
  };

  $("tabBar").onclick = (e) => {
    const btn = e.target.closest(".tab-btn");
    if (!btn) return;
    CURRENT_TAB = btn.dataset.tab;
    renderCurrentTab();
  };

  $("ownerFilter").onchange = (e) => { OWNER_FILTER = e.target.value; renderCurrentTab(); };
  $("refreshMarketBtn").onclick = refreshAllMarketData;
  $("settingsBtn").onclick = openSettingsModal;
  $("lockBtn").onclick = lockVault;
  $("modalCloseBtn").onclick = closeModal;
  $("modalBackdrop").onclick = (e) => { if (e.target === $("modalBackdrop")) closeModal(); };

  ["click", "keydown", "touchstart"].forEach((ev) => window.addEventListener(ev, resetAutoLock, { passive: true }));
});
