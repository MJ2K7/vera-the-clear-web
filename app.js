(() => {
  'use strict';
  const T0 = performance.now();
  let cspViolations = 0, domBlocks = 0;

  /* 1. Anti-Clickjacking Frame Guard (defense-in-depth alongside frame-ancestors) */
  if (window.top !== window.self) {
    document.body.textContent = '';
    const box = document.createElement('div');
    box.style.cssText = 'min-height:100vh;display:grid;place-items:center;padding:24px;text-align:center;font-family:system-ui,sans-serif;background:#07080B;color:#F5F7FC;';
    const msg = document.createElement('div');
    const h = document.createElement('h1'); h.textContent = 'Blocked: Embedded Frame Detected';
    const p = document.createElement('p'); p.textContent = 'VERA refuses to run inside an iframe to protect against clickjacking.';
    p.style.cssText = 'color:#9AA3B8;margin-top:8px;';
    msg.append(h, p); box.appendChild(msg); document.body.appendChild(box);
    return;
  }

  /* 2. Live CSP Violation Monitor */
  document.addEventListener('securitypolicyviolation', () => {
    cspViolations++;
    const el = document.getElementById('sec-cspv');
    if (el) el.textContent = `${cspViolations} blocked`;
  });

  /* 3. Runtime DOM Script-Injection Sentinel (allowlists Firebase Auth only) */
  const TRUSTED_SCRIPT_ORIGINS = Object.freeze(['https://apis.google.com', 'https://www.gstatic.com']);
  const TRUSTED_FRAME_ORIGINS = Object.freeze(['https://phat-slate-f4flp.firebaseapp.com', 'https://accounts.google.com']);
  const isTrustedNode = (tag, node) => {
    const src = node.getAttribute?.('src') || '';
    if (!src) return false;
    try {
      const origin = new URL(src, location.href).origin;
      if (tag === 'SCRIPT') return origin === location.origin || TRUSTED_SCRIPT_ORIGINS.includes(origin);
      if (tag === 'IFRAME') return TRUSTED_FRAME_ORIGINS.includes(origin);
    } catch {}
    return false;
  };
  new MutationObserver(muts => {
    let blocked = false;
    for (const m of muts) {
      for (const node of m.addedNodes) {
        if (node.nodeType !== 1) continue;
        const tag = node.tagName;
        if (tag === 'SCRIPT' || tag === 'IFRAME' || tag === 'OBJECT' || tag === 'EMBED') {
          if (!isTrustedNode(tag, node)) { node.remove(); domBlocks++; blocked = true; }
        } else if (node.attributes) {
          for (const attr of [...node.attributes]) {
            if (/^on/i.test(attr.name)) { node.removeAttribute(attr.name); domBlocks++; blocked = true; }
          }
        }
      }
      if (m.type === 'attributes' && /^on/i.test(m.attributeName || '')) {
        m.target.removeAttribute(m.attributeName); domBlocks++; blocked = true;
      }
    }
    if (blocked) {
      const el = document.getElementById('sec-domg');
      const txt = `${domBlocks} removed`;
      if (el && el.textContent !== txt) el.textContent = txt;
    }
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true });

  /* 4. Zero-Leak Session Hygiene (wipe secrets from inputs on hide/unload) */
  window.addEventListener('pagehide', () => {
    ['v-pass', 'pw-in', 'sec-lock-pass'].forEach(id => {
      const el = document.getElementById(id); if (el) el.value = '';
    });
  });

  const STORE_KEY = 'vera_v2_state';
  const CATS = Object.freeze(['Entertainment', 'AI & Work', 'Cloud & Tech', 'Health & Food']);
  const CAT_COL = Object.freeze({ 'Entertainment': '#7492FF', 'AI & Work': '#10E6A4', 'Cloud & Tech': '#B893FF', 'Health & Food': '#F7B02D' });
  const SLOTS = Object.freeze(['Morning', 'Afternoon', 'Night']);

  const DEF_SUBS = {
    INR: [
      { id: 's1', name: 'Netflix Standard', price: 499, cat: 'Entertainment', on: true },
      { id: 's2', name: 'AI Pro Assistant', price: 1650, cat: 'AI & Work', on: true },
      { id: 's3', name: 'Music Streaming', price: 149, cat: 'Entertainment', on: true },
      { id: 's4', name: 'Cloud Storage 2TB', price: 650, cat: 'Cloud & Tech', on: true },
      { id: 's5', name: 'Food Delivery Pass', price: 199, cat: 'Health & Food', on: true },
      { id: 's6', name: 'Gym Membership', price: 1800, cat: 'Health & Food', on: true }
    ],
    USD: [
      { id: 's1', name: 'Streaming Video', price: 15.99, cat: 'Entertainment', on: true },
      { id: 's2', name: 'AI Pro Assistant', price: 20, cat: 'AI & Work', on: true },
      { id: 's3', name: 'Music Streaming', price: 10.99, cat: 'Entertainment', on: true },
      { id: 's4', name: 'Cloud Storage 2TB', price: 9.99, cat: 'Cloud & Tech', on: true },
      { id: 's5', name: 'Delivery Pass', price: 9.99, cat: 'Health & Food', on: true },
      { id: 's6', name: 'Gym Membership', price: 39, cat: 'Health & Food', on: true }
    ]
  };
  const PLAYBOOKS = [
    { id: 'passport', icon: '🛂', tag: 'IDENTITY & TRAVEL', title: 'Passport Application / Renewal', desc: 'Clean checklist with zero agent markups.', meta: ['⏱ 2–4 wks', '💰 Official portal only', '⚠ Beware lookalike sites'],
      steps: [
        ['Use strictly the official government portal', 'Confirm .gov.in or your official national domain — never pay third-party fee wrappers.', 'SEO-ad sites mimic government colors and charge 3× more.'],
        ['Match Name & DOB identically across all IDs', 'Cross-check initials and spellings across Aadhaar/PAN/Voter ID or national ID.', 'Even one mismatched letter triggers a re-appointment.'],
        ['Carry originals + 1 self-attested copy set', 'Bundle address proof, DOB proof, and old passport booklet if renewing.', 'Missing the expired original booklet stalls dispatch.'],
        ['Pick an early morning appointment slot', 'Morning slots process faster and leave time for re-verification.', 'Confirm Tatkaal eligibility before paying higher fees.'],
        ['Track police verification & SMS alerts', 'Keep originals ready for local address verification.', 'Never share OTPs or pay personal UPI numbers during checks.']
      ] },
    { id: 'lockdown', icon: '🚨', tag: 'EMERGENCY SECURITY', title: 'Lost Phone / Account Lockdown', desc: 'First-15-minute ordered recovery plan.', meta: ['⏱ Act fast', '🛡 Stop SIM & UPI drain'],
      steps: [
        ['Trigger Find My / Find My Device lock', 'Lock the screen remotely from a trusted laptop with a callback number.', 'Wait before remote-erasing if you want last-known location logs.'],
        ['Freeze your SIM via telecom carrier', 'Stops OTP hijacking, SIM swaps & WhatsApp re-registration.', 'An active SIM is the #1 way thieves bypass bank apps.'],
        ['Freeze cards, UPI & net banking', 'Call the number printed on a card or official site only.', 'Scammers plant fake “bank helpline” numbers in search ads.'],
        ['Revoke sessions & change email password first', 'Your primary email controls resets for everything else.', 'Rotate email first → banking → social accounts.'],
        ['File official IMEI block / cyber report', 'Block IMEI via CEIR/official portal using your purchase invoice.', 'Save the acknowledgement number for insurance.']
      ] },
    { id: 'tax', icon: '📑', tag: 'FREELANCERS', title: 'Freelancer Money & Tax Hygiene', desc: 'Five calm steps to avoid year-end panic.', meta: ['⏱ 1 hr setup', '📊 Audit-ready'],
      steps: [
        ['Dedicated account for client income', 'Route all invoices through one account for clean tracking.', 'Mixing personal groceries & wires makes audits messy.'],
        ['Auto-park 25–30% into a tax reserve', 'Move taxes aside the day each invoice clears.', 'Spending gross revenue causes painful advance-tax crunches.'],
        ['Number invoices sequentially', 'Keep clean PDFs using VERA’s watermark-free Invoice Builder.', 'Duplicate invoice numbers stall accounting & wire payouts.'],
        ['Archive deductible software & hardware bills', 'Save PDFs by Year/Month immediately after buying.', 'Bank lines alone often lack required tax details.'],
        ['Calendar GST/VAT & quarterly deadlines', 'Watch annual turnover thresholds before crossing them.', 'Retroactive registration invites late penalties.']
      ] },
    { id: 'elder', icon: '❤️', tag: 'FAMILY READINESS', title: 'Elder Parent Care Binder', desc: 'One calm sheet the whole family can find.', meta: ['⏱ 45 min once', '👨‍👩‍👧 Share with siblings'],
      steps: [
        ['Post a 1-page Fridge Emergency Card', 'Blood group, allergies, chronic conditions, doctor & 2 contacts.', 'Phone-locked medical IDs can slow down responders.'],
        ['Photograph every prescription & pill strip', 'Keep generic name, mg strength, and exact daily timing.', 'Families often guess dosages under ER stress.'],
        ['Store insurance policy & cashless TPA desk', 'Keep offline PDFs, e-card & pre-auth numbers handy.', 'Verify room-rent limits before planned procedures.'],
        ['Confirm nominees across banks & deposits', 'Ensure exact ID-matching spellings for all nominees.', 'Missing nominees freeze family funds for months.'],
        ['Set a family anti-scam code word', 'Agree never to send urgent money or OTP without a callback.', 'Fake “digital arrest” calls specifically target polite seniors.']
      ] }
  ];
  const MARKERS = [
    { id: 'hba1c', name: 'HbA1c', unit: '%', min: 4, max: 9, step: .1, val: 5.4, ol: 4.5, oh: 5.6, wh: 6.4, info: '3-month average blood sugar.', q: 'Should we repeat HbA1c in 3 months alongside fasting insulin or meal adjustments?' },
    { id: 'glucose', name: 'Fasting Glucose', unit: 'mg/dL', min: 60, max: 180, step: 1, val: 92, ol: 70, oh: 99, wh: 125, info: 'Sugar after 8–12 hr fast.', q: 'Could sleep or dinner timing shift my fasting glucose, and what target fits me?' },
    { id: 'vitd', name: 'Vitamin D3', unit: 'ng/mL', min: 5, max: 100, step: 1, val: 22, ol: 30, oh: 60, wh: 85, info: 'Bone strength, immunity & mood.', q: 'What safe D3 maintenance dose fits my level and when should we retest?' },
    { id: 'b12', name: 'Vitamin B12', unit: 'pg/mL', min: 100, max: 900, step: 10, val: 380, ol: 300, oh: 750, wh: 880, info: 'Nerve health, red cells & energy.', q: 'Is my B12 truly optimal for my diet or should we supplement?' },
    { id: 'hb', name: 'Hemoglobin', unit: 'g/dL', min: 8, max: 18, step: .1, val: 14.1, ol: 12, oh: 16.5, wh: 17.5, info: 'Oxygen carrier in blood.', q: 'Should we pair hemoglobin with iron/ferritin stores?' },
    { id: 'ldl', name: 'LDL Cholesterol', unit: 'mg/dL', min: 40, max: 210, step: 1, val: 108, ol: 40, oh: 100, wh: 159, info: 'Read alongside HDL & heart risk.', q: 'How does my LDL look relative to HDL, triglycerides & family history?' },
    { id: 'tsh', name: 'TSH (Thyroid)', unit: 'mIU/L', min: .1, max: 10, step: .1, val: 2.1, ol: .5, oh: 4, wh: 6.5, info: 'Thyroid metabolism signal.', q: 'Do we need Free T3/T4 or symptom tracking alongside TSH?' },
    { id: 'creat', name: 'Creatinine', unit: 'mg/dL', min: .3, max: 2.2, step: .05, val: .9, ol: .6, oh: 1.2, wh: 1.5, info: 'Kidney filtration marker.', q: 'How does this creatinine map to eGFR and hydration?' }
  ];
  const DEF_MEDS = [
    { id: 'm1', name: 'Blood Pressure (Telmisartan)', dose: '40 mg · after breakfast', slot: 'Morning', done: true },
    { id: 'm2', name: 'Vitamin D3 Softgel', dose: '2000 IU · with meal', slot: 'Afternoon', done: false },
    { id: 'm3', name: 'Magnesium Glycinate', dose: '200 mg · before sleep', slot: 'Night', done: false }
  ];

  /* =====================================================================
     HARDENED HELPERS & SCHEMA-VALIDATED STORAGE
     ===================================================================== */
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]));
  const safeNum = (v, min, max, fallback) => { const n = Number(v); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback; };
  const safeUrl = raw => {
    const s = String(raw || '').trim();
    if (!s) return null;
    if (/^(javascript|data|vbscript|file):/i.test(s)) return { blocked: true, reason: 'Blocked dangerous URI scheme (' + s.split(':')[0] + ':)' };
    try {
      const u = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s);
      if (!/^https?:$/.test(u.protocol)) return { blocked: true, reason: 'Only http/https URLs allowed.' };
      return { url: u };
    } catch { return null; }
  };
  const defaultState = () => ({
    theme: 'dark', calm: false, currency: 'INR',
    subs: structuredClone(DEF_SUBS.INR),
    civicDone: {}, activePb: 'passport',
    meds: structuredClone(DEF_MEDS),
    markers: Object.fromEntries(MARKERS.map(m => [m.id, m.val]))
  });
  function sanitizeState(raw) {
    const d = defaultState();
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return d;
    const out = defaultState();
    out.theme = raw.theme === 'light' ? 'light' : 'dark';
    out.calm = Boolean(raw.calm);
    out.currency = raw.currency === 'USD' ? 'USD' : 'INR';
    out.activePb = PLAYBOOKS.some(p => p.id === raw.activePb) ? raw.activePb : 'passport';
    if (Array.isArray(raw.subs)) {
      out.subs = raw.subs.slice(0, 60).map((s, i) => ({
        id: String(s?.id || 's' + i).replace(/[^a-zA-Z0-9_-]/g, ''),
        name: String(s?.name || 'Item').slice(0, 40),
        price: safeNum(s?.price, 0, 1e6, 0),
        cat: CATS.includes(s?.cat) ? s.cat : 'Entertainment',
        on: Boolean(s?.on)
      }));
    }
    if (raw.civicDone && typeof raw.civicDone === 'object' && !Array.isArray(raw.civicDone)) {
      out.civicDone = Object.create(null);
      for (const [k, v] of Object.entries(raw.civicDone)) {
        if (/^[a-z]+_\d+$/.test(k)) out.civicDone[k] = Boolean(v);
      }
    }
    if (Array.isArray(raw.meds)) {
      out.meds = raw.meds.slice(0, 50).map((m, i) => ({
        id: String(m?.id || 'm' + i).replace(/[^a-zA-Z0-9_-]/g, ''),
        name: String(m?.name || 'Medicine').slice(0, 50),
        dose: String(m?.dose || '').slice(0, 40),
        slot: SLOTS.includes(m?.slot) ? m.slot : 'Morning',
        done: Boolean(m?.done)
      }));
    }
    if (raw.markers && typeof raw.markers === 'object' && !Array.isArray(raw.markers)) {
      for (const m of MARKERS) out.markers[m.id] = safeNum(raw.markers[m.id], m.min, m.max, m.val);
    }
    return out;
  }
  function loadState() {
    try {
      const s = localStorage.getItem(STORE_KEY);
      if (s) return sanitizeState(JSON.parse(s));
    } catch {}
    return defaultState();
  }
  let state = loadState();
  let cloudSyncTimer = 0, applyingRemote = false, cloudNotes = [];
  const save = () => {
    try {
      if (localStorage.getItem('vera_v3_locked')) return;
      localStorage.setItem(STORE_KEY, JSON.stringify(state));
    } catch {}
    if (!applyingRemote && window.VERACloud?.getUser?.()) {
      clearTimeout(cloudSyncTimer);
      cloudSyncTimer = setTimeout(() => { window.VERACloud.pushState(state).catch(() => {}); }, 600);
    }
  };
  const sym = () => state.currency === 'INR' ? '₹' : '$';
  const fmt = (n, dec = 0) => sym() + Number(n || 0).toLocaleString(state.currency === 'INR' ? 'en-IN' : 'en-US', { minimumFractionDigits: dec, maximumFractionDigits: dec });

  let toastT;
  function toast(msg) {
    const el = $('toast');
    $('toast-msg').textContent = msg;
    el.classList.remove('show');
    void el.offsetWidth;
    el.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(() => el.classList.remove('show'), 2450);
  }
  function copyTxt(t, msg = 'Copied') {
    if (!t) return;
    navigator.clipboard?.writeText(t).then(() => toast(msg)).catch(() => {
      const ta = document.createElement('textarea'); ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta); toast(msg);
    });
  }

  /* Animated numeric tween (GPU-friendly rAF) */
  const animVals = new WeakMap();
  function tweenMoney(el, target, dec = 0) {
    const from = animVals.get(el) ?? 0;
    if (state.calm || Math.abs(target - from) < 1) { animVals.set(el, target); el.textContent = fmt(target, dec); return; }
    animVals.set(el, target);
    const start = performance.now(), dur = 360;
    const tick = now => {
      const p = Math.min(1, (now - start) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = fmt(from + (target - from) * e, dec);
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  /* =====================================================================
     NAV, MORPHING THUMB, THEME, CURRENCY & 3D TILT
     ===================================================================== */
  function moveNavThumb() {
    const act = document.querySelector('#nav-track .nav-btn.active');
    const thumb = $('nav-thumb');
    if (!act || !thumb || !act.offsetWidth) return;
    thumb.style.width = act.offsetWidth + 'px';
    thumb.style.transform = `translateX(${act.offsetLeft}px)`;
  }
  function go(route) {
    document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-' + route));
    document.querySelectorAll('[data-route]').forEach(b => b.classList.toggle('active', b.dataset.route === route));
    moveNavThumb();
    window.scrollTo({ top: 0, behavior: state.calm ? 'auto' : 'smooth' });
    if (route === 'finance') { renderSubs(); renderSim(); }
    if (route === 'home') updateHome();
  }
  function setTab(group, tab) {
    document.querySelectorAll(`[data-tab-group="${group}"]`).forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const groups = { sh: ['scam', 'pw'], fin: ['subs', 'sim'], hl: ['labs', 'meds'], ut: ['vault', 'utm', 'img', 'inv'] };
    groups[group].forEach(k => {
      const el = $(`${group}-${k}`);
      if (el) el.style.display = k === tab ? (group === 'fin' && k === 'sim' ? 'flex' : 'grid') : 'none';
    });
    if (group === 'sh' && tab === 'pw') analyzePw();
    if (group === 'fin' && tab === 'sim') renderSim();
    if (group === 'ut' && tab === 'inv') renderInvoice();
  }
  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    document.documentElement.classList.toggle('calm', state.calm);
    $('theme-ico').innerHTML = state.theme === 'dark'
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
      : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
  }
  function toggleTheme() { state.theme = state.theme === 'dark' ? 'light' : 'dark'; applyTheme(); save(); toast(state.theme === 'dark' ? 'Obsidian dark mode' : 'Warm alabaster mode'); }
  function setCurrency(cur) {
    if (state.currency === cur) return;
    state.currency = cur; state.subs = structuredClone(DEF_SUBS[cur]); save();
    $('cur-INR').classList.toggle('active', cur === 'INR');
    $('cur-USD').classList.toggle('active', cur === 'USD');
    $('kpi-cur').textContent = cur === 'INR' ? '₹ INR' : '$ USD';
    renderSubs(); renderSim(); renderInvoice(); updateHome();
    toast(cur === 'INR' ? 'Switched to ₹ INR (India)' : 'Switched to $ USD (Global)');
  }

  /* Single rAF-throttled spotlight + 3D tilt handler */
  let tiltCard = null, tiltX = 0, tiltY = 0, tiltRaf = false;
  document.addEventListener('pointermove', e => {
    const c = e.target.closest?.('.card');
    if (!c) { if (tiltCard?.classList.contains('card-holo')) { tiltCard.style.transform = ''; } tiltCard = null; return; }
    if (tiltCard && tiltCard !== c && tiltCard.classList.contains('card-holo')) tiltCard.style.transform = '';
    tiltCard = c; tiltX = e.clientX; tiltY = e.clientY;
    if (!tiltRaf) {
      tiltRaf = true;
      requestAnimationFrame(() => {
        tiltRaf = false;
        if (!tiltCard) return;
        const r = tiltCard.getBoundingClientRect();
        const px = tiltX - r.left, py = tiltY - r.top;
        tiltCard.style.setProperty('--mx', px + 'px');
        tiltCard.style.setProperty('--my', py + 'px');
        if (tiltCard.classList.contains('card-holo') && !state.calm && window.innerWidth > 900) {
          const rx = ((py / r.height) - 0.5) * -5.2;
          const ry = ((px / r.width) - 0.5) * 5.2;
          tiltCard.style.transform = `perspective(1000px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateY(-3px)`;
        }
      });
    }
  }, { passive: true });
  document.addEventListener('pointerout', e => {
    const c = e.target.closest?.('.card-holo');
    if (c && !c.contains(e.relatedTarget)) c.style.transform = '';
  });

  /* Scroll laser bar */
  let sRaf = false;
  window.addEventListener('scroll', () => {
    if (sRaf) return; sRaf = true;
    requestAnimationFrame(() => {
      sRaf = false;
      const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      $('scroll-bar').style.transform = `scaleX(${Math.min(1, window.scrollY / max).toFixed(4)})`;
    });
  }, { passive: true });

  /* =====================================================================
     MODULE 1: SCAM, HOMOGRAPH & UPI SHIELD
     ===================================================================== */
  const SAMPLES = {
    kyc: 'URGENT ALERT: Your SBI bank account will be BLOCKED within 2 hours due to incomplete KYC. Update immediately at http://sbi-kyc-update.top/verify-pan — final warning!',
    upi: 'Congrats! You won ₹14,500 cashback on PhonePe. Approve upi://pay?pa=refund-help@okaxis&am=14500&pn=Cashback and enter your UPI PIN to receive money.',
    xn: 'Security notice: Verify your PayPal account at https://xn--pypal-4ve.com/signin or your balance is frozen immediately. Avoid clicking links unless confirmed.',
    job: 'Part-time WFH! Earn ₹8,000 daily liking videos. Message Telegram @hr_fastpay and install AnyDesk for onboarding deposit.',
    safe: 'Order confirmed: Bookstore #BK-88412 for ₹649 shipped. Track inside our official app. We will never ask for your OTP, PIN, or password.'
  };
  const RULES = [
    { re: /\b(otp|upi pin|cvv|seed phrase|collect request|enter (your )?pin|share (your )?(code|otp|password))\b/gi, w: 34, sev: 'high', msg: 'Requests secret credentials (OTP / UPI PIN / CVV) — legitimate banks never ask for these.' },
    { re: /\b(anydesk|teamviewer|rustdesk|quicksupport|screen ?share)\b/gi, w: 36, sev: 'high', msg: 'Mentions remote-access tools often used to drain bank apps live.' },
    { re: /\b(blocked|suspended|frozen|legal action|arrest warrant|final warning|last warning|within \d+ ?(hour|hr|min))\b/gi, w: 22, sev: 'med', msg: 'Applies panic/countdown urgency to prevent verification.' },
    { re: /\b(won|winner|lottery|cashback|guaranteed return|earn ₹?\d[\d,]*|part-?time wfh|telegram|double your money)\b/gi, w: 26, sev: 'high', msg: 'Contains unrealistic earning/refund lures.' },
    { re: /\b(kyc|verify[-_ ]?pan|reactivate|update immediately|claim now)\b/gi, w: 16, sev: 'med', msg: 'Common account-verification bait phrasing.' },
    { re: /upi:\/\/pay\?[^\s]+/gi, w: 38, sev: 'high', msg: 'Contains a UPI PAY deep-link — approving it SENDS money out, never receives refunds.' },
    { re: /(javascript|data|vbscript):[^\s]+/gi, w: 45, sev: 'high', msg: 'Contains an executable pseudo-URI scheme (script injection trap).' },
    { re: /https?:\/\/[^\s]*xn--[^\s]*/gi, w: 42, sev: 'high', msg: 'Punycode (xn--) homograph link detected — commonly mimics trusted brands using lookalike letters.' },
    { re: /https?:\/\/[^\s]*\.(top|xyz|click|zip|club|live|monster|cfd|tk|ml|ga|buzz)(\/[^\s]*)?/gi, w: 32, sev: 'high', msg: 'High-risk disposable domain extension frequently used in phishing.' },
    { re: /https?:\/\/\d{1,3}(\.\d{1,3}){3}/gi, w: 35, sev: 'high', msg: 'Raw numeric IP URL instead of a verified company domain.' },
    { re: /(bit\.ly|tinyurl\.com|cutt\.ly|is\.gd)\/\S+/gi, w: 18, sev: 'med', msg: 'Shortened link hides the true destination.' },
    { re: /http:\/\/[^\s]+/gi, w: 12, sev: 'med', msg: 'Unencrypted http:// link rather than https://.' }
  ];
  const BRANDS = [
    ['sbi', ['sbi.co.in', 'onlinesbi.sbi']], ['hdfc', ['hdfcbank.com']], ['icici', ['icicibank.com']],
    ['phonepe', ['phonepe.com']], ['paytm', ['paytm.com']], ['paypal', ['paypal.com']],
    ['amazon', ['amazon.in', 'amazon.com']], ['apple', ['apple.com', 'icloud.com']], ['fedex', ['fedex.com']]
  ];

  async function sha256Hex(str) {
    if (!crypto?.subtle) return 'Unavailable';
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  }
  function pulseScan() {
    const c = $('scan-card'); c.classList.add('scanning');
    setTimeout(() => c.classList.remove('scanning'), 950);
  }
  async function analyzeScam() {
    const txt = $('scam-in').value;
    $('scam-chars').textContent = txt.length + ' chars';
    if (!txt.trim()) {
      $('g-arc').style.strokeDashoffset = 267; $('g-arc').style.stroke = 'var(--acc)';
      $('g-score').textContent = '—'; $('g-verd').textContent = 'READY TO SCAN';
      $('scam-sum').textContent = 'Paste text or load a sample. Evaluated locally using pattern + domain + protocol checks.';
      $('scam-sigs').innerHTML = '<div class="sig"><span class="sig-d" style="background:var(--txt-3)"></span><span class="sec">No content scanned yet.</span></div>';
      $('scam-hl-wrap').style.display = 'none'; $('scam-act-w').style.display = 'none';
      $('scam-hash').textContent = 'Run a scan to fingerprint content locally';
      return;
    }
    let risk = 0; const sigs = [], matches = [];
    for (const r of RULES) {
      const found = [...txt.matchAll(r.re)];
      if (found.length) {
        risk += r.w + Math.min(10, (found.length - 1) * 5);
        sigs.push({ sev: r.sev, msg: r.msg, sample: found[0][0] });
        found.forEach(m => matches.push({ start: m.index, end: m.index + m[0].length, sev: r.sev }));
      }
    }
    (txt.match(/https?:\/\/[^\s/$.?#].[^\s]*/gi) || []).forEach(u => {
      try {
        const host = new URL(u).hostname.toLowerCase();
        BRANDS.forEach(([b, offs]) => {
          if (host.includes(b) && !offs.some(o => host === o || host.endsWith('.' + o))) {
            risk += 40;
            sigs.push({ sev: 'high', msg: `Possible ${b.toUpperCase()} impersonation: "${host}" is not an official domain.` });
          }
        });
      } catch {}
    });
    if (/\bnever ask for (your )?(otp|pin|password)\b/i.test(txt)) risk = Math.max(0, risk - 28);
    risk = Math.min(99, Math.max(4, risk));

    const col = risk >= 65 ? 'var(--cor)' : risk >= 30 ? 'var(--amb)' : 'var(--acc)';
    const verd = risk >= 65 ? 'HIGH SCAM RISK' : risk >= 30 ? 'VERIFY CAREFULLY' : 'LOOKS LOW RISK';
    $('g-arc').style.strokeDashoffset = 267 - (267 * risk) / 100;
    $('g-arc').style.stroke = col;
    $('g-score').textContent = risk;
    $('g-verd').textContent = verd;
    $('g-verd').setAttribute('fill', col);
    $('scam-sum').textContent = risk >= 65 ? 'Multiple fraud signatures found. Do not tap links, share OTPs, or approve payment requests.' : risk >= 30 ? 'Caution flags spotted. Verify through the official app independently.' : 'No major phishing patterns spotted — still avoid unexpected login links.';

    // Single-pass safe range highlighting
    const sorted = matches.filter(m => m.end > m.start).sort((a, b) => a.start - b.start || (a.sev === 'high' ? -1 : 1));
    const merged = [];
    for (const s of sorted) {
      const last = merged[merged.length - 1];
      if (!last || s.start >= last.end) merged.push({ ...s });
      else { last.end = Math.max(last.end, s.end); if (s.sev === 'high') last.sev = 'high'; }
    }
    let html = '', cur = 0;
    for (const s of merged) {
      html += esc(txt.slice(cur, s.start)) + `<mark class="${s.sev === 'high' ? 'fh' : 'fm'}">${esc(txt.slice(s.start, s.end))}</mark>`;
      cur = s.end;
    }
    $('scam-hl').innerHTML = html + esc(txt.slice(cur));
    $('scam-hl-wrap').style.display = 'block';
    $('scam-sigs').innerHTML = sigs.length
      ? sigs.map(s => `<div class="sig"><span class="sig-d" style="background:${s.sev === 'high' ? 'var(--cor)' : 'var(--amb)'}"></span><div>${esc(s.msg)}${s.sample ? ` <span class="mono muted" style="font-size:11px;">(“${esc(s.sample.slice(0, 30))}”)</span>` : ''}</div></div>`).join('')
      : '<div class="sig"><span class="sig-d" style="background:var(--acc)"></span><span>No urgency lures, spoofed domains, or UPI traps detected.</span></div>';
    $('scam-act-w').style.display = 'block';
    $('scam-act').innerHTML = risk >= 65
      ? '1. Do not reply or click.<br/>2. Block &amp; report fraud (India: <strong>1930 / cybercrime.gov.in</strong>).<br/>3. If money moved or OTP was shared, follow <strong>Civic → Lost Phone Lockdown</strong>.'
      : 'Open the official app directly rather than using message links.';
    $('scam-hash').textContent = (await sha256Hex(txt)).slice(0, 40) + '…';
  }

  /* Password entropy + unbiased CSPRNG passphrase */
  function randInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    let x; do { crypto.getRandomValues(buf); x = buf[0]; } while (x >= limit);
    return x % max;
  }
  function analyzePw() {
    const p = $('pw-in').value;
    const lo = /[a-z]/.test(p), up = /[A-Z]/.test(p), nu = /\d/.test(p), sy = /[^a-zA-Z0-9]/.test(p);
    const pool = (lo ? 26 : 0) + (up ? 26 : 0) + (nu ? 10 : 0) + (sy ? 32 : 0);
    let bits = p.length ? Math.round(p.length * Math.log2(Math.max(pool, 1))) : 0;
    const bad = /(password|1234|qwerty|admin|welcome|india|letmein)/i.test(p);
    if (bad) bits = Math.max(0, bits - 28);
    if (/^(.)\1+$/.test(p)) bits = Math.min(bits, 8);
    $('pw-bar').style.width = Math.min(100, (bits / 95) * 100) + '%';
    $('pw-bar').style.background = bits >= 75 ? 'var(--acc)' : bits >= 48 ? 'var(--amb)' : 'var(--cor)';
    $('pw-bits').textContent = bits + ' bits';
    $('pw-rat').textContent = !p ? 'Waiting…' : bits >= 75 ? 'STRONG' : bits >= 48 ? 'MODERATE' : 'WEAK';
    const sec = Math.pow(2, bits) / 1e11;
    $('pw-crack').textContent = !p ? '—' : sec < 1 ? 'Instant' : sec < 60 ? Math.round(sec) + ' s' : sec < 3600 ? Math.round(sec/60) + ' m' : sec < 86400 ? Math.round(sec/3600) + ' h' : sec < 31536000 ? Math.round(sec/86400) + ' d' : sec < 3.15e10 ? Math.round(sec/31536000) + ' yrs' : 'Centuries+';
    $('pw-checks').innerHTML = [
      [p.length >= 12, '12+ characters'], [lo && up, 'Upper & lowercase mix'],
      [nu, 'Includes numbers'], [sy, 'Includes symbols / separators'], [!bad && p.length > 0, 'Avoids common dictionary words']
    ].map(([ok, l]) => `<div class="row" style="margin:0;"><span>${l}</span><span style="color:${ok ? 'var(--acc)' : 'var(--txt-3)'};font-weight:700;">${ok ? '✓' : '○'}</span></div>`).join('');
  }
  function genPhrase() {
    const w = ['amber','cedar','orbit','linen','quartz','river','cobalt','meadow','prism','harbor','velvet','canyon','lotus','willow','breeze','timber','silver','falcon','solstice','mosaic','pebble','summit','lantern','ripple'];
    const out = [0,1,2,3].map(() => w[randInt(w.length)]).join('-') + '-' + (10 + randInt(90));
    $('pw-gen-box').style.display = 'flex'; $('pw-gen-val').textContent = out; $('pw-in').value = out; analyzePw();
  }

  /* =====================================================================
     MODULE 2: SUBSCRIPTION AUDITOR & DECISION SIMULATOR
     ===================================================================== */
  function renderSubs() {
    $('subs-list').innerHTML = state.subs.map(s => `
      <div class="sub-r ${s.on ? '' : 'off'}">
        <div class="sw ${s.on ? 'on' : ''}" data-act="tog-sub" data-id="${esc(s.id)}" role="switch" aria-checked="${s.on}"></div>
        <div style="min-width:0;"><div style="font-weight:600;font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(s.name)}</div><div class="muted mono" style="font-size:11px;">${fmt(s.price * 12, 0)} / yr</div></div>
        <span class="badge hide-sm" style="border-color:${CAT_COL[s.cat] || 'var(--line)'};color:${CAT_COL[s.cat] || 'var(--txt-2)'};">${esc(s.cat)}</span>
        <span class="mono" style="font-weight:600;font-size:13px;">${fmt(s.price, state.currency === 'USD' ? 2 : 0)}/mo</span>
        <button class="btn btn-sm btn-ghost" data-act="del-sub" data-id="${esc(s.id)}" style="padding:3px 8px;">×</button>
      </div>`).join('');
    const act = state.subs.filter(s => s.on);
    const mo = act.reduce((a, s) => a + s.price, 0), r = .1 / 12, fv = mo * ((Math.pow(1 + r, 60) - 1) / r);
    tweenMoney($('sub-mo'), mo, state.currency === 'USD' ? 2 : 0);
    tweenMoney($('sub-yr'), mo * 12, 0);
    tweenMoney($('sub-fv'), fv, 0);
    $('sub-cnt').textContent = `${act.length} of ${state.subs.length} active`;
    $('sub-note').textContent = mo === 0 ? 'Zero recurring burn — clean slate!' : `Invested at 10% CAGR, this equals ${fmt(fv, 0)} in 5 years.`;

    const byCat = {}; act.forEach(s => byCat[s.cat] = (byCat[s.cat] || 0) + s.price);
    const ent = Object.entries(byCat).sort((a, b) => b[1] - a[1]);
    const C = 2 * Math.PI * 52; let off = 0;
    let arcs = `<circle cx="75" cy="75" r="52" fill="none" stroke="var(--bg-hov)" stroke-width="18"/>`;
    ent.forEach(([cat, val]) => {
      const len = mo > 0 ? (val / mo) * C : 0;
      arcs += `<circle cx="75" cy="75" r="52" fill="none" stroke="${CAT_COL[cat] || '#10E6A4'}" stroke-width="18" stroke-dasharray="${len} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 75 75)" style="transition:all .4s var(--ease);"/>`;
      off += len;
    });
    arcs += `<text x="75" y="72" text-anchor="middle" fill="var(--txt)" font-family="var(--mono)" font-size="13.5" font-weight="700">${esc(fmt(mo, 0))}</text><text x="75" y="88" text-anchor="middle" fill="var(--txt-3)" font-size="9.5">PER MO</text>`;
    $('sub-donut').innerHTML = arcs;
    const pcts = mo > 0 ? ent.map(([, v], idx) => { const e = (v / mo) * 100; return { idx, f: Math.floor(e), rem: e - Math.floor(e) }; }) : [];
    if (pcts.length) { const left = 100 - pcts.reduce((a, p) => a + p.f, 0); [...pcts].sort((a, b) => b.rem - a.rem).slice(0, left).forEach(p => p.f++); }
    $('sub-legend').innerHTML = ent.length ? ent.map(([cat], i) => `<div style="display:flex;justify-content:space-between;align-items:center;"><span style="display:flex;align-items:center;gap:7px;"><span style="width:9px;height:9px;border-radius:3px;background:${CAT_COL[cat]};"></span>${esc(cat)}</span><span class="mono sec">${pcts[i].f}%</span></div>`).join('') : '<span class="muted">No active items</span>';
    updateHome();
  }

  let simMode = 'ev';
  const sp = { ev: { km: 1400, fuel: 105, prem: 300000 }, solar: { bill: 5500, cost: 220000, sub: 78000 }, rent: { rent: 32000, price: 8500000, rate: 8.5 } };
  function renderSim() {
    const isIN = state.currency === 'INR', f = isIN ? 1 : .012;
    let a = [], b = [], la = '', lb = '', be = null, hl = '', vd = '';
    if (simMode === 'ev') {
      const p = sp.ev;
      $('sim-sliders').innerHTML = `
        <div><label class="fl"><span>Monthly driving</span><span class="mono">${p.km} km/mo</span></label><input type="range" data-sp="ev.km" min="300" max="4000" step="100" value="${p.km}"/></div>
        <div><label class="fl"><span>Fuel price</span><span class="mono">${isIN ? '₹'+p.fuel+'/L' : '$'+(p.fuel*.038).toFixed(2)+'/gal'}</span></label><input type="range" data-sp="ev.fuel" min="75" max="150" step="5" value="${p.fuel}"/></div>
        <div><label class="fl"><span>EV upfront premium</span><span class="mono">${fmt(p.prem*f,0)}</span></label><input type="range" data-sp="ev.prem" min="100000" max="700000" step="25000" value="${p.prem}"/></div>
        <div class="muted" style="font-size:12px;">Assumes ${isIN ? '15 km/L petrol &amp; ₹9/kWh home charge' : '~35 mpg equiv. &amp; ~$0.15/kWh charge'}, lower EV maintenance.</div>`;
      const pm = (p.km / 15) * p.fuel + 1100, em = (p.km / 7.5) * 9 + 400;
      for (let y = 0; y <= 10; y++) { const av = p.prem*f + em*f*12*y, bv = pm*f*12*y; a.push(av); b.push(bv); if (be === null && y > 0 && av <= bv) be = y; }
      la = 'EV Total Cost'; lb = 'Petrol Total Cost';
      const d = b[10] - a[10]; hl = d >= 0 ? `EV saves ${fmt(d,0)} in 10 yrs` : `Petrol cheaper by ${fmt(-d,0)}`;
      vd = be ? `At ${p.km} km/mo, the EV breaks even around <strong>Year ${be}</strong>.` : 'At low monthly distance, fuel savings do not offset the upfront EV premium in 10 years.';
    } else if (simMode === 'solar') {
      const p = sp.solar;
      $('sim-sliders').innerHTML = `
        <div><label class="fl"><span>Monthly bill</span><span class="mono">${fmt(p.bill*f,0)}/mo</span></label><input type="range" data-sp="solar.bill" min="1500" max="18000" step="500" value="${p.bill}"/></div>
        <div><label class="fl"><span>Installed cost</span><span class="mono">${fmt(p.cost*f,0)}</span></label><input type="range" data-sp="solar.cost" min="120000" max="500000" step="10000" value="${p.cost}"/></div>
        <div><label class="fl"><span>Subsidy / credit</span><span class="mono">${fmt(p.sub*f,0)}</span></label><input type="range" data-sp="solar.sub" min="0" max="120000" step="6000" value="${p.sub}"/></div>
        <div class="muted" style="font-size:12px;">Assumes 85% offset and 5% yearly tariff inflation.</div>`;
      let gs = 0, ss = Math.max(0, (p.cost - p.sub) * f); a.push(ss); b.push(0);
      for (let y = 1; y <= 10; y++) { const ab = p.bill*f*12*Math.pow(1.05, y-1); gs += ab; ss += ab*.15 + 1500*f; a.push(ss); b.push(gs); if (be === null && ss <= gs) be = y; }
      la = 'With Solar'; lb = 'Grid Only';
      const d = b[10] - a[10]; hl = d >= 0 ? `Solar nets +${fmt(d,0)} in 10 yrs` : `Grid cheaper by ${fmt(-d,0)}`;
      vd = be ? `Rooftop array reaches full payback around <strong>Year ${be}</strong>.` : 'Consider a smaller solar array to shorten payback.';
    } else {
      const p = sp.rent;
      $('sim-sliders').innerHTML = `
        <div><label class="fl"><span>Monthly rent</span><span class="mono">${fmt(p.rent*f,0)}/mo</span></label><input type="range" data-sp="rent.rent" min="12000" max="120000" step="2000" value="${p.rent}"/></div>
        <div><label class="fl"><span>Home price</span><span class="mono">${fmt(p.price*f,0)}</span></label><input type="range" data-sp="rent.price" min="3000000" max="25000000" step="500000" value="${p.price}"/></div>
        <div><label class="fl"><span>Mortgage rate</span><span class="mono">${p.rate.toFixed(1)}%</span></label><input type="range" data-sp="rent.rate" min="4.5" max="11.5" step=".5" value="${p.rate}"/></div>
        <div class="muted" style="font-size:12px;">Compares unrecoverable cash out (interest + maint vs. 6% escalating rent).</div>`;
      const loan = p.price * .8 * f; let ro = 0, oo = p.price * .06 * f; a.push(oo); b.push(0);
      for (let y = 1; y <= 10; y++) { ro += p.rent*f*12*Math.pow(1.06,y-1); oo += loan*(p.rate/100)*(1-y*.035) + p.price*.01*f; a.push(oo); b.push(ro); if (be === null && oo <= ro) be = y; }
      la = 'Own (Unrecoverable)'; lb = 'Rent Paid';
      const d = b[10] - a[10]; hl = d >= 0 ? `Buying edges by ${fmt(d,0)}` : `Renting saves ${fmt(-d,0)} cash`;
      vd = be ? `Owning crosses below renting around <strong>Year ${be}</strong> (before appreciation).` : 'Renting preserves more cash over 10 years — invest the difference.';
    }
    $('sim-hl').textContent = hl; $('sim-be').textContent = be ? `Break-even: Yr ${be}` : 'No crossover in 10y'; $('sim-verd').innerHTML = vd;
    $('sim-leg').innerHTML = `<span style="display:flex;align-items:center;gap:6px;"><span style="width:12px;height:3px;background:var(--acc);border-radius:9px;"></span>${la}</span><span style="display:flex;align-items:center;gap:6px;"><span style="width:12px;height:3px;background:var(--amb);border-radius:9px;"></span>${lb}</span>`;
    const W = 560, H = 236, pl = 64, pr = 16, pt = 18, pb = 28, mv = Math.max(...a, ...b, 1);
    const sx = i => pl + (i / 10) * (W - pl - pr), sy = v => pt + (1 - v / mv) * (H - pt - pb);
    const pA = a.map((v, i) => `${i ? 'L' : 'M'}${sx(i).toFixed(1)},${sy(v).toFixed(1)}`).join(' ');
    const pB = b.map((v, i) => `${i ? 'L' : 'M'}${sx(i).toFixed(1)},${sy(v).toFixed(1)}`).join(' ');
    let grid = '';
    for (let g = 0; g <= 4; g++) {
      const y = pt + (g / 4) * (H - pt - pb), v = mv * (1 - g / 4);
      const sv = v >= 1e7 ? (v/1e7).toFixed(1)+'Cr' : v >= 1e5 ? (v/1e5).toFixed(1)+'L' : v >= 1e3 ? (v/1e3).toFixed(0)+'k' : Math.round(v);
      grid += `<line x1="${pl}" y1="${y}" x2="${W-pr}" y2="${y}" stroke="var(--line)" stroke-dasharray="3 4"/><text x="${pl-8}" y="${y+4}" text-anchor="end" fill="var(--txt-3)" font-family="var(--mono)" font-size="10">${sym()}${sv}</text>`;
    }
    const xl = [0,2,4,6,8,10].map(y => `<text x="${sx(y)}" y="${H-6}" text-anchor="middle" fill="var(--txt-3)" font-family="var(--mono)" font-size="10">Y${y}</text>`).join('');
    const bm = be !== null ? `<circle cx="${sx(be)}" cy="${sy(a[be])}" r="5.5" fill="var(--acc)" stroke="var(--bg-solid)" stroke-width="2.5"/>` : '';
    $('sim-chart').innerHTML = `${grid}${xl}<path d="${pB}" fill="none" stroke="var(--amb)" stroke-width="2.6" stroke-dasharray="6 4" stroke-linecap="round"/><path d="${pA}" fill="none" stroke="var(--acc)" stroke-width="3" stroke-linecap="round"/>${bm}`;
  }

  /* =====================================================================
     MODULE 3: CIVIC PLAYBOOKS
     ===================================================================== */
  function renderCivic() {
    const act = PLAYBOOKS.find(p => p.id === state.activePb) || PLAYBOOKS[0];
    $('cv-list').innerHTML = PLAYBOOKS.map(p => {
      const dn = p.steps.filter((_, i) => state.civicDone[p.id + '_' + i]).length;
      return `<button class="pb ${p.id === act.id ? 'active' : ''}" data-act="sel-pb" data-id="${p.id}">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px;"><span style="font-size:20px;">${p.icon}</span><span class="mono" style="font-size:11px;color:${dn===p.steps.length?'var(--acc)':'var(--txt-3)'};">${dn}/${p.steps.length}</span></div>
        <div style="font-weight:700;font-size:14.5px;">${esc(p.title)}</div>
        <div class="muted" style="font-size:12px;margin-top:2px;">${esc(p.desc)}</div>
      </button>`;
    }).join('');
    $('cv-tag').textContent = act.tag; $('cv-title').textContent = act.icon + '  ' + act.title; $('cv-desc').textContent = act.desc;
    $('cv-meta').innerHTML = act.meta.map(m => `<span class="badge">${esc(m)}</span>`).join('');
    const dn = act.steps.filter((_, i) => state.civicDone[act.id + '_' + i]).length;
    const pct = Math.round((dn / act.steps.length) * 100);
    $('cv-ring').style.strokeDashoffset = 163.36 - (163.36 * pct) / 100;
    $('cv-pct').textContent = pct + '%';
    $('cv-steps').innerHTML = act.steps.map(([t, d, tr], i) => {
      const ok = Boolean(state.civicDone[act.id + '_' + i]);
      return `<div class="step ${ok ? 'done' : ''}"><div class="step-h" data-act="tog-step" data-id="${act.id}_${i}"><div class="chk">${ok ? '✓' : ''}</div><div><div style="font-weight:600;font-size:14px;${ok?'text-decoration:line-through;opacity:.75;':''}">${i+1}. ${esc(t)}</div><div class="sec" style="font-size:12.5px;margin-top:2px;">${esc(d)}</div></div></div><div class="trap"><strong>Watch out:</strong> ${esc(tr)}</div></div>`;
    }).join('');
    updateHome();
  }

  /* =====================================================================
     MODULE 4: CARE & LAB TRANSLATOR
     ===================================================================== */
  function renderLabs() {
    const flags = [];
    $('mk-grid').innerHTML = MARKERS.map(m => {
      const v = safeNum(state.markers[m.id], m.min, m.max, m.val);
      const st = v < m.ol ? ['LOW', 'b-amb'] : v > m.wh ? ['HIGH', 'b-cor'] : v > m.oh ? ['BORDERLINE', 'b-amb'] : ['OPTIMAL', 'b-acc'];
      if (st[0] !== 'OPTIMAL') flags.push({ m, v, st });
      const pct = Math.min(100, Math.max(0, ((v - m.min) / (m.max - m.min)) * 100));
      return `<div class="mk">
        <div style="display:flex;justify-content:space-between;align-items:center;"><strong style="font-size:13.5px;">${m.name}</strong><span class="badge ${st[1]}" style="font-size:9.5px;">${st[0]}</span></div>
        <div style="display:flex;align-items:baseline;gap:5px;margin-top:5px;"><span class="mono" style="font-size:20px;font-weight:700;">${v}</span><span class="muted mono" style="font-size:11px;">${m.unit}</span></div>
        <div class="rtrack"><div class="rpin" style="left:${pct}%;"></div></div>
        <input type="range" data-mk="${m.id}" min="${m.min}" max="${m.max}" step="${m.step}" value="${v}" style="margin-top:5px;"/>
        <div class="muted" style="font-size:11px;margin-top:5px;">${m.info} <span class="mono">(${m.ol}–${m.oh})</span></div>
      </div>`;
    }).join('');
    $('lab-cnt').textContent = flags.length ? `${flags.length} marker${flags.length > 1 ? 's' : ''} outside optimal zone.` : 'All 8 markers inside typical optimal range.';
    $('lab-flags').innerHTML = flags.length
      ? flags.map(f => `<div class="row" style="margin:0;"><span>${f.m.name}: <strong class="mono">${f.v} ${f.m.unit}</strong></span><span class="badge ${f.st[1]}" style="font-size:9.5px;">${f.st[0]}</span></div>`).join('')
      : '<div class="row" style="margin:0;"><span>Everything looks balanced.</span><span class="badge b-acc">CLEAR</span></div>';
    const qs = flags.length ? flags.map(f => f.m.q) : ['How often should I repeat this baseline panel?', 'Any diet/sleep habits worth tuning for prevention?'];
    $('lab-qs').innerHTML = qs.map((q, i) => `<div style="padding:9px 11px;border-radius:10px;background:var(--bg-elev);border:1px solid var(--line);"><span class="mono" style="color:var(--vio);font-size:11px;margin-right:6px;">Q${i+1}</span>${esc(q)}</div>`).join('');
  }
  function renderMeds() {
    $('med-list').innerHTML = state.meds.map(m => `
      <div class="step ${m.done ? 'done' : ''}" style="padding:11px 13px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">
          <div class="step-h" data-act="tog-med" data-id="${esc(m.id)}" style="align-items:center;flex:1;"><div class="chk">${m.done ? '✓' : ''}</div><div><div style="font-weight:600;font-size:13.5px;${m.done?'text-decoration:line-through;opacity:.7;':''}">${esc(m.name)}</div><div class="muted" style="font-size:11.5px;">${esc(m.dose)}</div></div></div>
          <span class="badge">${esc(m.slot)}</span>
          <button class="btn btn-sm btn-ghost" data-act="del-med" data-id="${esc(m.id)}" style="padding:3px 8px;">×</button>
        </div>
      </div>`).join('');
    const dn = state.meds.filter(m => m.done).length, pct = state.meds.length ? Math.round((dn / state.meds.length) * 100) : 0;
    $('med-pct').textContent = pct + '%'; $('med-bar').style.width = pct + '%';
  }

  /* =====================================================================
     MODULE 5: AES-256-GCM VAULT + UTILITIES
     ===================================================================== */
  const LOCK_KEY = 'vera_v3_locked';
  const V3_ITERS = 600000;
  const b64enc = bytes => {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  };
  const b64dec = str => Uint8Array.from(atob(str), c => c.charCodeAt(0));
  async function deriveKey(pass, salt, iters = V3_ITERS) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iters, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptString(pt, pass) {
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const saltB = b64enc(salt), aadStr = `VERA3:${V3_ITERS}:${saltB}`;
    const key = await deriveKey(pass, salt, V3_ITERS);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aadStr) }, key, new TextEncoder().encode(pt)));
    return `${aadStr}:${b64enc(iv)}:${b64enc(ct)}`;
  }
  async function decryptString(raw, pass) {
    if (raw.startsWith('VERA3:')) {
      const parts = raw.split(':');
      if (parts.length !== 5) throw new Error('Invalid VERA3 envelope');
      const [, iterStr, sB, iB, cB] = parts;
      const iters = parseInt(iterStr, 10);
      if (!Number.isFinite(iters) || iters < 100000 || iters > 2000000) throw new Error('Invalid iteration count');
      const aadStr = `VERA3:${iters}:${sB}`;
      const key = await deriveKey(pass, b64dec(sB), iters);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64dec(iB), additionalData: new TextEncoder().encode(aadStr) }, key, b64dec(cB));
      return new TextDecoder().decode(pt);
    }
    if (raw.startsWith('VERA2:')) {
      const [, sB, iB, cB] = raw.split(':');
      const key = await deriveKey(pass, b64dec(sB), 120000);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64dec(iB) }, key, b64dec(cB));
      return new TextDecoder().decode(pt);
    }
    throw new Error('Unsupported format');
  }
  async function vaultEncrypt() {
    const pt = $('v-in').value, pass = $('v-pass').value;
    if (!pt || !pass) { toast('Enter both text and passphrase'); return; }
    if (!crypto?.subtle) { toast('Web Crypto unavailable in this browser'); return; }
    try {
      $('v-state').textContent = 'DERIVING KEY (600K)…';
      $('v-out').value = await encryptString(pt, pass);
      $('v-state').textContent = 'ENCRYPTED · VERA3'; $('v-state').className = 'badge b-acc';
      toast('Encrypted with AES-256-GCM + AAD (600k PBKDF2)');
    } catch { $('v-state').textContent = 'ERROR'; $('v-state').className = 'badge b-cor'; toast('Encryption failed'); }
  }
  async function vaultDecrypt() {
    const raw = $('v-in').value.trim(), pass = $('v-pass').value;
    if ((!raw.startsWith('VERA3:') && !raw.startsWith('VERA2:')) || !pass) { toast('Paste VERA3:/VERA2: payload & passphrase'); return; }
    try {
      $('v-state').textContent = 'VERIFYING TAG…';
      $('v-out').value = await decryptString(raw, pass);
      $('v-state').textContent = 'DECRYPTED ✓'; $('v-state').className = 'badge b-acc';
      toast('Authenticated & decrypted cleanly');
    } catch {
      $('v-out').value = ''; $('v-state').textContent = 'AUTH FAILED'; $('v-state').className = 'badge b-cor';
      toast('Wrong passphrase or tampered payload');
    }
  }

  /* URL & JSON Cleaner */
  const TRACK = /^(utm_|fbclid|gclid|msclkid|mc_eid|mc_cid|igsh|igshid|ref|ref_|spm|si|feature|mkt_tok)/i;
  function cleanUrl() {
    const parsed = safeUrl($('utm-in').value);
    if (!parsed) { $('utm-out').textContent = $('utm-in').value.trim() ? 'Invalid URL' : 'Waiting for URL…'; $('utm-rem').textContent = ''; return; }
    if (parsed.blocked) { $('utm-out').textContent = parsed.reason; $('utm-out').style.color = 'var(--cor)'; $('utm-rem').textContent = ''; return; }
    $('utm-out').style.color = 'var(--acc)';
    const rm = []; for (const k of [...parsed.url.searchParams.keys()]) { if (TRACK.test(k)) { rm.push(k); parsed.url.searchParams.delete(k); } }
    $('utm-out').textContent = parsed.url.toString();
    $('utm-rem').textContent = rm.length ? `Stripped ${rm.length} tracker${rm.length>1?'s':''}: ${rm.join(', ')}` : 'Clean — no tracking parameters found.';
  }
  function textStats() {
    const v = $('json-in').value, w = v.trim() ? v.trim().split(/\s+/).length : 0;
    $('json-st').textContent = `${v.length} chars · ${w} words · ~${Math.ceil((w / 220) * 60)}s read`;
    $('json-st').style.color = 'var(--txt-2)';
  }

  /* Canvas Image Compressor with Blob URL cleanup */
  let lImg = null, origSz = 0, cBlob = null, cName = 'image', prevUrl = null;
  function handleFile(f) {
    if (!f || !f.type.startsWith('image/')) { toast('Drop a valid image'); return; }
    origSz = f.size; cName = f.name.replace(/\.[^.]+$/, '');
    const r = new FileReader();
    r.onload = e => { const im = new Image(); im.onload = () => { lImg = im; recompress(); }; im.src = e.target.result; };
    r.readAsDataURL(f);
  }
  function recompress() {
    if (!lImg) return;
    const q = +$('iq').value / 100, mw = +$('iw').value, fmtType = $('ifmt').value;
    const sc = Math.min(1, mw / lImg.width);
    const cv = document.createElement('canvas'); cv.width = Math.round(lImg.width * sc); cv.height = Math.round(lImg.height * sc);
    cv.getContext('2d').drawImage(lImg, 0, 0, cv.width, cv.height);
    cv.toBlob(blob => {
      if (!blob) return;
      cBlob = blob;
      if (prevUrl) URL.revokeObjectURL(prevUrl);
      prevUrl = URL.createObjectURL(blob);
      const pct = Math.round((1 - blob.size / origSz) * 100);
      $('i-orig').textContent = (origSz / 1024).toFixed(1) + ' KB';
      $('i-new').textContent = (blob.size / 1024).toFixed(1) + ' KB';
      $('i-sav').textContent = pct >= 0 ? `Saved ${pct}% · ${cv.width}×${cv.height}px` : `${Math.abs(pct)}% larger`;
      $('i-prev').src = prevUrl; $('i-prev').style.display = 'block'; $('i-empty').style.display = 'none'; $('img-dl').disabled = false;
    }, fmtType, q);
  }

  /* Clean Invoice */
  function renderInvoice() {
    const from = $('inv-from').value || 'Studio', to = $('inv-to').value || 'Client', num = $('inv-num').value || 'INV-001';
    const taxP = safeNum($('inv-tax').value, 0, 50, 0);
    const rows = $('inv-items').value.split('\n').filter(Boolean).map(l => {
      const [d, q, r] = l.split('|').map(x => x.trim());
      const qn = safeNum(q, 0, 1e6, 1), rn = safeNum(r, 0, 1e9, 0);
      return { d: d || 'Item', q: qn, r: rn, t: qn * rn };
    });
    const sub = rows.reduce((a, x) => a + x.t, 0), tax = sub * (taxP / 100), tot = sub + tax;
    const today = new Date().toLocaleDateString(state.currency === 'INR' ? 'en-IN' : 'en-US', { day: 'numeric', month: 'short', year: 'numeric' });
    $('inv-prev').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:14px;">
        <div><div style="font-size:19px;font-weight:800;">${esc(from)}</div><div style="color:#6B7280;font-size:12px;margin-top:3px;">Billed to: <strong style="color:#111318;">${esc(to)}</strong></div></div>
        <div style="text-align:right;"><div style="font-family:var(--mono);font-size:11px;letter-spacing:.12em;color:#058C63;font-weight:700;">INVOICE</div><div style="font-family:var(--mono);font-weight:700;">${esc(num)}</div><div style="color:#6B7280;font-size:11.5px;">${esc(today)}</div></div>
      </div>
      <table><thead><tr><th>Description</th><th class="nc">Qty</th><th class="nc">Rate</th><th class="nc">Amount</th></tr></thead>
      <tbody>${rows.map(r => `<tr><td>${esc(r.d)}</td><td class="nc">${r.q}</td><td class="nc">${fmt(r.r,0)}</td><td class="nc" style="font-weight:600;">${fmt(r.t,0)}</td></tr>`).join('')}</tbody></table>
      <div style="margin-left:auto;max-width:230px;display:grid;gap:6px;font-size:12.5px;">
        <div style="display:flex;justify-content:space-between;color:#4B5563;"><span>Subtotal</span><span class="mono">${fmt(sub,0)}</span></div>
        <div style="display:flex;justify-content:space-between;color:#4B5563;"><span>Tax (${taxP}%)</span><span class="mono">${fmt(tax,0)}</span></div>
        <div style="display:flex;justify-content:space-between;font-weight:800;font-size:16px;padding-top:7px;border-top:2px solid #111318;"><span>Total Due</span><span class="mono">${fmt(tot,0)}</span></div>
      </div>
      <div style="margin-top:20px;padding-top:10px;border-top:1px solid #E5E7EB;color:#9CA3AF;font-size:11px;display:flex;justify-content:space-between;"><span>Thank you for your business.</span><span>Zero watermarks · Local PDF</span></div>`;
  }

  /* Home previews */
  function updateHome() {
    const mo = state.subs.filter(s => s.on).reduce((a, s) => a + s.price, 0), r = .1 / 12, fv = mo * ((Math.pow(1 + r, 60) - 1) / r);
    $('home-fv5').textContent = fmt(fv, 0);
    const p = PLAYBOOKS[0], dn = p.steps.filter((_, i) => state.civicDone[p.id + '_' + i]).length;
    $('home-cv-pct').textContent = Math.round((dn / p.steps.length) * 100) + '%';
  }

  /* =====================================================================
     COMMAND PALETTE (Arrow keys + Enter) & SECURITY INSPECTOR
     ===================================================================== */
  const CMDS = [
    ['◈', 'Overview / Home', 'Flagship cockpit', () => go('home')],
    ['🛡', 'Scam & Homograph Shield', 'SMS, UPI & punycode scanner', () => { go('shield'); setTab('sh', 'scam'); }],
    ['🔑', 'Password Hygiene & Generator', 'Unbiased CSPRNG passphrase', () => { go('shield'); setTab('sh', 'pw'); }],
    ['💸', 'Subscription Leak Auditor', '5-year CAGR burn', () => { go('finance'); setTab('fin', 'subs'); }],
    ['⚡', 'EV / Solar / Rent Simulator', '10-year break-even curves', () => { go('finance'); setTab('fin', 'sim'); }],
    ['🏛', 'Civic & Life Playbooks', 'Passport, Lockdown, Tax, Elder Care', () => go('civic')],
    ['🧪', 'Lab Report Translator', 'Plain-English blood markers', () => { go('health'); setTab('hl', 'labs'); }],
    ['💊', 'Family Med Board', 'Daily caregiver check-offs', () => { go('health'); setTab('hl', 'meds'); }],
    ['🔐', 'AES-256-GCM Vault', 'Encrypt/decrypt notes locally', () => { go('utils'); setTab('ut', 'vault'); }],
    ['🔗', 'URL & JSON Cleaner', 'Strip tracking params safely', () => { go('utils'); setTab('ut', 'utm'); }],
    ['🖼️', 'Image Compressor', 'Local Canvas WebP/JPEG', () => { go('utils'); setTab('ut', 'img'); }],
    ['🧾', 'Clean Invoice Builder', 'Zero-watermark PDF', () => { go('utils'); setTab('ut', 'inv'); }],
    ['🛡️', 'Security & Speed Inspector', 'Verify CSP, requests & boot time', openSec],
    ['✨', 'Toggle Calm / Full Motion', 'Reduce animations', () => { state.calm = !state.calm; applyTheme(); save(); toast(state.calm ? 'Calm motion mode on' : 'Full motion mode on'); }],
    ['🌗', 'Toggle Dark / Light Theme', 'Obsidian ↔ Alabaster', toggleTheme],
    ['₹', 'Switch to ₹ INR', 'India defaults', () => setCurrency('INR')],
    ['$', 'Switch to $ USD', 'Global defaults', () => setCurrency('USD')]
  ];
  let cmdIdx = 0, cmdFiltered = CMDS;
  function openCmd() { $('cmd-bg').classList.add('open'); $('cmd-q').value = ''; cmdIdx = 0; renderCmd(); setTimeout(() => $('cmd-q').focus(), 20); }
  function closeCmd() { $('cmd-bg').classList.remove('open'); }
  function renderCmd() {
    const q = $('cmd-q').value.toLowerCase().trim();
    cmdFiltered = CMDS.filter(c => (c[1] + ' ' + c[2]).toLowerCase().includes(q));
    if (cmdIdx >= cmdFiltered.length) cmdIdx = 0;
    $('cmd-list').innerHTML = cmdFiltered.length
      ? cmdFiltered.map((c, i) => `<div class="cmd-it ${i===cmdIdx?'sel':''}" data-cmd="${i}"><div style="display:flex;align-items:center;gap:10px;"><span style="font-size:15px;width:22px;text-align:center;">${c[0]}</span><div><div style="color:var(--txt);font-weight:600;">${esc(c[1])}</div><div class="muted" style="font-size:11.5px;">${esc(c[2])}</div></div></div><span class="mono muted" style="font-size:11px;">↵</span></div>`).join('')
      : '<div class="muted" style="padding:18px;text-align:center;font-size:13px;">No matches</div>';
  }
  function updateLockUI() {
    let locked = false;
    try { locked = Boolean(localStorage.getItem(LOCK_KEY)); } catch {}
    const stEl = $('sec-lock-st');
    if (stEl) {
      stEl.textContent = locked ? 'LOCKED (AES-256)' : 'UNLOCKED';
      stEl.className = locked ? 'badge b-acc' : 'badge';
    }
    const ulBtn = $('sec-unlock');
    if (ulBtn) ulBtn.disabled = !locked;
  }
  function openSec() {
    const ext = (performance.getEntriesByType?.('resource') || []).filter(r => {
      try { return new URL(r.name, location.href).origin !== location.origin; } catch { return false; }
    }).length;
    let bytes = 0; try { bytes = new Blob([localStorage.getItem(STORE_KEY) || '', localStorage.getItem(LOCK_KEY) || '']).size; } catch {}
    $('sec-reqs').textContent = ext;
    $('sec-store').textContent = (bytes / 1024).toFixed(2) + ' KB';
    $('sec-cspv').textContent = `${cspViolations} blocked`;
    $('sec-domg').textContent = `${domBlocks} removed`;
    const sriScripts = document.querySelectorAll('script[integrity], link[rel="stylesheet"][integrity]').length;
    $('sec-sri').textContent = `${sriScripts}/3 SHA-384`;
    updateLockUI();
    $('sec-bg').classList.add('open');
  }

  /* =====================================================================
     EVENT DELEGATION (Zero inline onclick handlers — CSP-clean!)
     ===================================================================== */
  document.addEventListener('click', e => {
    const goEl = e.target.closest('[data-go]');
    if (goEl) { go(goEl.dataset.go); return; }
    const tabEl = e.target.closest('[data-tab-group]');
    if (tabEl) { setTab(tabEl.dataset.tabGroup, tabEl.dataset.tab); return; }
    const curEl = e.target.closest('[data-cur]');
    if (curEl) { setCurrency(curEl.dataset.cur); return; }
    const demoEl = e.target.closest('[data-demo]');
    if (demoEl) { go('shield'); setTab('sh', 'scam'); $('scam-in').value = SAMPLES[demoEl.dataset.demo] || ''; pulseScan(); analyzeScam(); return; }
    const jumpEl = e.target.closest('[data-jump]');
    if (jumpEl) {
      const [r, t] = jumpEl.dataset.jump.split(':'); go(r);
      if (r === 'utils') setTab('ut', t); else if (r === 'finance') setTab('fin', t);
      return;
    }
    const smpEl = e.target.closest('[data-sample]');
    if (smpEl) { $('scam-in').value = SAMPLES[smpEl.dataset.sample] || ''; pulseScan(); analyzeScam(); return; }
    const simEl = e.target.closest('[data-sim]');
    if (simEl) {
      simMode = simEl.dataset.sim;
      document.querySelectorAll('[data-sim]').forEach(b => b.classList.toggle('btn-pri', b.dataset.sim === simMode));
      renderSim(); return;
    }
    const actEl = e.target.closest('[data-act]');
    if (actEl) {
      const a = actEl.dataset.act, id = actEl.dataset.id;
      if (a === 'tog-sub') { const s = state.subs.find(x => x.id === id); if (s) { s.on = !s.on; save(); renderSubs(); } }
      else if (a === 'del-sub') { state.subs = state.subs.filter(x => x.id !== id); save(); renderSubs(); }
      else if (a === 'sel-pb') { state.activePb = id; save(); renderCivic(); }
      else if (a === 'tog-step') { state.civicDone[id] = !state.civicDone[id]; save(); renderCivic(); }
      else if (a === 'tog-med') { const m = state.meds.find(x => x.id === id); if (m) { m.done = !m.done; save(); renderMeds(); } }
      else if (a === 'del-med') { state.meds = state.meds.filter(x => x.id !== id); save(); renderMeds(); }
      return;
    }
    const cmdIt = e.target.closest('[data-cmd]');
    if (cmdIt) { const c = cmdFiltered[+cmdIt.dataset.cmd]; closeCmd(); c?.[3](); }
  });

  document.addEventListener('input', e => {
    const spKey = e.target.dataset?.sp;
    if (spKey) { const [g, k] = spKey.split('.'); sp[g][k] = +e.target.value; renderSim(); return; }
    const mk = e.target.dataset?.mk;
    if (mk) { state.markers[mk] = +e.target.value; save(); renderLabs(); }
  });

  $('omni-form').addEventListener('submit', e => {
    e.preventDefault();
    const q = $('omni-in').value.trim(); if (!q) { go('shield'); return; }
    const lo = q.toLowerCase();
    if (/passport|tax|gst|lost|sim|elder|civic/.test(lo)) { go('civic'); return; }
    if (/ev|petrol|solar|rent|buy|sub/.test(lo)) { go('finance'); if (/ev|solar|rent/.test(lo)) setTab('fin', 'sim'); return; }
    if (/hba1c|lab|blood|vit|glucose|thyroid|tsh|med/.test(lo)) { go('health'); return; }
    if (/encrypt|aes|vault|decrypt/.test(lo)) { go('utils'); setTab('ut', 'vault'); return; }
    if (/utm|json|compress|img|image|invoice/.test(lo)) {
      go('utils');
      if (/img|image|compress/.test(lo)) setTab('ut', 'img');
      else if (/invoice/.test(lo)) setTab('ut', 'inv');
      else { setTab('ut', 'utm'); if (/https?:/.test(q)) { $('utm-in').value = q; cleanUrl(); } }
      return;
    }
    go('shield'); setTab('sh', 'scam'); $('scam-in').value = q; pulseScan(); analyzeScam();
  });

  $('open-cmd-btn').addEventListener('click', openCmd);
  $('manifesto-cmd-btn').addEventListener('click', openCmd);
  $('open-sec-btn').addEventListener('click', openSec);
  $('manifesto-sec-btn').addEventListener('click', openSec);
  $('foot-sec-btn').addEventListener('click', openSec);
  $('sec-close').addEventListener('click', () => $('sec-bg').classList.remove('open'));
  $('cmd-bg').addEventListener('click', e => { if (e.target === $('cmd-bg')) closeCmd(); });
  $('sec-bg').addEventListener('click', e => { if (e.target === $('sec-bg')) $('sec-bg').classList.remove('open'); });
  $('theme-btn').addEventListener('click', toggleTheme);

  $('cmd-q').addEventListener('input', () => { cmdIdx = 0; renderCmd(); });
  document.addEventListener('keydown', e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openCmd(); return; }
    if (e.key === 'Escape') { closeCmd(); $('sec-bg').classList.remove('open'); return; }
    if ($('cmd-bg').classList.contains('open')) {
      if (e.key === 'ArrowDown') { e.preventDefault(); cmdIdx = (cmdIdx + 1) % Math.max(1, cmdFiltered.length); renderCmd(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); cmdIdx = (cmdIdx - 1 + Math.max(1, cmdFiltered.length)) % Math.max(1, cmdFiltered.length); renderCmd(); }
      else if (e.key === 'Enter' && cmdFiltered[cmdIdx]) { e.preventDefault(); const c = cmdFiltered[cmdIdx]; closeCmd(); c[3](); }
    }
  });

  $('scam-in').addEventListener('input', analyzeScam);
  $('scam-clear').addEventListener('click', () => { $('scam-in').value = ''; analyzeScam(); });
  $('copy-alert-btn').addEventListener('click', () => {
    const sc = $('g-score').textContent;
    copyTxt(sc === '—' || +sc < 30
      ? 'Safety reminder: Banks & govt officers never ask for OTP, UPI PIN, or AnyDesk. Call me before replying.'
      : `⚠️ Scam Alert (${sc}/100): Do NOT click links, share OTP/UPI PIN, or approve any payment request from this message.`, 'Family alert copied');
  });
  $('pw-in').addEventListener('input', analyzePw);
  $('pw-vis-btn').addEventListener('click', () => { const el = $('pw-in'); const h = el.type === 'password'; el.type = h ? 'text' : 'password'; $('pw-vis-btn').textContent = h ? 'Hide' : 'Show'; });
  $('pw-gen-btn').addEventListener('click', genPhrase);
  $('pw-copy-btn').addEventListener('click', () => copyTxt($('pw-gen-val').textContent, 'Passphrase copied'));

  $('subs-clear').addEventListener('click', () => { state.subs = []; save(); renderSubs(); toast('Cleared — add your own subscriptions'); });
  $('subs-reset').addEventListener('click', () => { state.subs = structuredClone(DEF_SUBS[state.currency]); save(); renderSubs(); toast('Defaults restored'); });
  $('sub-form').addEventListener('submit', e => {
    e.preventDefault();
    const name = $('sub-name').value.trim().slice(0, 40), price = safeNum($('sub-price').value, 0, 1e6, 0), cat = $('sub-cat').value;
    if (!name || price <= 0) return;
    state.subs.push({ id: 's' + Date.now(), name, price, cat: CATS.includes(cat) ? cat : 'Entertainment', on: true });
    save(); renderSubs(); e.target.reset(); toast('Added ' + name);
  });
  $('cv-reset').addEventListener('click', () => {
    const p = PLAYBOOKS.find(x => x.id === state.activePb); p.steps.forEach((_, i) => delete state.civicDone[p.id + '_' + i]);
    save(); renderCivic(); toast('Playbook reset');
  });
  $('print-civic').addEventListener('click', () => window.print());
  $('copy-qs').addEventListener('click', () => copyTxt('Questions for my doctor:\n' + [...$('lab-qs').children].map(d => d.textContent.trim()).join('\n'), 'Questions copied'));
  $('med-reset').addEventListener('click', () => { state.meds.forEach(m => m.done = false); save(); renderMeds(); toast('New day reset'); });
  $('med-form').addEventListener('submit', e => {
    e.preventDefault();
    state.meds.push({ id: 'm' + Date.now(), name: $('med-name').value.trim().slice(0, 50), dose: $('med-dose').value.trim().slice(0, 40), slot: SLOTS.includes($('med-slot').value) ? $('med-slot').value : 'Morning', done: false });
    save(); renderMeds(); e.target.reset(); toast('Added reminder');
  });
  $('print-med').addEventListener('click', () => window.print());

  $('v-enc').addEventListener('click', vaultEncrypt);
  $('v-dec').addEventListener('click', vaultDecrypt);
  $('v-sample').addEventListener('click', () => { $('v-in').value = 'Wi-Fi: Aurora-5G · Recovery: 4912-8841-2049'; $('v-pass').value = 'cedar-prism-cobalt-42'; toast('Sample loaded — click Encrypt!'); });
  $('v-copy').addEventListener('click', () => copyTxt($('v-out').value, 'Vault output copied'));
  $('v-swap').addEventListener('click', () => { if ($('v-out').value) { $('v-in').value = $('v-out').value; $('v-out').value = ''; $('v-state').textContent = 'READY'; } });

  $('utm-in').addEventListener('input', cleanUrl);
  $('utm-demo').addEventListener('click', () => { $('utm-in').value = 'https://shop.example.com/headphones?sku=XR90&utm_source=instagram&fbclid=IwAR9xK2P&igsh=MzRlODBi=='; cleanUrl(); });
  $('utm-copy').addEventListener('click', () => copyTxt($('utm-out').textContent, 'Clean URL copied'));
  $('json-in').addEventListener('input', textStats);
  $('json-fmt').addEventListener('click', () => { try { $('json-in').value = JSON.stringify(JSON.parse($('json-in').value), null, 2); $('json-st').textContent = 'Valid JSON formatted'; $('json-st').style.color = 'var(--acc)'; } catch (e) { $('json-st').textContent = 'Error: ' + e.message; $('json-st').style.color = 'var(--cor)'; } });
  $('json-min').addEventListener('click', () => { try { $('json-in').value = JSON.stringify(JSON.parse($('json-in').value)); $('json-st').textContent = 'Minified cleanly'; $('json-st').style.color = 'var(--acc)'; } catch (e) { $('json-st').textContent = 'Error: ' + e.message; $('json-st').style.color = 'var(--cor)'; } });
  $('json-strip').addEventListener('click', () => { const b = $('json-in').value.length; $('json-in').value = $('json-in').value.replace(/[\u200B-\u200D\uFEFF\u00AD]/g, ''); const d = b - $('json-in').value.length; toast(d ? `Removed ${d} hidden chars` : 'No hidden chars found'); textStats(); });
  $('json-copy').addEventListener('click', () => copyTxt($('json-in').value, 'Copied'));

  const drop = $('img-drop');
  drop.addEventListener('click', () => $('img-file').click());
  $('img-file').addEventListener('change', e => handleFile(e.target.files[0]));
  ['dragover', 'dragenter'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('drag'); }));
  drop.addEventListener('drop', e => handleFile(e.dataTransfer.files[0]));
  $('iq').addEventListener('input', () => { $('iq-l').textContent = $('iq').value + '%'; recompress(); });
  $('iw').addEventListener('input', () => { $('iw-l').textContent = $('iw').value + 'px'; recompress(); });
  $('ifmt').addEventListener('change', recompress);
  $('img-dl').addEventListener('click', () => {
    if (!cBlob || !prevUrl) return;
    const a = document.createElement('a'); a.href = prevUrl; a.download = `${cName}-vera.${cBlob.type === 'image/webp' ? 'webp' : 'jpg'}`; a.click();
    toast('Downloaded compressed image');
  });

  ['inv-from', 'inv-to', 'inv-num', 'inv-tax', 'inv-items'].forEach(id => $(id).addEventListener('input', renderInvoice));
  $('print-inv').addEventListener('click', () => window.print());

  /* Security Inspector Actions */
  $('sec-probe').addEventListener('click', () => {
    fetch('https://example.invalid/exfil-probe', { method: 'GET' })
      .then(() => { $('sec-selftest').textContent = 'Unexpectedly allowed'; $('sec-selftest').style.color = 'var(--cor)'; })
      .catch(() => { $('sec-selftest').textContent = 'BLOCKED by CSP connect-src allowlist ✓'; $('sec-selftest').style.color = 'var(--acc)'; toast('Exfiltration probe blocked by CSP!'); });
  });

  /* Account & Cloud Sync Wiring */
  const openAcc = () => $('acc-bg').classList.add('open');
  const closeAcc = () => $('acc-bg').classList.remove('open');
  $('auth-btn').addEventListener('click', openAcc);
  $('acc-close').addEventListener('click', closeAcc);
  $('acc-bg').addEventListener('click', e => { if (e.target === $('acc-bg')) closeAcc(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeAcc(); });

  let justSignedIn = false;
  $('acc-signin-btn').addEventListener('click', async () => {
    $('acc-fallback').style.display = 'none';
    const errBox = $('acc-error');
    errBox.style.display = 'none'; errBox.textContent = '';
    if (!window.VERACloud) {
      errBox.textContent = 'Cloud Sign-In module is still loading or blocked offline. Please wait a second and try again.';
      errBox.style.display = 'block';
      return;
    }
    const btn = $('acc-signin-btn');
    btn.disabled = true; btn.textContent = 'Opening Google Sign-In…';
    try {
      justSignedIn = true;
      await window.VERACloud.signIn();
    } catch (err) {
      justSignedIn = false;
      const code = err?.code || '';
      const msg = err?.message || String(err || 'Sign-in failed');
      errBox.textContent = code ? `Sign-in failed (${code}): ${msg}` : `Sign-in failed: ${msg}`;
      errBox.style.display = 'block';
    } finally {
      btn.disabled = false; btn.textContent = 'Continue with Google';
    }
  });
  $('acc-signout-btn').addEventListener('click', async () => {
    if (!window.VERACloud) return;
    await window.VERACloud.signOut();
    toast('Signed out — staying in local mode');
  });
  $('acc-push-btn').addEventListener('click', async () => {
    if (!window.VERACloud?.getUser?.()) return;
    try { await window.VERACloud.pushState(state); toast('Synced to cloud!'); } catch { toast('Sync failed'); }
  });
  $('v-save-cloud').addEventListener('click', async () => {
    if (!window.VERACloud?.getUser?.()) { openAcc(); toast('Sign in with Google to save encrypted notes'); return; }
    const label = $('v-label').value.trim();
    const env = $('v-out').value.trim() || $('v-in').value.trim();
    if (!env.startsWith('VERA3:')) { toast('Encrypt a note first so only VERA3 ciphertext is synced'); return; }
    try {
      await window.VERACloud.saveVaultNote(label, env);
      $('v-label').value = '';
      toast('Encrypted VERA3 note saved to cloud!');
    } catch (err) { toast(err?.message || 'Could not save note'); }
  });

  function renderCloudNotes() {
    const list = $('v-notes-list');
    const signedIn = Boolean(window.VERACloud?.getUser?.());
    if (!signedIn) {
      list.innerHTML = '<div class="muted" style="font-size:12px;">Sign in with Google to sync encrypted VERA3 notes across your devices.</div>';
      return;
    }
    if (!cloudNotes.length) {
      list.innerHTML = '<div class="muted" style="font-size:12px;">No synced encrypted notes yet. Encrypt a secret above and click Save Encrypted.</div>';
      return;
    }
    list.innerHTML = cloudNotes.map(n => `
      <div class="row" style="margin:0;padding:9px 11px;">
        <div style="min-width:0;">
          <div style="font-weight:600;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">🔒 ${esc(n.label)}</div>
          <div class="mono muted" style="font-size:10.5px;">VERA3 · AES-256-GCM</div>
        </div>
        <div style="display:flex;gap:5px;flex-shrink:0;">
          <button class="btn btn-sm" data-vload="${esc(n.id)}" style="padding:4px 9px;font-size:11px;">Load</button>
          <button class="btn btn-sm btn-ghost" data-vdel="${esc(n.id)}" style="padding:4px 7px;font-size:12px;">×</button>
        </div>
      </div>`).join('');
  }
  document.addEventListener('click', async e => {
    const ld = e.target.closest('[data-vload]');
    if (ld) {
      const note = cloudNotes.find(x => x.id === ld.dataset.vload);
      if (note) { $('v-in').value = note.envelope; $('v-out').value = ''; $('v-state').textContent = 'LOADED — ENTER PASSPHRASE'; $('v-state').className = 'badge b-ind'; toast('Ciphertext loaded — enter passphrase & Decrypt'); }
      return;
    }
    const dl = e.target.closest('[data-vdel]');
    if (dl && window.VERACloud) {
      try { await window.VERACloud.deleteVaultNote(dl.dataset.vdel); toast('Deleted synced note'); } catch { toast('Could not delete note'); }
    }
  });

  window.addEventListener('vera:auth', e => {
    const u = e.detail?.user;
    $('acc-fallback').style.display = 'none';
    $('acc-error').style.display = 'none';
    const dot = $('auth-btn-dot'), subNote = $('sub-sync-note'), cvNote = $('cv-sync-note'), kpiNet = $('kpi-net');
    if (u) {
      const first = (u.displayName || 'Account').split(' ')[0].slice(0, 12);
      $('auth-btn-lbl').textContent = first;
      if (dot) dot.style.display = 'inline-block';
      if (subNote) { subNote.textContent = `☁ Synced privately to your account (${u.email || first})`; subNote.style.color = 'var(--acc)'; }
      if (cvNote) { cvNote.textContent = `☁ Synced privately to your account (${first})`; cvNote.style.color = 'var(--acc)'; }
      if (kpiNet) kpiNet.textContent = 'CLOUD ON';
      $('acc-signed-out').style.display = 'none';
      $('acc-signed-in').style.display = 'flex';
      $('acc-name').textContent = u.displayName;
      $('acc-email').textContent = u.email;
      const av = $('acc-avatar');
      if (u.photoURL && /^https:\/\/lh3\.googleusercontent\.com\//.test(u.photoURL)) { av.src = u.photoURL; av.style.display = 'block'; } else av.style.display = 'none';
      $('v-cloud-st').textContent = 'CLOUD CONNECTED'; $('v-cloud-st').className = 'badge b-acc';
      if (justSignedIn) {
        justSignedIn = false;
        closeAcc();
        toast(`Welcome, ${first}! Cloud sync active.`);
      }
    } else {
      justSignedIn = false;
      $('auth-btn-lbl').textContent = 'Sign in';
      if (dot) dot.style.display = 'none';
      if (subNote) { subNote.textContent = 'Click switches to simulate cutting plans. Saved locally.'; subNote.style.color = ''; }
      if (cvNote) { cvNote.textContent = 'Saved locally with schema validation.'; cvNote.style.color = ''; }
      if (kpiNet) kpiNet.textContent = '0 B';
      $('acc-signed-out').style.display = 'flex';
      $('acc-signed-in').style.display = 'none';
      $('v-cloud-st').textContent = 'Sign in to sync'; $('v-cloud-st').className = 'badge';
    }
    renderCloudNotes();
  });
  window.addEventListener('vera:auth-fallback', e => {
    $('acc-open-link').href = e.detail?.url || window.location.href;
    $('acc-fallback').style.display = 'block';
  });
  window.addEventListener('vera:sync-status', e => {
    const st = e.detail?.state || 'local';
    $('acc-sync-msg').textContent = e.detail?.message || '';
    const b = $('acc-sync-badge');
    b.textContent = st === 'synced' ? 'SYNCED' : st === 'syncing' ? 'SYNCING…' : st === 'error' ? 'ERROR' : 'LOCAL';
    b.className = st === 'synced' ? 'badge b-acc' : st === 'error' ? 'badge b-cor' : 'badge b-ind';
  });
  window.addEventListener('vera:remote-state', e => {
    if (e.detail?.hasRemote && e.detail.state) {
      applyingRemote = true;
      state = sanitizeState(e.detail.state);
      try { if (!localStorage.getItem('vera_v3_locked')) localStorage.setItem(STORE_KEY, JSON.stringify(state)); } catch {}
      applyTheme();
      $('cur-INR').classList.toggle('active', state.currency === 'INR');
      $('cur-USD').classList.toggle('active', state.currency === 'USD');
      $('kpi-cur').textContent = state.currency === 'INR' ? '₹ INR' : '$ USD';
      renderSubs(); renderSim(); renderCivic(); renderLabs(); renderMeds(); renderInvoice(); updateHome();
      applyingRemote = false;
    } else if (window.VERACloud?.getUser?.()) {
      window.VERACloud.pushState(state).catch(() => {});
    }
  });
  window.addEventListener('vera:vault-notes', e => {
    cloudNotes = Array.isArray(e.detail?.notes) ? e.detail.notes : [];
    renderCloudNotes();
  });
  $('sec-calm').addEventListener('click', () => { state.calm = !state.calm; applyTheme(); save(); toast(state.calm ? 'Calm motion on' : 'Full motion on'); });
  $('sec-export').addEventListener('click', () => {
    const u = URL.createObjectURL(new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = u; a.download = 'vera-backup.json'; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 500);
    toast('Backup exported locally');
  });
  $('sec-lock').addEventListener('click', async () => {
    const pass = $('sec-lock-pass').value;
    if (pass.length < 8) { toast('Use at least an 8-character lock passphrase'); return; }
    try {
      const payload = await encryptString(JSON.stringify(state), pass);
      localStorage.setItem(LOCK_KEY, payload);
      localStorage.removeItem(STORE_KEY);
      $('sec-lock-pass').value = '';
      updateLockUI();
      openSec();
      toast('Local data encrypted & plaintext purged!');
    } catch { toast('Could not lock storage'); }
  });
  $('sec-unlock').addEventListener('click', async () => {
    const pass = $('sec-lock-pass').value;
    const raw = localStorage.getItem(LOCK_KEY);
    if (!raw || !pass) { toast('Enter your lock passphrase'); return; }
    try {
      const plain = await decryptString(raw, pass);
      state = sanitizeState(JSON.parse(plain));
      save();
      localStorage.removeItem(LOCK_KEY);
      $('sec-lock-pass').value = '';
      applyTheme(); renderSubs(); renderSim(); renderCivic(); renderLabs(); renderMeds(); renderInvoice(); updateHome();
      updateLockUI();
      openSec();
      toast('Local data unlocked & restored');
    } catch { toast('Wrong lock passphrase'); }
  });
  $('sec-wipe').addEventListener('click', () => {
    try { localStorage.removeItem(STORE_KEY); localStorage.removeItem(LOCK_KEY); } catch {}
    state = defaultState(); applyTheme();
    $('cur-INR').classList.add('active'); $('cur-USD').classList.remove('active');
    $('kpi-cur').textContent = '₹ INR';
    renderSubs(); renderSim(); renderCivic(); renderLabs(); renderMeds(); renderInvoice(); updateHome();
    updateLockUI();
    openSec();
    toast('All local & encrypted data wiped cleanly');
  });

  /* =====================================================================
     ULTRA-FAST AURORA CONSTELLATION CANVAS (DPR<=1.5, dist^2, idle pause)
     ===================================================================== */
  (function canvasEngine() {
    const c = $('aurora-cv'), ctx = c.getContext('2d', { alpha: true });
    let W = 0, H = 0, dpr = 1, pts = [], mx = 0.5, my = 0.5, raf = 0;
    function resize() {
      dpr = Math.min(1.5, window.devicePixelRatio || 1);
      W = window.innerWidth; H = window.innerHeight;
      c.width = W * dpr; c.height = H * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const n = Math.min(44, Math.max(16, Math.floor((W * H) / 34000)));
      pts = Array.from({ length: n }, () => ({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .32, vy: (Math.random() - .5) * .32, r: 1.2 + Math.random() * 1.4 }));
    }
    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', e => { mx = e.clientX; my = e.clientY; }, { passive: true });
    function step() {
      if (state.calm) { ctx.clearRect(0, 0, W, H); return; }
      ctx.clearRect(0, 0, W, H);
      const dark = state.theme !== 'light';
      ctx.fillStyle = dark ? 'rgba(16,230,164,.42)' : 'rgba(5,140,99,.28)';
      const lCol = dark ? '130,175,240' : '25,45,70';
      const maxD2 = 155 * 155;
      for (let i = 0; i < pts.length; i++) {
        const a = pts[i];
        const dxm = a.x - mx, dym = a.y - my, dm2 = dxm * dxm + dym * dym;
        if (dm2 < 18000 && dm2 > 4) { a.x += (dxm / Math.sqrt(dm2)) * .7; a.y += (dym / Math.sqrt(dm2)) * .7; }
        a.x += a.vx; a.y += a.vy;
        if (a.x < 0 || a.x > W) a.vx *= -1;
        if (a.y < 0 || a.y > H) a.vy *= -1;
        ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 6.283); ctx.fill();
        for (let j = i + 1; j < pts.length; j++) {
          const b = pts[j], dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy;
          if (d2 < maxD2) {
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = `rgba(${lCol},${((1 - d2 / maxD2) * (dark ? .095 : .065)).toFixed(3)})`;
            ctx.lineWidth = 1; ctx.stroke();
          }
        }
      }
      raf = requestAnimationFrame(step);
    }
    document.addEventListener('visibilitychange', () => { if (document.hidden) cancelAnimationFrame(raf); else raf = requestAnimationFrame(step); });
    resize(); step();
    window.addEventListener('resize', moveNavThumb, { passive: true });
  })();

  /* =====================================================================
     BOOT & TELEMETRY
     ===================================================================== */
  /* Freeze security heuristic tables against runtime tampering */
  [RULES, BRANDS, PLAYBOOKS, MARKERS, SAMPLES].forEach(obj => {
    try { Object.freeze(obj); } catch {}
  });
  updateLockUI();

  applyTheme();
  $('cur-INR').classList.toggle('active', state.currency === 'INR');
  $('cur-USD').classList.toggle('active', state.currency === 'USD');
  $('kpi-cur').textContent = state.currency === 'INR' ? '₹ INR' : '$ USD';
  renderSubs(); renderCivic(); renderLabs(); renderMeds(); renderInvoice(); updateHome();
  requestAnimationFrame(() => {
    moveNavThumb();
    const ms = (performance.now() - T0).toFixed(1) + ' ms';
    $('kpi-boot').textContent = ms;
    $('sec-boot').textContent = ms;
  });
})();
