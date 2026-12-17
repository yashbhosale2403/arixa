/* ARIXA Live Lab: polls /api/live/updates/ and draws servers, lanes, the attack path and alerts. */
(function () {
  "use strict";
  const POLL_MS = 2000;
  const MAX_EVENTS = 6000;
  // Lanes follow the network and the usual attack path: the DMZ first, then the internal LAN.
  const HOST_ORDER = ["web01", "bastion", "app01", "dc01", "db01", "files01", "ws01"];
  // Every machine in the lab, always listed (also while the lab is stopped). Click a card for this.
  const MACHINES = [
    { name: "web01", kind: "server", icon: "&#127760;", role: "Public web server",
      what: "Hosts the company website. It is the only machine the internet can see, so most attacks start here.",
      net: "DMZ (faces the internet) · 203.0.113.10, inside 10.20.0.10", tz: "London time (Europe/London)",
      logs: "access.log (every web request), auth.log (logins), syslog (programs it runs)",
      attacks: "Web scan, SQL injection, path traversal, command injection, XSS, web shell, zero-day, AI log poisoning; first step of lateral movement",
      watch: "Many not-found pages (scanning), attack payloads in URLs, the web server starting a shell, new outbound calls, notes aimed at an AI hidden in web requests" },
    { name: "bastion", kind: "server", icon: "&#128682;", role: "Jump host (the front door for admins)",
      what: "Admins log in here first, then hop to internal machines. If an attacker gets in here, the whole LAN is in reach.",
      net: "DMZ · 203.0.113.11, inside 10.20.0.11", tz: "India time (Asia/Kolkata)",
      logs: "auth.log (SSH logins, sudo)",
      attacks: "SSH brute force, brute force + break-in, password spray, privilege escalation; the pivot for lateral movement and data theft",
      watch: "Floods of failed logins, a success after many failures, sudo to read /etc/shadow, new SSH keys, SUID backdoors" },
    { name: "app01", kind: "server", icon: "&#9881;&#65039;", role: "Internal application server",
      what: "Runs the company's internal app and talks to the database. Only reachable from inside.",
      net: "Internal LAN · 10.20.0.13", tz: "London time (Europe/London)",
      logs: "access.log, auth.log, syslog",
      attacks: "Lateral movement (attacker hops here from the bastion)",
      watch: "Logins coming from the bastion right after it was broken into" },
    { name: "dc01", kind: "server", icon: "&#128273;", role: "Domain controller (holds admin accounts)",
      what: "Keeps the privileged accounts. Reaching it is a big win for an attacker.",
      net: "Internal LAN · 10.20.0.14", tz: "London time (Europe/London)",
      logs: "auth.log",
      attacks: "Lateral movement",
      watch: "Admin logins from unusual machines, password-file reads, new SSH keys" },
    { name: "db01", kind: "server", icon: "&#128452;&#65039;", role: "Database server",
      what: "Stores the company data. Its clock runs 3 minutes slow on purpose, to show ARIXA's clock check.",
      net: "Internal LAN · 10.20.0.12", tz: "New York time (America/New_York), clock 3 min slow",
      logs: "auth.log (also has the clock-sync lines ARIXA uses to measure the 3 min)",
      attacks: "Data theft (database dump)",
      watch: "Database dumps with sudo, logins right after another server was broken into; its times are fixed by +180 s" },
    { name: "files01", kind: "server", icon: "&#128193;", role: "File server",
      what: "Shared company files. The main target when an attacker wants to steal data.",
      net: "Internal LAN · 10.20.0.15", tz: "Berlin time (Europe/Berlin)",
      logs: "auth.log",
      attacks: "Lateral movement, data theft (files packed up to steal)",
      watch: "Archives of many files being created, logins hopping in from the bastion" },
    { name: "ws01", kind: "server", icon: "&#128187;", role: "Employee workstation",
      what: "An ordinary staff PC on the office network. Shows normal day-to-day activity.",
      net: "Internal LAN · 10.20.0.21", tz: "London time (Europe/London)",
      logs: "auth.log",
      attacks: "Usually none (normal activity, useful as a baseline)",
      watch: "Anything unusual compared with normal office use" },
    { name: "attacker", kind: "tool", icon: "&#128128;", role: "The attacker (outside the company)",
      what: "Runs the attacks you pick below. It sits on the internet side and can only reach web01 and the bastion directly.",
      net: "Internet · 203.0.113.66 (also borrows 203.0.113.100-199 so attacks come from many addresses)", tz: "-",
      logs: "None. ARIXA only sees what the attacker does in the other machines' logs, like in a real incident",
      attacks: "Starts every attack in \"Run an attack\"",
      watch: "Its addresses show up as the attacker IPs on the dashboard" },
    { name: "normal-traffic", kind: "tool", icon: "&#128101;", role: "Office user (normal traffic)",
      what: "Behaves like real staff: browses the website and logs in as admin now and then, so the attack has normal noise around it.",
      net: "Internal LAN · 10.20.0.20 (\"office\")", tz: "-",
      logs: "None of its own; its visits appear in the servers' logs",
      attacks: "None. It is the innocent background",
      watch: "Should NOT raise alerts. If it does, that is a false alarm" },
  ];
  let openMachine = "";
  const SEV_RANK = { CRITICAL: 0, HIGH: 1, WARN: 2, INFO: 3 };
  const SEV_COLOR = { CRITICAL: "#EF4444", HIGH: "#F97316", WARN: "#EAB308", INFO: "#64748B" };

  const state = { events: [], byId: new Map(), maxId: 0, flagged: new Set(), alerts: [], seenAlerts: null,
                  mode: "utc", data: null, points: [] };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c]));

  // ---------------------------------------------------------------- data
  // First load (and after a reset or re-parse): only the newest TAIL events, so a big case opens
  // at once. After that, each poll asks only for what arrived since the newest event held.
  const TAIL = 3000;
  async function poll(fromStart) {
    fromStart = fromStart || state.total === undefined;
    if (fromStart) {
      state.events = []; state.byId.clear(); state.maxId = 0;
    }
    const prevTotal = fromStart ? null : state.total;
    let more = true, data = null, added = 0, first = fromStart;
    while (more) {
      const q = (first ? `tail=${TAIL}` : `since=${state.maxId}`) + (attackMenuBuilt ? "" : "&catalog=1");
      const r = await fetch(`/api/live/updates/?${q}`, { headers: { "X-Requested-With": "XMLHttpRequest" } });
      if (r.status === 401 || r.redirected) { location.href = "/login/?next=/live/"; return; }
      if (!r.ok) throw new Error(`updates: HTTP ${r.status}`);
      data = await r.json();
      for (const e of data.events) {
        if (!state.byId.has(e.id)) { state.events.push(e); state.byId.set(e.id, e); added++; }
        if (e.id > state.maxId) state.maxId = e.id;
      }
      more = !first && data.events.length >= 400;                 // a burst: keep reading until caught up
      first = false;
    }
    // A re-parse (clock fix) or a reset replaces rows: the total then falls short of what was added.
    // (A line counted on one poll is never fetched twice, and one fetched but not yet counted only
    // makes the next total larger, so ordinary traffic never triggers this.)
    if (prevTotal !== null && data.events_total < prevTotal + added) { state.total = undefined; return poll(true); }
    state.total = data.events_total;
    if (state.events.length > MAX_EVENTS) {
      for (const e of state.events.splice(0, state.events.length - MAX_EVENTS)) state.byId.delete(e.id);
    }
    state.flagged = new Set(data.flagged_ids);
    state.data = data;
    render();
  }

  function loop() {
    poll(false).catch((err) => { $("lab-job").textContent = String(err); })
      .finally(() => setTimeout(loop, POLL_MS));
  }

  // ---------------------------------------------------------------- helpers
  function timeOf(e) {
    if (state.mode === "utc") return Date.parse(e.utc);
    return e.written ? Date.parse(e.written + "Z") : NaN;   // wall-clock text, read as if one zone
  }
  function hms(ms, withDate) {
    const d = new Date(ms).toISOString();
    return withDate ? d.slice(5, 10) + " " + d.slice(11, 19) : d.slice(11, 19);
  }
  function shownTime(e) {
    if (state.mode === "utc") return hms(Date.parse(e.utc)) + " UTC";
    if (!e.written) return "-";
    return e.written.slice(11) + (e.written_zone ? " " + e.written_zone : " (no zone)");
  }
  function hosts() {
    const seen = new Set(state.events.map((e) => e.host));
    for (const s of (state.data?.live.sources || [])) seen.add(s.host);
    return [...seen].sort((a, b) => {
      const ia = HOST_ORDER.indexOf(a), ib = HOST_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
  }

  // ---------------------------------------------------------------- render
  function render() {
    renderBadge(); renderLab(); renderServers(); renderClock(); renderLanes(); renderPath(); renderAlerts(); renderFeed();
  }

  function renderBadge() {
    const src = state.data.live.sources;
    const active = src.filter((s) => s.seconds_since_last != null && s.seconds_since_last < 15);
    const rate = active.reduce((n, s) => n + s.lines_per_second, 0);
    const b = $("live-badge");
    if (active.length) {
      b.className = "live-badge on";
      b.textContent = `● LIVE · ${active.length} source${active.length > 1 ? "s" : ""} · ${rate.toFixed(1)} lines/s`;
    } else {
      b.className = "live-badge idle";
      b.textContent = src.length ? "● No new lines" : "● Waiting for logs";
    }
    $("event-count").textContent = state.data.events_total;
  }

  function renderLab() {
    const lab = state.data.lab;
    const btns = document.querySelectorAll("[data-lab]");
    if (!lab.enabled) {
      $("lab-buttons").style.display = "none";
      $("attack-menu-wrap").style.display = "none";
      const off = $("lab-off");
      off.style.display = "block";
      off.textContent = "Lab controls are only available on the computer running ARIXA with Docker (they are off on the hosted copy). " +
        "Servers can still stream here with the agent below.";
      return;
    }
    if (!lab.docker) {
      $("lab-off").style.display = "block";
      $("lab-off").textContent = "Docker was not found. Install Docker Desktop and start it, then reload this page.";
    }
    const running = Object.fromEntries(lab.containers.map((c) => [c.service, c.state === "running"]));
    const anyUp = lab.containers.some((c) => c.state === "running");
    const busy = lab.job.running;
    for (const b of btns) {
      const a = b.dataset.lab;
      b.disabled = busy || ((a === "stop") && !anyUp);
    }
    paintLabState(lab, anyUp, busy);
    const job = lab.job;
    let text = "";
    if (job.action) {
      const what = { up: "Starting the lab", down: "Stopping the lab" }[job.action];
      text = busy ? `${what}… (first start builds the images, a few minutes)\n` :
        `${what}: ${job.ok ? "done" : "failed"}\n`;
      text += job.output.slice(busy ? -6 : (job.ok ? 0 : -8)).join("\n");
      if (!busy && job.ok) text = text.split("\n")[0];
    }
    $("lab-job").textContent = text;
    renderSpeed(lab, !!running["normal-traffic"], busy);
    renderClockControl(lab, running, busy);
    renderAttackMenu(lab, !!running.attacker, busy);
  }

  // ---------------------------------------------------------------- traffic speed slider
  // normal.sh makes one web visit every 2 s (six per round) and admin SSH logins every 5 rounds;
  // the slider divides those pauses by the chosen multiplier.
  const speedUi = { dragging: false, pending: false, built: false };
  const speedLabel = (v) => ({ 0.25: "\u00BC\u00D7", 0.5: "\u00BD\u00D7" }[v] || `${v}\u00D7`);
  const every = (sec) => sec < 60 ? `${+sec.toFixed(2)} s` : `${+(sec / 60).toFixed(1)} min`;

  function showSpeed(v, trafficUp) {
    $("lab-speed-value").textContent = speedLabel(v);
    $("lab-speed-note").textContent = trafficUp
      ? `about one web visit every ${every(2 / v)} and admin logins every ${every(60 / v)}`
      : "Start the lab to change the speed.";
  }

  function renderSpeed(lab, trafficUp, busy) {
    const speeds = lab.speeds || [];
    const row = $("speed-row");
    if (!speeds.length) { row.hidden = true; return; }
    row.hidden = false;
    const range = $("lab-speed");
    if (!speedUi.built) {
      range.max = speeds.length - 1;
      $("lab-speed-ticks").innerHTML = speeds.map((v) => `<span>${speedLabel(v)}</span>`).join("");
      speedUi.built = true;
    }
    range.disabled = !trafficUp || busy || speedUi.pending;
    if (!speedUi.dragging && !speedUi.pending && lab.speed != null) {
      const i = speeds.indexOf(lab.speed);
      if (i >= 0) range.value = i;
    }
    showSpeed(speeds[+range.value], trafficUp);
  }

  $("lab-speed").addEventListener("input", (ev) => {
    speedUi.dragging = true;
    const speeds = state.data.lab.speeds || [];
    showSpeed(speeds[+ev.target.value], true);
  });
  $("lab-speed").addEventListener("change", async (ev) => {
    const speeds = state.data.lab.speeds || [];
    const speed = speeds[+ev.target.value];
    speedUi.pending = true;
    ev.target.disabled = true;
    try {
      const r = await fetch("/api/lab/speed/", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ speed }) });
      const d = await r.json().catch(() => ({}));
      if (r.ok) state.data.lab.speed = speed;
      else $("lab-job").textContent = d.error || `Could not change the speed (HTTP ${r.status})`;
    } finally {
      speedUi.pending = false;
      speedUi.dragging = false;
      renderLab();
    }
  });

  // ---------------------------------------------------------------- server clock control
  // Pick a lab server, set how far its clock is off (+ fast, - slow) and apply. The server's syslogd
  // stamps every line with the wrong time from then on, and its chronyd check logs the error; ARIXA's
  // clock check finds that line and the "clock is off" card below appears. Nothing here tells ARIXA.
  const CLOCK_STEP = 30;
  const clockUi = { built: false, pending: false, reading: null, known: {}, shownFor: null };
  const durText = (a) => a >= 60 ? `${+(a / 60).toFixed(1)} min` : `${a} s`;
  const clockText = (v) => v === 0 ? "0 s (right)"
    : `${v > 0 ? "+" : "\u2212"}${Math.abs(v)} s (${durText(Math.abs(v))} ${v > 0 ? "fast" : "slow"})`;

  function clockLimit() { return (state.data && state.data.lab.clock_limit) || 3600; }

  function clockValue() {
    const v = Math.round(Number($("clock-seconds").value));
    return Number.isFinite(v) ? clamp(v, -clockLimit(), clockLimit()) : 0;
  }

  async function readClock(machine) {
    clockUi.reading = machine;
    try {
      const r = await fetch("/api/lab/clock-read/", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ machine }) });
      const d = await r.json().catch(() => ({}));
      if (r.ok) clockUi.known[machine] = d.seconds;
      else $("clock-note").textContent = d.error || `Could not read the clock (HTTP ${r.status})`;
    } finally {
      clockUi.reading = null;
      renderLab();
    }
  }

  function renderClockControl(lab, running, busy) {
    const machines = lab.clock_machines || [];
    const row = $("clock-row");
    if (!machines.length) { row.hidden = true; return; }
    row.hidden = false;
    const sel = $("clock-machine");
    if (!clockUi.built) {
      sel.innerHTML = machines.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join("");
      sel.value = machines.includes("db01") ? "db01" : machines[0];
      const lim = lab.clock_limit || 3600;
      $("clock-seconds").min = -lim; $("clock-seconds").max = lim;
      clockUi.built = true;
    }
    const m = sel.value;
    const up = !!running[m];
    for (const k of Object.keys(clockUi.known)) if (!running[k]) delete clockUi.known[k];   // stopped: re-read later
    if (up && !busy && clockUi.known[m] === undefined && !clockUi.reading && !clockUi.pending) readClock(m);
    const now = clockUi.known[m];
    if (now !== undefined && clockUi.shownFor !== m) { $("clock-seconds").value = now; clockUi.shownFor = m; }
    $("clock-now").textContent = up && now !== undefined ? `now ${clockText(now)}` : "";
    const off = !up || busy || clockUi.pending || clockUi.reading === m;
    for (const id of ["clock-minus", "clock-plus", "clock-seconds", "clock-set"]) $(id).disabled = off;
    sel.disabled = busy || clockUi.pending;
    if (!up) $("clock-note").textContent = Object.keys(running).length && Object.values(running).some(Boolean)
      ? `${m} is not running.` : "Start the lab to change a server's clock.";
    else if ($("clock-note").dataset.kind !== "result") $("clock-note").textContent = "";
  }

  $("clock-machine").addEventListener("change", () => {
    clockUi.shownFor = null;
    delete clockUi.known[$("clock-machine").value];       // read it fresh from the container
    $("clock-note").textContent = ""; $("clock-note").dataset.kind = "";
    renderLab();
  });
  for (const [id, step] of [["clock-minus", -CLOCK_STEP], ["clock-plus", CLOCK_STEP]]) {
    $(id).addEventListener("click", () => { $("clock-seconds").value = clamp(clockValue() + step, -clockLimit(), clockLimit()); });
  }
  $("clock-seconds").addEventListener("change", () => { $("clock-seconds").value = clockValue(); });
  $("clock-set").addEventListener("click", async () => {
    const machine = $("clock-machine").value, seconds = clockValue();
    $("clock-seconds").value = seconds;
    clockUi.pending = true;
    const note = $("clock-note");
    note.dataset.kind = "result"; note.textContent = `Setting ${machine}'s clock\u2026`;
    renderLab();
    try {
      const r = await fetch("/api/lab/clock/", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ machine, seconds }) });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        clockUi.known[machine] = d.seconds;
        note.textContent = d.seconds === 0
          ? `${machine}'s clock is right again. Its time daemon logs that within a few seconds.`
          : `${machine}'s clock now runs ${durText(Math.abs(d.seconds))} ${d.seconds > 0 ? "fast" : "slow"}. ` +
            "Watch its chronyd line arrive and the clock card appear below.";
      } else {
        note.textContent = d.error || `Could not change the clock (HTTP ${r.status})`;
      }
    } finally {
      clockUi.pending = false;
      renderLab();
    }
  });

  // The status light and the coloured Start / Stop buttons say at a glance whether the lab is up.
  function paintLabState(lab, anyUp, busy) {
    const total = lab.containers.length, up = lab.containers.filter((c) => c.state === "running").length;
    let st, text;
    if (!lab.docker) { st = "error"; text = "Docker not found"; }
    else if (busy && lab.job.action === "up") { st = "busy"; text = "Lab starting…"; }
    else if (busy && lab.job.action === "down") { st = "busy"; text = "Lab stopping…"; }
    else if (anyUp && up === total) { st = "on"; text = `Lab running · ${up}/${total}`; }
    else if (anyUp) { st = "partial"; text = `Lab partly up · ${up}/${total}`; }
    else { st = "off"; text = "Lab stopped"; }
    const light = $("lab-light");
    if (light.dataset.state !== st) light.dataset.state = st;
    $("lab-light-text").textContent = text;
    const start = $("lab-start-btn"), stop = $("lab-stop-btn");
    const on = st === "on";
    start.classList.toggle("btn-primary", !on);
    start.classList.toggle("lab-btn-on", on);
    start.innerHTML = on ? "&#10003; Lab running" : (st === "busy" && lab.job.action === "up" ? "Starting…" : "&#9654; Start lab");
    start.disabled = busy || on;
    stop.classList.toggle("btn-danger", anyUp && !busy);
    stop.classList.toggle("btn-secondary", !(anyUp && !busy));
  }

  // The status-light key closes on a click elsewhere or Esc.
  document.addEventListener("click", (ev) => {
    const d = document.querySelector(".lab-legend[open]");
    if (d && !d.contains(ev.target)) d.open = false;
  });
  document.addEventListener("keydown", (ev) => {
    const d = document.querySelector(".lab-legend[open]");
    if (d && ev.key === "Escape") { d.open = false; d.querySelector("summary").focus(); }
  });

  function showLevelHelp() {
    const v = ($("attack-level") && $("attack-level").value) || "normal";
    document.querySelectorAll("#attack-level-help .level-row").forEach((r) => r.classList.toggle("active", r.dataset.level === v));
  }

  // The full-chain panel: six stage pills that fill in as the attack's STEP lines arrive.
  function paintChain(at, ready) {
    const steps = document.querySelectorAll("#chain-steps li"), status = $("chain-status"), btn = $("chain-run");
    if (!steps.length) return;
    const mine = at.name === "full" && (at.running || at.started);
    const step = mine ? (at.running ? Math.min(at.step || 1, steps.length) : steps.length + 1) : 0;
    steps.forEach((li, i) => {
      li.className = i + 1 < step ? "done" : (i + 1 === step && at.running ? "now" : "");
    });
    $("chain-hero").classList.toggle("running", mine && !!at.running);
    if (mine && at.running) {
      btn.innerHTML = "Running…";
      status.className = "chain-status running";
      status.textContent = `Stage ${Math.min(at.step || 1, steps.length)} of ${steps.length} · ${at.label || "running"}`;
    } else {
      btn.innerHTML = "&#9889; Run full attack chain";
      if (!ready && !at.running) { status.className = "chain-status"; status.textContent = "Start the lab to run it."; }
      else if (mine && at.started) {
        const det = at.detected || [];
        status.className = "chain-status " + (det.length ? "ok" : "pending");
        status.innerHTML = det.length
          ? `&#10004; ARIXA raised ${det.length} alert${det.length === 1 ? "" : "s"}: ` +
            det.map((d) => `${esc(d.title)}${d.mitre ? ` <span class="atk-mitre">${esc(d.mitre)}</span>` : ""}`).join(", ")
          : "Finished — waiting for ARIXA to analyse…";
      } else if (at.running) { status.className = "chain-status"; status.textContent = "Another attack is running — wait for it to finish."; }
      else { status.className = "chain-status"; status.textContent = ""; }
    }
  }

  let attackMenuBuilt = false;
  function renderAttackMenu(lab, attackerUp, busy) {
    const wrap = $("attack-menu-wrap");
    wrap.style.display = "";
    if (!attackMenuBuilt && (lab.attacks || []).length) {
      $("attack-level").innerHTML = (lab.levels || ["normal"]).map(
        (l) => `<option value="${esc(l)}"${l === "normal" ? " selected" : ""}>${esc(
          { low: "Low – quiet, may stay under the alert threshold", normal: "Normal – clear attack, rule fires",
            high: "High – loud, many lines" }[l] || l)}</option>`).join("");
      $("attack-level").addEventListener("change", showLevelHelp);
      showLevelHelp();
      $("attack-menu").innerHTML = lab.attacks.filter((a) => a.name !== "full").map((a) => `
        <div class="atk" data-atk-card="${esc(a.name)}" tabindex="0" title="Click to see how this attack works">
          <div class="atk-head"><span class="atk-title">${esc(a.title)}</span><span class="atk-mitre">${esc(a.mitre)}</span></div>
          <div class="atk-blurb">${esc(a.blurb)}</div>
          <div class="atk-foot">
            <button class="btn btn-danger btn-sm" data-attack="${esc(a.name)}">&#9889; Run on ${esc(a.target)}</button>
            <span class="atk-status" data-atk-status></span>
            <button type="button" class="atk-how" data-atk-info="${esc(a.name)}" aria-haspopup="dialog">&#9432; Click to see more info</button>
          </div>
        </div>`).join("");
      attackMenuBuilt = true;
    }
    const at = lab.attack;
    const ready = attackerUp && !busy;
    document.querySelectorAll("[data-attack]").forEach((b) => { b.disabled = !ready || at.running; });
    paintChain(at, ready);
    document.querySelectorAll("[data-atk-card]").forEach((card) => {
      const name = card.getAttribute("data-atk-card");
      const s = card.querySelector("[data-atk-status]");
      const isThis = at.name === name;
      card.classList.toggle("active", isThis && (at.running || !!at.started));
      if (isThis && at.running) {
        s.className = "atk-status running";
        s.textContent = `Step ${Math.min(at.step || 1, at.steps)}/${at.steps} · ${at.label || "running"}`;
      } else if (isThis && at.started) {
        const det = at.detected || [];
        if (at.error && !det.length) {
          s.className = "atk-status miss";
          s.textContent = at.error;               // it never ran properly: say why, not "try harder"
        } else if (det.length) {
          s.className = "atk-status ok";
          s.innerHTML = "&#10004; Detected:<br>" + det.map(
            (d) => `${esc(d.title)}${d.mitre ? ` <span class="atk-mitre">${esc(d.mitre)}</span>` : ""}`).join("<br>");
        } else if (at.finished && Date.now() / 1000 - at.finished > 45) {
          s.className = "atk-status miss";
          s.textContent = "Not flagged yet — try a higher intensity.";
        } else {
          s.className = "atk-status pending";
          s.textContent = "Ran — waiting for ARIXA to analyse…";
        }
      } else {
        s.className = "atk-status";
        s.textContent = "";
      }
    });
  }

  function renderServers() {
    const lab = state.data.lab;
    const cont = Object.fromEntries((lab.containers || []).map((c) => [c.service, c]));
    const bySource = state.data.live.sources;
    const last = {};
    for (const e of state.events) last[e.host] = e;
    const known = MACHINES.map((m) => m.name);
    const extra = [...new Set(bySource.map((s) => s.host))].filter((h) => h && !known.includes(h)).map((h) => ({ name: h, kind: "server", icon: "&#128421;&#65039;",
      role: "Connected server (agent)", what: "A server outside the lab that streams its logs to ARIXA through an agent." }));
    const cards = [];
    for (const m of MACHINES.concat(extra)) {
      const h = m.name;
      const srcs = bySource.filter((s) => s.host === h);
      const c = cont[h];
      const quiet = srcs.length && srcs.every((s) => s.seconds_since_last == null || s.seconds_since_last > 15);
      let st;
      if (c) st = c.state === "running" ? (m.kind === "server" && quiet ? ["quiet", "no new lines"] : ["up", "running"])
                                        : ["down", c.state];
      else if (srcs.length) st = quiet ? ["quiet", "no new lines"] : ["up", "streaming"];
      else st = ["off", "not started"];
      let meta;
      if (m.kind === "server" && srcs.length) {
        const s0 = srcs[0];
        const lines = srcs.reduce((n, s) => n + s.lines, 0);
        const rate = srcs.reduce((n, s) => n + s.lines_per_second, 0);
        const segs = srcs.reduce((n, s) => n + s.segments, 0);
        meta = `${esc(s0.timezone || "")}${s0.skew_seconds ? ` · clock fix <b>${s0.skew_seconds > 0 ? "+" : ""}${s0.skew_seconds} s</b>` : ""}<br>
        ${lines.toLocaleString()} lines · ${rate.toFixed(1)}/s · ${segs} sealed segment${segs === 1 ? "" : "s"}<br>
        ${srcs.map((s) => esc(s.source.split("/")[1])).join(", ")}`;
      } else {
        meta = esc(m.role);
      }
      const open = openMachine === h;
      cards.push(`<div class="srv${open ? " open" : ""}${st[0] === "off" ? " off" : ""}" data-machine="${esc(h)}" role="button" tabindex="0"
          aria-expanded="${open}" aria-controls="machine-detail" title="What does ${esc(h)} do?">
        <div class="name"><span>${m.icon || ""} ${esc(h)}</span><span class="state ${st[0]}">${esc(st[1])}</span></div>
        <div class="meta">${meta}</div>
        ${m.kind === "server" && last[h] ? `<div class="last" title="${esc(last[h].raw)}">${esc(last[h].raw)}</div>` : ""}
        <div class="srv-more">${open ? "Hide details &#9652;" : "What it does &#9662;"}</div></div>`);
    }
    const focused = document.activeElement && document.activeElement.getAttribute("data-machine");
    $("servers").innerHTML = cards.join("");
    if (focused) $("servers").querySelector(`[data-machine="${CSS.escape(focused)}"]`)?.focus();   // the 2 s refresh keeps keyboard focus
    renderMachineDetail(MACHINES.concat(extra), cont, bySource);
  }

  function renderMachineDetail(all, cont, bySource) {
    const box = $("machine-detail");
    if (!box) return;
    const m = all.find((x) => x.name === openMachine);
    if (!m) { box.hidden = true; box.innerHTML = ""; return; }
    const c = cont[m.name];
    const srcs = bySource.filter((s) => s.host === m.name);
    const now = c ? `Container ${c.state}` : srcs.length ? "Streaming logs" : "Not started (press Start lab)";
    const rows = [
      ["What it is", m.role], ["What it does", m.what], ["Right now", now], ["Network", m.net],
      ["Clock", m.tz], ["Logs sent to ARIXA", m.logs], ["Attacks that hit it", m.attacks], ["What ARIXA looks for", m.watch],
    ].filter((r) => r[1] && r[1] !== "-");
    box.hidden = false;
    box.innerHTML = `<div class="md-head"><b>${m.icon || ""} ${esc(m.name)}</b><span>${esc(m.role)}</span>
        <button type="button" class="md-close" data-machine-close aria-label="Close details">&times;</button></div>
      <dl class="md-grid">${rows.map((r) => `<dt>${esc(r[0])}</dt><dd>${esc(r[1])}</dd>`).join("")}</dl>`;
  }

  function toggleMachine(name) {
    openMachine = openMachine === name ? "" : name;
    renderServers();
    if (openMachine) $("machine-detail")?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }
  document.addEventListener("click", (ev) => {
    if (ev.target.closest("[data-machine-close]")) { openMachine = ""; renderServers(); return; }
    const card = ev.target.closest("#servers [data-machine]");
    if (card) toggleMachine(card.getAttribute("data-machine"));
  });
  document.addEventListener("keydown", (ev) => {
    const card = ev.target.closest && ev.target.closest("#servers [data-machine]");
    if (card && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); toggleMachine(card.getAttribute("data-machine")); }
  });

  function renderClock() {
    const box = $("clock-banner");
    const f = (state.data.clock || []).filter((x) => x.status === "suggest");
    const fixed = (state.data.clock || []).filter((x) => x.status === "consistent" && x.applied_skew);
    const sec = (v) => `${v > 0 ? "+" : ""}${v} s`;
    if (f.length) {
      box.className = "card live-card clock-banner";
      box.innerHTML = f.map((x) => {
        const host = esc(x.source.split("/")[0]), n = x.suggested_skew;
        const head = n === 0 ? `${host}'s clock is right again`
          : `${host}'s clock is ${durText(Math.abs(n))} ${n > 0 ? "slow" : "fast"}: ARIXA must add ${sec(n)}`;
        return `<div class="clock-banner-row"><div><b>&#128336; ${head}</b>
          <div class="live-note" style="margin:3px 0 0">${esc(x.explain || "")} Until this is applied, its events sit in the wrong place in the timeline and cross-server rules can miss them.</div></div>
          <button class="btn btn-primary clock-apply-btn" data-source="${esc(x.source)}">Apply ${sec(n)}</button></div>`;
      }).join("");
      box.style.display = "flex";
    } else if (fixed.length) {
      box.className = "card live-card clock-banner ok";
      box.innerHTML = fixed.map((x) => `<div>&#10004; <b>${esc(x.source)}</b> corrected by ${sec(x.applied_skew)}; new lines use the same fix. Recorded in the chain of custody.</div>`).join("");
      box.style.display = "flex";
    } else {
      box.style.display = "none";
    }
  }

  // ---------------------------------------------------------------- timeline window
  // The lanes show one time window. It follows the newest line by default; presets, the date
  // boxes, zoom, dragging and the overview strip below all move it.
  const MIN_SPAN = 10e3, MAX_SPAN = 3 * 365 * 86400e3;
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const tl = { range: 900e3, follow: true, win: null, ext: null, geo: null, ov: null, drag: null };
  const clamp = (v, a, b) => Math.min(Math.max(v, a), b);
  const day = (t) => { const d = new Date(t); return `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, "0")}`; };
  const stamp = (t) => `${day(t)} ${new Date(t).toISOString().slice(11, 19)}`;

  function windowFor(ext) {
    if (!tl.follow && tl.win) return tl.win;
    if (tl.range === "all") {
      const w = Math.max(ext[1] - ext[0], 60e3), pad = w * 0.03;
      return [ext[0] - pad, ext[0] + w + pad];
    }
    const t1 = ext[1] + tl.range * 0.04;
    return [t1 - tl.range, t1];
  }

  // resume: a drag or scroll that reaches the newest line goes back to following it.
  // keepData: never leave the window with no data at all in it (not for dates typed by hand).
  function setWindow(t0, t1, { resume = false, keepData = true } = {}) {
    const w = clamp(t1 - t0, MIN_SPAN, MAX_SPAN);
    t1 = t0 + w;
    const ext = tl.ext;
    if (ext && keepData) {
      if (t1 < ext[0] + w * 0.1) { t1 = ext[0] + w * 0.1; t0 = t1 - w; }
      if (t0 > ext[1] - w * 0.1) { t0 = ext[1] - w * 0.1; t1 = t0 + w; }
    }
    tl.win = [t0, t1];
    tl.follow = false;
    if (resume && ext && t1 >= ext[1] + w * 0.03) { tl.follow = true; tl.range = w; }
    scheduleLanes();
  }

  function zoomAt(at, factor, fromButton) {
    const [t0, t1] = tl.win;
    const w = clamp((t1 - t0) * factor, MIN_SPAN, MAX_SPAN);
    if (fromButton && tl.follow) { tl.range = w; scheduleLanes(); return; }
    const r = (at - t0) / (t1 - t0);
    setWindow(at - r * w, at - r * w + w, { resume: fromButton });
  }

  let lanesQueued = false;
  function scheduleLanes() {
    if (lanesQueued || !state.data) return;
    lanesQueued = true;
    requestAnimationFrame(() => { lanesQueued = false; renderLanes(); });
  }

  // Tick spacing: the smallest step that keeps labels about 95 px apart, from seconds to years.
  const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200,
    86400, 2 * 86400, 7 * 86400, 14 * 86400, 30 * 86400, 91 * 86400, 365 * 86400].map((s) => s * 1000);
  function niceStep(span, px) {
    const most = Math.max(2, Math.floor(px / 95));
    return STEPS.find((s) => span / s <= most) || STEPS[STEPS.length - 1];
  }
  // Two label rows: the time, and the date under the first tick and wherever the day changes.
  function tickLabel(t, step, prev) {
    const iso = new Date(t).toISOString();
    if (step >= 86400e3) {
      const newYear = prev == null || iso.slice(0, 4) !== new Date(prev).toISOString().slice(0, 4);
      return [day(t), newYear ? iso.slice(0, 4) : ""];
    }
    const time = step < 60e3 ? iso.slice(11, 19) : iso.slice(11, 16);
    const newDay = prev == null || iso.slice(0, 10) !== new Date(prev).toISOString().slice(0, 10);
    return [time, newDay ? day(t) + (prev == null ? " " + iso.slice(0, 4) : "") : ""];
  }

  function renderLanes() {
    const wrap = $("lanes");
    const W = Math.max(wrap.clientWidth, 600), LEFT = 150, RIGHT = 16, TOP = 8, LANE = 52, AXIS = 36;
    const PW = W - LEFT - RIGHT;
    const hs = hosts();
    const evs = state.events.filter((e) => !Number.isNaN(timeOf(e)));
    const zone = state.mode === "utc" ? "UTC" : "as written";
    $("time-note").textContent = state.mode === "utc"
      ? "Every line converted to UTC with its server's time zone and clock fix. Cross-server order is now real."
      : "Each line placed at the clock text its server wrote (local time, no zone, wrong clock included). This is what reading the raw files side by side gives you.";
    $("tl-zone").textContent = state.mode === "utc" ? "times in UTC" : "times as written";
    document.querySelectorAll(".tl-btn").forEach((b) => b.classList.toggle("active", tl.follow && String(tl.range) === b.dataset.range));
    const fb = $("tl-follow");
    fb.classList.toggle("on", tl.follow);
    fb.textContent = tl.follow ? "● Following newest" : "▶ Follow newest";
    if (!evs.length || !hs.length) {
      wrap.innerHTML = `<svg height="70"><text class="empty" x="12" y="38">No events yet. Start the lab and the lines appear here as they are written.</text></svg>`;
      $("lanes-overview").innerHTML = ""; $("tl-status").textContent = "";
      state.points = []; tl.geo = tl.ov = null; tl.ext = null;
      return;
    }
    let e0 = Infinity, e1 = -Infinity;
    for (const e of evs) { const t = timeOf(e); if (t < e0) e0 = t; if (t > e1) e1 = t; }
    tl.ext = [e0, e1];
    const [t0, t1] = windowFor(tl.ext);
    tl.win = [t0, t1];
    tl.geo = { LEFT, PW, W };
    const H = TOP + hs.length * LANE + AXIS;
    const x = (t) => LEFT + ((t - t0) / (t1 - t0)) * PW;
    const lane = Object.fromEntries(hs.map((h, i) => [h, i]));
    const tz = {};
    for (const s of state.data.live.sources) tz[s.host] = s.timezone;
    const parts = [`<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="Events per server over time">`,
      `<defs><clipPath id="lane-clip"><rect x="${LEFT}" y="0" width="${PW}" height="${H}"/></clipPath></defs>`];
    hs.forEach((h, i) => {
      const y = TOP + i * LANE;
      const label = h.length > 19 ? h.slice(0, 18) + "…" : h;
      parts.push(`<rect class="lane-bg" x="${LEFT}" y="${y + 4}" width="${PW}" height="${LANE - 8}" rx="6"/>`,
        `<text class="lane-label" x="8" y="${y + LANE / 2}"><title>${esc(h)}</title>${esc(label)}</text>`,
        `<text class="lane-sub" x="8" y="${y + LANE / 2 + 14}">${esc(tz[h] || "")}</text>`);
    });
    const step = niceStep(t1 - t0, PW);
    let prev = null;
    for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
      const xx = x(t);
      parts.push(`<line class="grid" x1="${xx.toFixed(1)}" x2="${xx.toFixed(1)}" y1="${TOP}" y2="${H - AXIS + 2}"/>`);
      if (xx > W - RIGHT - 18) continue;      // a label cut off by the right edge helps nobody
      const [a, b] = tickLabel(t, step, prev);
      prev = t;
      parts.push(`<text class="axis" x="${xx.toFixed(1)}" y="${H - AXIS + 15}" text-anchor="middle">${a}</text>`);
      if (b) parts.push(`<text class="axis date" x="${xx.toFixed(1)}" y="${H - AXIS + 28}" text-anchor="middle">${b}</text>`);
    }
    parts.push(`<text class="axis" x="8" y="${H - AXIS + 15}">${zone}</text>`, `<g clip-path="url(#lane-clip)">`);
    state.points = [];
    const margin = (t1 - t0) * (8 / PW);
    let before = 0, after = 0;
    const shown = [];
    for (const e of evs) {
      const t = timeOf(e);
      if (t < t0 - margin) before++;
      else if (t > t1 + margin) after++;
      else if (e.host in lane) shown.push(e);
    }
    shown.sort((a, b) => (state.flagged.has(a.id) - state.flagged.has(b.id)) || (SEV_RANK[b.severity] - SEV_RANK[a.severity]));
    for (const e of shown) {
      const cx = x(timeOf(e)), cy = TOP + lane[e.host] * LANE + LANE / 2 - 4;
      const flag = state.flagged.has(e.id);
      const r = flag ? 6.5 : (e.severity === "INFO" ? 3.5 : 5);
      parts.push(`<circle class="ev${flag ? " flag" : ""}" cx="${cx.toFixed(1)}" cy="${cy}" r="${r}" fill="${SEV_COLOR[e.severity] || "#64748B"}"` +
        `${!flag && e.severity === "INFO" ? ' fill-opacity="0.55"' : ""}/>`);
      state.points.push({ x: cx, y: cy, e });
    }
    parts.push(`</g></svg>`);
    wrap.innerHTML = parts.join("");

    for (const [id, t] of [["tl-from", t0], ["tl-to", t1]]) {
      const box = $(id);
      if (document.activeElement !== box) box.value = new Date(t).toISOString().slice(0, 19);
    }
    $("tl-status").textContent = `Showing ${stamp(t0)} → ${stamp(t1)} (${zone}) · ${shown.length.toLocaleString()} of ` +
      `${evs.length.toLocaleString()} events` + (before ? ` · ◀ ${before.toLocaleString()} earlier` : "") +
      (after ? ` · ${after.toLocaleString()} later ▶` : "") + ". Drag the lanes to scroll, Ctrl + wheel to zoom.";
    renderOverview(evs, LEFT, RIGHT, W);
  }

  // The whole recording in one strip, with the shown window as a box you can drag.
  function renderOverview(evs, LEFT, RIGHT, W) {
    const PW = W - LEFT - RIGHT, H = 44, TOP = 4, BH = 34;
    const span = Math.max(tl.ext[1] - tl.ext[0], 60e3), pad = span * 0.01;
    const e0 = tl.ext[0] - pad, e1 = tl.ext[0] + span + pad;
    const ox = (t) => LEFT + ((t - e0) / (e1 - e0)) * PW;
    const bins = Math.max(20, Math.floor(PW / 3));
    const counts = new Array(bins).fill(0), flags = new Array(bins).fill(0);
    for (const e of evs) {
      const i = clamp(Math.floor(((timeOf(e) - e0) / (e1 - e0)) * bins), 0, bins - 1);
      counts[i]++;
      if (state.flagged.has(e.id)) flags[i]++;
    }
    const most = Math.max(...counts), bw = PW / bins;
    const parts = [`<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="Whole recording; the box is the part shown above">`,
      `<rect class="ov-bg" x="${LEFT}" y="${TOP}" width="${PW}" height="${BH}" rx="6"/>`,
      `<text class="ov-title" x="8" y="${TOP + 14}">Whole recording</text>`,
      `<text class="ov-label" x="8" y="${TOP + 28}">${day(tl.ext[0])} – ${day(tl.ext[1])}</text>`];
    counts.forEach((c, i) => {
      if (!c) return;
      // Log scale with a floor, so a handful of old lines next to a busy live stream still shows.
      const h = Math.max(6, (Math.log1p(c) / Math.log1p(most)) * (BH - 6));
      const bx = Math.min(LEFT + i * bw, LEFT + PW - 3);
      parts.push(`<rect class="ov-bar${flags[i] ? " flag" : ""}" x="${bx.toFixed(1)}" y="${(TOP + BH - 3 - h).toFixed(1)}" width="${Math.max(bw - 0.6, 3).toFixed(1)}" height="${h.toFixed(1)}" rx="1"><title>${c} event${c > 1 ? "s" : ""}, ${day(e0 + (i / bins) * (e1 - e0))}</title></rect>`);
    });
    let b0 = clamp(ox(tl.win[0]), LEFT, LEFT + PW), b1 = clamp(ox(tl.win[1]), LEFT, LEFT + PW);
    if (b1 - b0 < 8) { const c = (b0 + b1) / 2; b0 = clamp(c - 4, LEFT, LEFT + PW - 8); b1 = b0 + 8; }
    parts.push(`<rect class="ov-brush" x="${b0.toFixed(1)}" y="${TOP}" width="${(b1 - b0).toFixed(1)}" height="${BH}" rx="4"/></svg>`);
    $("lanes-overview").innerHTML = parts.join("");
    tl.ov = { e0, e1, LEFT, PW, b0, b1 };
  }

  function renderPath() {
    const rows = state.events.filter((e) => state.flagged.has(e.id) && !Number.isNaN(timeOf(e)))
      .sort((a, b) => timeOf(a) - timeOf(b) || a.id - b.id);
    // Mark a line whose place differs from its true (UTC) place, so the broken order is visible.
    const trueOrder = rows.slice().sort((a, b) => Date.parse(a.utc) - Date.parse(b.utc) || a.id - b.id).map((e) => e.id);
    const body = rows.slice(-120).map((e, i) => {
      const k = rows.length > 120 ? rows.length - 120 + i : i;
      const moved = state.mode === "written" && trueOrder[k] !== e.id;
      return `<tr><td>${k + 1}</td><td class="mono${moved ? " late" : ""}" title="${moved ? "Out of order: this is not where it really happened" : ""}">${esc(shownTime(e))}</td>` +
        `<td>${esc(e.host)}</td><td><span class="sevtag" style="color:${SEV_COLOR[e.severity]}">${esc(e.severity)}</span> ${esc(e.summary)}</td></tr>`;
    }).join("");
    $("path-table").tBodies[0].innerHTML = body || `<tr><td colspan="4" class="live-note">Nothing flagged yet.</td></tr>`;
  }

  function renderAlerts() {
    const list = state.data.alerts.slice().sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || String(b.last_seen).localeCompare(String(a.last_seen)));
    const keys = list.map((a) => a.rule + "|" + a.description);
    const before = state.seenAlerts;
    $("alert-count").textContent = list.length;
    $("alerts").innerHTML = list.map((a, i) => {
      const isNew = before && !before.has(keys[i]);
      return `<div class="alert${isNew ? " new" : ""}" style="--c:${SEV_COLOR[a.severity]}">
        <div class="t"><span>${esc(a.title)}</span><span class="sevtag" style="color:${SEV_COLOR[a.severity]}">${esc(a.severity)}</span></div>
        <div class="d">${esc(a.description)}</div>
        <div class="r">${esc(a.rule)}${a.mitre ? " · " + esc(a.mitre) : ""} · ${esc((a.first_seen || "").replace("T", " "))}</div></div>`;
    }).join("") || `<p class="live-note">No alerts yet.</p>`;
    state.seenAlerts = new Set(keys);
  }

  let lastFeedTop = 0;
  function renderFeed() {
    const rows = state.events.slice(-80).reverse();
    $("feed-table").tBodies[0].innerHTML = rows.map((e) =>
      `<tr class="${e.id > lastFeedTop && lastFeedTop ? "new" : ""}"><td class="mono">${esc(e.written ? e.written.slice(11) + (e.written_zone ? " " + e.written_zone : "") : "-")}</td>` +
      `<td class="mono">${esc(hms(Date.parse(e.utc)))}</td><td>${esc(e.host)}</td>` +
      `<td><span class="sevtag" style="color:${SEV_COLOR[e.severity]}">${esc(e.severity)}</span></td><td class="raw">${esc(e.raw)}</td></tr>`).join("");
    if (rows.length) lastFeedTop = rows[0].id;
  }

  // ---------------------------------------------------------------- events
  document.addEventListener("click", async (ev) => {
    const lab = ev.target.closest("[data-lab]");
    if (lab) {
      const action = lab.dataset.lab;
      if (action === "reset" && !confirm("Stop the lab and clear the timeline? Evidence copies and the custody log are kept.")) return;
      lab.disabled = true;
      const r = await fetch(`/api/lab/${action}/`, { method: "POST" });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) $("lab-job").textContent = d.error || `Failed (HTTP ${r.status})`;
      if (action === "reset") setTimeout(() => poll(true), 2000);
      return;
    }
    const atk = ev.target.closest("[data-attack]");
    if (atk) {
      atk.disabled = true;
      const level = ($("attack-level") && $("attack-level").value) || "normal";
      const r = await fetch("/api/lab/attack/", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: atk.dataset.attack, level }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) $("lab-job").textContent = d.error || `Failed (HTTP ${r.status})`;
      else poll();
      return;
    }
    if (ev.target.closest(".clock-apply-btn")) {
      const b = ev.target.closest(".clock-apply-btn");
      b.disabled = true; b.textContent = "Re-reading the sealed evidence…";
      const r = await fetch("/api/clock-apply/", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: b.dataset.source }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) { b.textContent = d.error || "Failed"; return; }
      await poll(true);
      return;
    }
    const seg = ev.target.closest(".seg-btn");
    if (seg) {
      state.mode = seg.dataset.mode;
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === seg));
      if (state.data) { renderLanes(); renderPath(); }
      return;
    }
    if (ev.target.id === "show-agent") {
      const r = await fetch("/api/live/agent/");
      const d = await r.json();
      const pre = $("agent-cmd");
      pre.textContent = `python3 arixa_agent.py --url ${d.ingest_url.replace(/\/api\/live\/ingest\/$/, "")} \\\n` +
        `  --token ${d.token} \\\n  --follow /var/log/auth.log=$(hostname)/auth.log \\\n` +
        `  --follow /var/log/nginx/access.log=$(hostname)/access.log\n\n` +
        `# Replay a saved log instead (no live server needed):\n` +
        `python3 arixa_agent.py --url ... --token ... --replay old_auth.log=db01/auth.log --rate 20`;
      pre.style.display = "block";
    }
  });

  // ---------------------------------------------------------------- timeline controls
  function svgPoint(holder, ev) {
    const svg = holder.querySelector("svg");
    if (!svg) return null;
    const box = svg.getBoundingClientRect();
    const s = (svg.viewBox.baseVal.width || box.width) / box.width;
    return { x: (ev.clientX - box.left) * s, y: (ev.clientY - box.top) * s, perPx: s };
  }

  document.addEventListener("click", (ev) => {
    const preset = ev.target.closest(".tl-btn");
    if (preset) {
      tl.range = preset.dataset.range === "all" ? "all" : +preset.dataset.range;
      tl.follow = true;
      scheduleLanes();
    } else if (ev.target.id === "tl-follow") {
      if (!tl.follow && tl.win) tl.range = tl.win[1] - tl.win[0];
      tl.follow = !tl.follow;
      scheduleLanes();
    } else if ((ev.target.id === "tl-zoom-in" || ev.target.id === "tl-zoom-out") && tl.win) {
      zoomAt((tl.win[0] + tl.win[1]) / 2, ev.target.id === "tl-zoom-in" ? 0.5 : 2, true);
    }
  });

  for (const id of ["tl-from", "tl-to"]) {
    $(id).addEventListener("change", () => {
      const a = Date.parse($("tl-from").value + "Z"), b = Date.parse($("tl-to").value + "Z");
      if (Number.isNaN(a) || Number.isNaN(b) || b <= a) {
        $("tl-status").textContent = "Pick a 'From' time before the 'To' time.";
        return;
      }
      setWindow(a, b, { keepData: false });
    });
  }

  const lanesEl = $("lanes"), ovEl = $("lanes-overview");
  lanesEl.addEventListener("pointerdown", (ev) => {
    const p = svgPoint(lanesEl, ev);
    if (ev.button !== 0 || !p || !tl.geo || p.x < tl.geo.LEFT) return;
    tl.drag = { kind: "pan", x: ev.clientX, win: tl.win.slice(), perPx: p.perPx * (tl.win[1] - tl.win[0]) / tl.geo.PW };
    lanesEl.setPointerCapture(ev.pointerId);
    lanesEl.classList.add("dragging");
    $("tip").style.display = "none";
    ev.preventDefault();
  });
  lanesEl.addEventListener("pointermove", (ev) => {
    const d = tl.drag;
    if (!d || d.kind !== "pan") return;
    const dt = -(ev.clientX - d.x) * d.perPx;
    if (Math.abs(ev.clientX - d.x) > 2) setWindow(d.win[0] + dt, d.win[1] + dt, { resume: true });
  });
  const endDrag = () => { tl.drag = null; lanesEl.classList.remove("dragging"); };
  lanesEl.addEventListener("pointerup", endDrag);
  lanesEl.addEventListener("pointercancel", endDrag);
  lanesEl.addEventListener("dblclick", (ev) => {
    const p = svgPoint(lanesEl, ev);
    if (!p || !tl.geo || p.x < tl.geo.LEFT) return;
    zoomAt(tl.win[0] + ((p.x - tl.geo.LEFT) / tl.geo.PW) * (tl.win[1] - tl.win[0]), ev.shiftKey ? 2 : 0.5, false);
  });
  // Ctrl + wheel (or a touchpad pinch) zooms at the pointer; Shift + wheel or a sideways swipe scrolls.
  // A plain wheel still scrolls the page.
  lanesEl.addEventListener("wheel", (ev) => {
    const p = svgPoint(lanesEl, ev);
    if (!p || !tl.geo || p.x < tl.geo.LEFT) return;
    const [t0, t1] = tl.win, w = t1 - t0;
    const unit = ev.deltaMode === 1 ? 33 : 1;
    if (ev.ctrlKey || ev.metaKey) {
      ev.preventDefault();
      zoomAt(t0 + ((p.x - tl.geo.LEFT) / tl.geo.PW) * w, Math.exp(clamp(ev.deltaY * unit, -300, 300) * 0.002), false);
    } else if (ev.shiftKey || Math.abs(ev.deltaX) > Math.abs(ev.deltaY)) {
      ev.preventDefault();
      const dt = ((ev.shiftKey && !ev.deltaX ? ev.deltaY : ev.deltaX) * unit / tl.geo.PW) * w;
      setWindow(t0 + dt, t1 + dt, { resume: true });
    }
  }, { passive: false });

  function ovTime(ev) {
    const p = svgPoint(ovEl, ev), o = tl.ov;
    if (!p || !o) return null;
    return { x: p.x, t: o.e0 + ((p.x - o.LEFT) / o.PW) * (o.e1 - o.e0) };
  }
  ovEl.addEventListener("pointerdown", (ev) => {
    const at = ovTime(ev), o = tl.ov;
    if (ev.button !== 0 || !at || at.x < o.LEFT - 4) return;
    tl.drag = at.x >= o.b0 - 3 && at.x <= o.b1 + 3
      ? { kind: "ov-pan", t: at.t, win: tl.win.slice() }
      : { kind: "ov-pick", x: at.x, t: at.t, moved: false };
    ovEl.setPointerCapture(ev.pointerId);
    ovEl.classList.add("dragging");
    ev.preventDefault();
  });
  ovEl.addEventListener("pointermove", (ev) => {
    const d = tl.drag, at = ovTime(ev);
    if (!d || !at) return;
    if (d.kind === "ov-pan") {
      const dt = at.t - d.t;
      setWindow(d.win[0] + dt, d.win[1] + dt, { resume: true });
    } else if (d.kind === "ov-pick" && (d.moved || Math.abs(at.x - d.x) > 4)) {
      d.moved = true;
      setWindow(Math.min(d.t, at.t), Math.max(d.t, at.t));
    }
  });
  const endOv = (ev) => {
    const d = tl.drag, at = ovTime(ev);
    tl.drag = null;
    ovEl.classList.remove("dragging");
    if (d && d.kind === "ov-pick" && !d.moved && at) {   // a click: centre the window there
      const w = tl.win[1] - tl.win[0];
      setWindow(at.t - w / 2, at.t + w / 2, { resume: true });
    }
  };
  ovEl.addEventListener("pointerup", endOv);
  ovEl.addEventListener("pointercancel", () => { tl.drag = null; ovEl.classList.remove("dragging"); });

  // Hover tooltip on the lanes: nearest dot within 10 px.
  $("lanes").addEventListener("mousemove", (ev) => {
    const svg = $("lanes").querySelector("svg");
    const tip = $("tip");
    if (tl.drag) return;
    if (!svg || !state.points.length) { tip.style.display = "none"; return; }
    const box = svg.getBoundingClientRect();
    const scale = (svg.viewBox.baseVal.width || box.width) / box.width;
    const mx = (ev.clientX - box.left) * scale, my = (ev.clientY - box.top) * scale;
    let best = null, bd = 100;
    for (const p of state.points) {
      const d = (p.x - mx) ** 2 + (p.y - my) ** 2;
      if (d < bd) { bd = d; best = p; }
    }
    if (!best) { tip.style.display = "none"; return; }
    const e = best.e;
    tip.innerHTML = `<b>${esc(e.host)}</b> · ${esc(e.severity)}${state.flagged.has(e.id) ? " · in an alert" : ""}<br>` +
      `As written: ${esc(e.written ? e.written.replace("T", " ") + (e.written_zone ? " " + e.written_zone : " (no zone)") : "-")}<br>` +
      `UTC: ${esc(e.utc.replace("T", " "))}<br>${esc(e.summary)}<div class="raw">${esc(e.raw)}</div>`;
    tip.style.display = "block";
    tip.style.left = Math.min(ev.clientX + 14, innerWidth - 480) + "px";
    tip.style.top = (ev.clientY + 14) + "px";
  });
  $("lanes").addEventListener("mouseleave", () => { $("tip").style.display = "none"; });
  addEventListener("resize", () => state.data && renderLanes());

  loop();
})();
