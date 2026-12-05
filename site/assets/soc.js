/*
 * soc.js - the SOC for AI page (soc.html).
 *
 * Reads /api/soc/feed once in full, then every 2 seconds asks only for what's new (?since=), so log lines and events
 * stream in as they happen (after the server's universal delay, if one is set). Everything shown is built with
 * textContent (never as HTML), because request paths and user agents in the logs are written by attackers.
 * Also draws the intro (how data flows into the SOC for AI) and the world map. No third-party code; the page runs
 * under the site's strict Content Security Policy.
 *
 * Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
 */
(function () {
  "use strict";

  var SVGNS = "http://www.w3.org/2000/svg";
  var POLL_MS = 2000;
  var MAX_STREAM = 120, MAX_LINES = 300, MAX_ALBERT = 120;
  var LAYER = { ai: "AI", app: "App", system: "System", network: "Network" };
  var LAYER_COLOR = { ai: "#c77dff", app: "#2de2e6", system: "#ff9e57", network: "#8fa8ff" };
  var STAGE_COLOR = { identify: "#3ddc84", contain: "#ffcc33", eradicate: "#ff5252", recover: "#42a5ff" };
  var HOME = [275, 167];                                   // the server: Google Cloud us-east1, South Carolina (lon -81, lat 34)
  var PANES = [
    { key: "apache", title: "Apache", src: "/var/log/apache2/access.log + error.log",
      empty: "Waiting for web traffic." },
    { key: "firewall", title: "Firewall", src: "Google Cloud firewall + Cloudflare edge + fail2ban",
      empty: "Two firewalls feed this pane. Google Cloud's network firewall drops anything aimed straight at the server's own address (port scans, probes) and shows here within seconds. Cloudflare's edge blocks show about a minute after they happen (Cloudflare's own delay). An empty pane means nothing was blocked: Cloudflare let everything through and nobody probed the server directly." },
    { key: "database", title: "Database", src: "postgresql-16-main.log",
      empty: "No database messages yet. Query text and parameter values are never shown." },
    { key: "dns", title: "DNS", src: "Cloudflare DNS analytics (about 1 minute behind)",
      empty: "Every lookup of the site's names. The address is usually a public resolver asking for someone, so watch the names: lookups for hosts that don't exist, ANY queries and zone transfers are the signals." },
    { key: "system", title: "System", src: "journald: systemd, sshd, sudo, kernel",
      empty: "Waiting for system messages." },
    { key: "ai", title: "AI", src: "ops.chat_events (guardrails + output checks)", ai: true,
      empty: "No AI events yet. Chat with Tucker or Athena, or run Cipher, and watch this pane." }
  ];

  var S = { since: null, rev: null, delay: 0, seen: {}, seenN: 0, world: null, lastInc: null, first: true, aiSeen: {} };
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function sv(tag, attrs, parent) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  var fmt = {};
  try {
    fmt.time = new Intl.DateTimeFormat("en-US", { timeZone: "America/New_York", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    fmt.hm = new Intl.DateTimeFormat("en-US", { timeZone: "America/New_York", hour: "numeric", minute: "2-digit" });
  } catch (e) { /* very old browser: local time below */ }
  function hms(ts) { var d = new Date(ts * 1000); return fmt.time ? fmt.time.format(d) : d.toLocaleTimeString(); }
  function hm(ts) { var d = new Date(ts * 1000); return fmt.hm ? fmt.hm.format(d) : d.toLocaleTimeString(); }

  // ------------------------------------------------------------------ intro: data flowing into the SOC for AI
  var SOURCES = [
    { t: "AI chatbots", s: "Tucker and Athena (Gemini)", l: "ai" },
    { t: "AI guardrails + outputs", s: "injection, masking, spend, citations", l: "ai" },
    { t: "Web server", s: "Apache access + error logs", l: "app" },
    { t: "App + store API", s: "identity checks, orders, tampering", l: "app" },
    { t: "Database", s: "PostgreSQL server log", l: "system" },
    { t: "Linux server", s: "systemd, SSH, sudo, kernel", l: "system" },
    { t: "Network", s: "Cloudflare, firewall, fail2ban", l: "network" }
  ];
  var OUTPUTS = [
    { t: "Threats", s: "matched to the attack library" },
    { t: "Guardrail alerts", s: "what the AI's defenses caught" },
    { t: "Incidents", s: "grouped, triaged by Albert" },
    { t: "Reports", s: "owner's nightly email" },
    { t: "Analytics", s: "OWASP, MITRE ATT&CK + ATLAS" }
  ];
  var PIPE = [
    { t: "Collector", s: "follows every log, live" },
    { t: "Attack library", s: "named signatures per log type" },
    { t: "Correlation", s: "behaviour rules, incidents" },
    { t: "Albert, AI SOC Analyst", s: "triage from labels + counts", c: "albert" },
    { t: "Human approval", s: "blocks are proposed, not done", c: "human" }
  ];

  function drawFlow() {
    var svg = $("flow");
    if (!svg || svg.childNodes.length) return;
    var defs = sv("defs", {}, svg);
    var g = sv("linearGradient", { id: "netgrad", x1: "0", x2: "1" }, defs);
    sv("stop", { offset: "0", "stop-color": "#42a5ff", "stop-opacity": ".55" }, g);
    sv("stop", { offset: "1", "stop-color": "#42a5ff", "stop-opacity": "0" }, g);
    // The internet: where visitors and attackers come from.
    sv("rect", { x: 0, y: 30, width: 26, height: 540, rx: 6, "class": "net-band fadein" }, svg);
    var nl = sv("text", { x: 18, y: 300, "class": "net-label fadein", transform: "rotate(-90 18 300)", "text-anchor": "middle" }, svg);
    nl.textContent = "THE INTERNET";

    var hub = { x: 430, y: 70, w: 340, h: 470 };
    var nodeW = 250, nodeH = 58, gap = 18, top = 40;
    SOURCES.forEach(function (n, i) {
      var y = top + i * (nodeH + gap) + 6, x = 60;
      var cy = y + nodeH / 2, tx = hub.x, ty = hub.y + 60 + i * ((hub.h - 120) / (SOURCES.length - 1));
      var d = "M" + (x + nodeW) + "," + cy + " C" + (x + nodeW + 90) + "," + cy + " " + (tx - 90) + "," + ty + " " + tx + "," + ty;
      wire(svg, d, LAYER_COLOR[n.l], i * 0.35, "w" + i);
      if (i === 0 || i === 2 || i === 6) {                   // visitors and attackers arrive from the internet
        var d2 = "M26," + cy + " L" + x + "," + cy;
        wire(svg, d2, "#42a5ff", 0.2 + i * 0.2, "in" + i, true);
      }
      var gg = sv("g", { "class": "node fadein" }, svg);
      gg.style.animationDelay = (0.15 * i) + "s";
      sv("rect", { x: x, y: y, width: nodeW, height: nodeH, rx: 12, stroke: LAYER_COLOR[n.l] }, gg);
      sv("rect", { x: x, y: y, width: 6, height: nodeH, rx: 3, fill: LAYER_COLOR[n.l] }, gg);
      var t = sv("text", { x: x + 18, y: y + 25, "class": "t1" }, gg); t.textContent = n.t;
      var s = sv("text", { x: x + 18, y: y + 44, "class": "t2" }, gg); s.textContent = n.s;
    });
    // The hub: the SOC for AI and its pipeline.
    var hg = sv("g", { "class": "hub fadein" }, svg);
    hg.style.animationDelay = "0.5s";
    sv("rect", { x: hub.x, y: hub.y, width: hub.w, height: hub.h, rx: 22, "class": "hub-box" }, hg);
    var ht = sv("text", { x: hub.x + hub.w / 2, y: hub.y + 44, "text-anchor": "middle", "class": "hub-title" }, hg);
    var a = sv("tspan", {}, ht); a.textContent = "SOC ";
    var b = sv("tspan", { "class": "for" }, ht); b.textContent = "for";
    var c = sv("tspan", {}, ht); c.textContent = " AI";
    var sy = hub.y + 66, sh = 62, sg = 16;
    PIPE.forEach(function (p, i) {
      var y = sy + i * (sh + sg);
      var pg = sv("g", { "class": "stage fadein " + (p.c || "") }, hg);
      pg.style.animationDelay = (0.8 + i * 0.25) + "s";
      sv("rect", { x: hub.x + 30, y: y, width: hub.w - 60, height: sh, rx: 10 }, pg);
      var t1 = sv("text", { x: hub.x + hub.w / 2, y: y + 26, "text-anchor": "middle" }, pg); t1.textContent = p.t;
      var t2 = sv("text", { x: hub.x + hub.w / 2, y: y + 45, "text-anchor": "middle", "class": "sub" }, pg); t2.textContent = p.s;
      if (i < PIPE.length - 1) sv("path", { d: "M" + (hub.x + hub.w / 2) + "," + (y + sh) + " L" + (hub.x + hub.w / 2) + "," + (y + sh + sg), "class": "inner" }, hg);
    });
    // Outputs.
    var ox = 940, ow = 230, oh = 62, og = 30, otop = 70;
    OUTPUTS.forEach(function (o, i) {
      var y = otop + i * (oh + og), cy = y + oh / 2;
      var fy = hub.y + 80 + i * ((hub.h - 160) / (OUTPUTS.length - 1));
      var d = "M" + (hub.x + hub.w) + "," + fy + " C" + (hub.x + hub.w + 80) + "," + fy + " " + (ox - 80) + "," + cy + " " + ox + "," + cy;
      wire(svg, d, "#ff5252", 1.2 + i * 0.3, "o" + i);
      var og2 = sv("g", { "class": "out fadein" }, svg);
      og2.style.animationDelay = (1.4 + i * 0.2) + "s";
      sv("rect", { x: ox, y: y, width: ow, height: oh, rx: 12 }, og2);
      var t1 = sv("text", { x: ox + 16, y: y + 27, "class": "t1" }, og2); t1.textContent = o.t;
      var t2 = sv("text", { x: ox + 16, y: y + 46, "class": "t2" }, og2); t2.textContent = o.s;
    });
  }

  function wire(svg, d, color, delay, id, short) {
    sv("path", { d: d, "class": "wire-base", stroke: color }, svg);
    var w = sv("path", { d: d, "class": "wire", stroke: color, id: "flow-" + id }, svg);
    w.style.animationDelay = (-delay) + "s";
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    // Packets of data travelling along the wire.
    for (var k = 0; k < (short ? 1 : 2); k++) {
      // At 0,0 (the motion path supplies the position) and hidden until its motion starts.
      var dot = sv("circle", { r: short ? 3 : 4, fill: color, cx: 0, cy: 0, visibility: "hidden" }, svg);
      var begin = (delay + k * 1.3) + "s";
      sv("set", { attributeName: "visibility", to: "visible", begin: begin }, dot);
      var am = sv("animateMotion", { dur: (short ? 1.4 : 2.6) + "s", repeatCount: "indefinite", begin: begin }, dot);
      sv("mpath", { href: "#flow-" + id }, am);
    }
  }

  function showIntro(force) {
    var box = $("intro");
    var seen = false;
    try { seen = sessionStorage.getItem("soc_intro_seen") === "1"; } catch (e) { /* storage blocked: show it */ }
    if (seen && !force) return;
    if (!force && /[?&]tour=/.test(location.search)) return;     // arriving on the guided tour: Albert introduces the page instead
    drawFlow();
    box.hidden = false;
    box.classList.remove("out");
    $("intro-go").focus();
  }
  function hideIntro() {
    var box = $("intro");
    if (box.hidden) return;
    box.classList.add("out");
    try { sessionStorage.setItem("soc_intro_seen", "1"); } catch (e) { /* fine */ }
    setTimeout(function () { box.hidden = true; }, 600);
  }

  // ------------------------------------------------------------------ world map
  function drawMap(world) {
    var svg = $("map");
    for (var lon = -150; lon <= 180; lon += 30) sv("path", { d: "M" + ((lon + 180) / 360 * 1000) + ",0 V470", "class": "grat" }, svg);
    [60, 30, 0, -30].forEach(function (lat) { var y = (84 - lat) / 141 * 470; sv("path", { d: "M0," + y + " H1000", "class": "grat" }, svg); });
    var land = sv("g", { id: "land" }, svg);
    world.countries.forEach(function (c) { sv("path", { d: c.d, "class": "land", "data-cc": c.cc }, land); });
    sv("g", { id: "arcs" }, svg);
    sv("g", { id: "dots" }, svg);
    var hg = sv("g", {}, svg);
    sv("circle", { cx: HOME[0], cy: HOME[1], r: 9, "class": "home-ring" }, hg);
    sv("circle", { cx: HOME[0], cy: HOME[1], r: 4.5, "class": "home" }, hg);
    var t = sv("text", { x: HOME[0] + 10, y: HOME[1] + 16 }, hg); t.textContent = "TPP";
  }

  // Map position: Cloudflare's coordinates (rounded to whole degrees on the server) when the event has them,
  // otherwise the country's center. Same equirectangular frame as the map (84N to 57S).
  function where(ll, cc) {
    if (ll && S.world) return [Math.round((ll[1] + 180) / 360 * S.world.w), Math.round((84 - ll[0]) / 141 * S.world.h)];
    return S.world ? S.world.centers[cc] : null;
  }
  function mapDots(points, countries) {
    var g = $("dots");
    if (!g || !S.world) return;
    while (g.firstChild) g.removeChild(g.firstChild);
    var hot = {};
    (countries || []).forEach(function (c) {          // events with no coordinates: one dot on the country
      var p = S.world.centers[c.cc];
      if (!p) return;
      var r = Math.min(12, 3 + Math.sqrt(c.events) * 1.1);
      sv("circle", { cx: p[0], cy: p[1], r: r, "class": c.attacks ? "dot-att" : "dot-vis" }, g);
      if (c.attacks) hot[c.cc] = 1;
    });
    (points || []).forEach(function (c) {             // where Cloudflare places the visitor (about 100 km)
      var p = where(c.ll);
      var r = Math.min(10, 2.5 + Math.sqrt(c.events) * 1.1);
      sv("circle", { cx: p[0], cy: p[1], r: r, "class": c.attacks ? "dot-att" : "dot-vis" }, g);
    });
    var land = document.querySelectorAll("#land path");
    for (var i = 0; i < land.length; i++) land[i].classList.toggle("hot", !!hot[land[i].getAttribute("data-cc")]);
  }

  // A missile from the attacker's country to TPP, WarGames style: the arc draws itself behind a glowing warhead,
  // flashes on impact, then fades. Visitors get a calm blue arc. At most 14 in flight so a flood stays readable.
  var inFlight = 0;
  function arc(e, kind) {
    var g = $("arcs");
    if (!g || !S.world || inFlight >= 14) return;
    var p = where(e.ll, e.cc);
    if (!p) return;
    var dx = HOME[0] - p[0], dist = Math.sqrt(dx * dx + (HOME[1] - p[1]) * (HOME[1] - p[1]));
    var mx = (p[0] + HOME[0]) / 2, my = Math.min(p[1], HOME[1]) - Math.max(40, dist * 0.45);
    var d = "M" + p[0] + "," + p[1] + " Q" + mx + "," + my + " " + HOME[0] + "," + HOME[1];
    var trail = sv("path", { d: d, "class": "missile-trail " + kind }, g);
    var len = trail.getTotalLength();
    trail.style.strokeDasharray = len + " " + len;
    trail.style.strokeDashoffset = len;
    var head = sv("circle", { r: kind === "att" ? 4.5 : 3, "class": "warhead " + kind }, g);
    var launch = sv("circle", { cx: p[0], cy: p[1], r: 6, "class": "pulse " + kind }, g);
    var dur = Math.min(2600, 900 + dist * 2.4), t0 = null;
    inFlight++;
    function step(now) {
      if (t0 === null) t0 = now;
      var k = Math.min(1, (now - t0) / dur), e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      var pt = trail.getPointAtLength(len * e);
      head.setAttribute("cx", pt.x); head.setAttribute("cy", pt.y);
      trail.style.strokeDashoffset = len * (1 - e);
      if (k < 1) { requestAnimationFrame(step); return; }
      g.removeChild(head);
      var boom = sv("circle", { cx: HOME[0], cy: HOME[1], r: 6, "class": "impact " + kind }, g);
      trail.classList.add("fade");
      setTimeout(function () { [trail, boom, launch].forEach(function (n) { if (n.parentNode) g.removeChild(n); }); inFlight--; }, 1600);
    }
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      trail.style.strokeDashoffset = 0; g.removeChild(head);
      setTimeout(function () { [trail, launch].forEach(function (n) { if (n.parentNode) g.removeChild(n); }); inFlight--; }, 1500);
      return;
    }
    requestAnimationFrame(step);
  }

  // ------------------------------------------------------------------ panels
  function kpis(k) {
    var box = $("kpis");
    var tiles = [
      ["events", "events, last 24 h", "#8fa8ff"], ["attacks", "attacks matched", "#ff5252"],
      ["ai_guardrail", "AI guardrail + output hits", "#c77dff"], ["attack_sources", "attacking sources", "#ff7a45"],
      ["visitors", "real visitors", "#42a5ff"], ["incidents", "incidents", "#ffcc33"], ["held_pct", "attacks held", "#3ddc84"]
    ];
    tiles.forEach(function (t) {
      var id = "kpi-" + t[0], tile = $(id);
      if (!tile) {
        tile = el("div", "kpi"); tile.id = id; tile.style.setProperty("--accent", t[2]);
        tile.appendChild(el("b", null, "0")); tile.appendChild(el("span", null, t[1]));
        box.appendChild(tile);
      }
      var v = k[t[0]] == null ? "-" : (t[0] === "held_pct" ? k[t[0]] + "%" : Number(k[t[0]]).toLocaleString());
      var b = tile.querySelector("b");
      if (b.textContent !== v) { b.textContent = v; tile.classList.remove("flash"); void tile.offsetWidth; tile.classList.add("flash"); }
    });
  }

  function bars(id, rows, color) {
    var box = $(id);
    box.textContent = "";
    if (!rows || !rows.length) { box.appendChild(el("div", "empty", "Nothing yet.")); return; }
    var max = Math.max.apply(null, rows.map(function (r) { return r.count; }));
    rows.forEach(function (r) {
      var row = el("div", "bar-row");
      var lbl = el("span", "lbl", r.name); lbl.title = r.name;
      var f = el("i", "fill"); f.style.width = Math.max(4, 100 * r.count / max) + "%"; f.style.setProperty("--c", r.color || color);
      lbl.appendChild(f);
      row.appendChild(lbl); row.appendChild(el("span", "n", String(r.count)));
      box.appendChild(row);
    });
  }

  function eventItem(e, compact) {
    var li = el("li", "st-" + (e.stage || "identify") + " new");
    if (e.owasp) li.dataset.owasp = e.owasp.split(" ")[0].split(":")[0];     // e.g. "LLM01", for the heat-map filter
    if (e.mitre && e.mitre.length) li.dataset.mitre = " " + e.mitre.map(function (m) { return m.split(" ")[0]; }).join(" ") + " ";
    var r1 = el("span", "row1");
    r1.appendChild(el("time", null, hms(e.ts)));
    var p = el("span", "pill " + e.layer, LAYER[e.layer] || e.layer); r1.appendChild(p);
    r1.appendChild(el("span", "sev " + e.severity, e.severity));
    r1.appendChild(el("span", "nm", e.name));
    li.appendChild(r1);
    if (e.detail) li.appendChild(el("span", "det", e.detail));
    var meta = [e.source, e.ip, e.geo, e.net ? netLabel(e.net, e.org) : null, e.id ? e.sig : null].filter(Boolean);
    if (!compact) { if (e.owasp) meta.push(e.owasp); if (e.mitre && e.mitre.length) meta.push(e.mitre[0]); }
    else if (e.owasp) meta.push(e.owasp);
    li.appendChild(el("span", "meta", meta.join(" · ")));
    return li;
  }

  var NET_LABEL = { cloud: "Cloud / hosting", tor: "Tor", isp: "ISP or business" };
  function netLabel(net, org) { return (NET_LABEL[net] || net) + (org && net === "cloud" ? " (" + org + ")" : ""); }

  // Analyst time saved: the SOC's code and Albert triaged these, at an ASSUMED number of minutes each (shown as such).
  function savedTile(sv) {
    var box = $("kpis"); if (!box || !sv) return;
    var tile = $("kpi-saved");
    if (!tile) {
      tile = el("div", "kpi"); tile.id = "kpi-saved"; tile.style.setProperty("--accent", "#2de2e6");
      tile.appendChild(el("b", null, "0")); tile.appendChild(el("span", null, "analyst hours saved*"));
      box.appendChild(tile);
    }
    var h = sv.minutes / 60, v = h < 10 ? (Math.round(h * 10) / 10).toString() : Math.round(h).toLocaleString();
    tile.querySelector("b").textContent = v;
    var fn = $("saved-note");
    if (fn) fn.textContent = "* An estimate, not a measurement: it assumes a person would spend " + sv.per_event + " min looking at each of the "
      + Number(sv.events).toLocaleString() + " attack events by hand and " + sv.per_incident + " min triaging and writing up each of the "
      + sv.incidents + " incidents. The SOC's code and Albert did that work.";
  }

  // Attack sources by the kind of network they came from (Cloudflare's network number, ASN).
  function netChips(nets) {
    var box = $("nets"); if (!box) return;
    box.textContent = "";
    var keys = ["cloud", "isp", "tor"].filter(function (k) { return nets && nets[k]; });
    if (!keys.length) { box.appendChild(el("span", "empty", "Network type shows once sources arrive with Cloudflare's network number.")); return; }
    box.appendChild(el("span", "nets-lbl", "Attack sources by network:"));
    keys.forEach(function (k) { box.appendChild(el("span", "netchip " + k, NET_LABEL[k] + " · " + nets[k])); });
  }

  // MITRE ATT&CK and ATLAS as a matrix: one column per tactic in kill-chain order; a click filters the event stream.
  function matrix(cols) {
    var box = $("mitre-matrix"); if (!box) return;
    box.textContent = "";
    if (!cols || !cols.length) { box.appendChild(el("div", "empty", "Nothing mapped yet.")); return; }
    var max = 1;
    cols.forEach(function (c) { c.techniques.forEach(function (t) { max = Math.max(max, t.count); }); });
    cols.forEach(function (c) {
      var col = el("div", "mcol");
      col.appendChild(el("h5", null, c.tactic));
      col.appendChild(el("small", null, c.total.toLocaleString() + " hits"));
      c.techniques.forEach(function (t) {
        var b = el("button", "mcell" + (t.atlas ? " atlas" : "") + (S.mfilter === t.id ? " on" : ""));
        b.type = "button"; b.setAttribute("aria-pressed", S.mfilter === t.id ? "true" : "false");
        b.style.setProperty("--h", (0.2 + 0.8 * t.count / max).toFixed(2));
        b.title = t.id + " " + t.name + (t.atlas ? " (ATLAS, AI-specific)" : " (ATT&CK)");
        b.appendChild(el("b", null, t.id)); b.appendChild(el("span", null, t.name)); b.appendChild(el("i", null, String(t.count)));
        b.addEventListener("click", function () { S.mfilter = S.mfilter === t.id ? null : t.id; filterStream(); matrix(cols); });
        col.appendChild(b);
      });
      box.appendChild(col);
    });
    var st = $("mfilter-note");
    if (st) {
      var shown = S.mfilter ? Array.prototype.filter.call($("stream").children, function (li) { return !li.hidden; }).length : 0;
      st.textContent = !S.mfilter ? "" : shown ? "Event stream filtered to " + S.mfilter + ". Click it again to clear."
        : "None of " + S.mfilter + "'s hits are among the " + $("stream").children.length + " newest events in the stream (the matrix counts the last 24 hours). New ones will show as they arrive. Click it again to clear.";
    }
  }
  function filterStream() {
    Array.prototype.forEach.call($("stream").children, function (li) {
      li.hidden = !!(S.mfilter && (!li.dataset || !li.dataset.mitre || li.dataset.mitre.indexOf(" " + S.mfilter + " ") < 0));
    });
  }

  // The last hour as a flow: log source -> kind of attack -> what happened. Band width = number of attacks.
  var OUT_COLOR = { "Stopped": "#3ddc84", "Got through": "#ff5252", "Logged": "#ffcc33" };
  function flow(f) {
    var svg = $("flow1h"), note = $("flow-note"); if (!svg) return;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    if (!f || !f.total) { note.textContent = "A quiet hour: no attacks in the last 60 minutes."; return; }
    note.textContent = f.total.toLocaleString() + " attack" + (f.total === 1 ? "" : "s") + " in the last hour.";
    var W = 900, H = 320, colX = [4, 443, 882], bw = 14, gap = 10;
    var cols = [{}, {}, {}];
    f.links.forEach(function (l) { for (var i = 0; i < 3; i++) cols[i][l[i]] = (cols[i][l[i]] || 0) + l[3]; });
    var pos = cols.map(function (c, ci) {
      var keys = Object.keys(c).sort(function (a, b) { return c[b] - c[a]; }), n = keys.length;
      // Every node gets room for its label (18 px), the rest of the height is shared by count; bands use each node's own scale.
      var MIN = 18, room = Math.max(0, H - gap * (n - 1) - MIN * n), tot = keys.reduce(function (a, k) { return a + c[k]; }, 0), y = 0, out = {};
      keys.forEach(function (k) { var h = MIN + room * c[k] / tot; out[k] = { y: y, h: h, used: 0, usedIn: 0, scale: h / c[k] }; y += h + gap; });
      return out;
    });
    var tip = function (node, text) { var t = sv("title", {}, node); t.textContent = text; };
    // bands, middle-out so each node's bands stack in order
    [[0, 1], [1, 2]].forEach(function (pair) {
      var agg = {};
      f.links.forEach(function (l) { var k = l[pair[0]] + "" + l[pair[1]]; agg[k] = (agg[k] || 0) + l[3]; });
      Object.keys(agg).sort(function (a, b) { return agg[b] - agg[a]; }).forEach(function (k) {
        var p = k.split(""), a = pos[pair[0]][p[0]], b = pos[pair[1]][p[1]], v = agg[k];
        var ha = v * a.scale, hb = v * b.scale;
        var y0 = a.y + a.used + ha / 2, y1 = b.y + b.usedIn + hb / 2;
        a.used += ha; b.usedIn += hb;
        var x0 = colX[pair[0]] + bw, x1 = colX[pair[1]], mx = (x0 + x1) / 2;
        var color = pair[1] === 2 ? OUT_COLOR[p[1]] : "#8fa8ff";
        var path = sv("path", { d: "M" + x0 + " " + y0 + " C" + mx + " " + y0 + " " + mx + " " + y1 + " " + x1 + " " + y1,
          stroke: color, "stroke-width": Math.max(1.5, Math.min(ha, hb)), fill: "none", "stroke-opacity": 0.45, class: "fband" }, svg);
        tip(path, p[0] + " → " + p[1] + ": " + v);
      });
    });
    pos.forEach(function (c, ci) {
      Object.keys(c).forEach(function (k) {
        var n = c[k];
        var r = sv("rect", { x: colX[ci], y: n.y, width: bw, height: n.h, rx: 4, fill: ci === 2 ? OUT_COLOR[k] : ci === 1 ? "#2de2e6" : "#c77dff" }, svg);
        tip(r, k + ": " + cols[ci][k]);
        var tx = sv("text", { x: ci === 2 ? colX[ci] - 8 : colX[ci] + bw + 8, y: n.y + n.h / 2 + 5, "text-anchor": ci === 2 ? "end" : "start", class: "flbl" }, svg);
        tx.textContent = k + " · " + cols[ci][k];
      });
    });
  }

  // The incident drill-down: a kill-chain swimlane (one lane per tactic, each event a dot colored by its stage), what
  // happened to every step, Albert's reasoning and the response status. Labels only, nothing the public page hides.
  var D = { open: false, inc: null, back: null };
  function drawerOpen(i, from) {
    D.open = true; D.inc = i; D.back = from || null;
    $("drawer").hidden = false; document.body.classList.add("noscroll");
    drawerDraw(i); $("drawer-close").focus();
  }
  function drawerClose() {
    D.open = false; $("drawer").hidden = true; document.body.classList.remove("noscroll");
    if (D.back && D.back.focus) D.back.focus();
  }
  function drawerDraw(i) {
    $("drawer-title").textContent = i.title;
    var meta = $("drawer-meta"); meta.textContent = "";
    meta.appendChild(el("span", "sev " + i.severity, i.severity));
    meta.appendChild(document.createTextNode(" " + hm(i.opened) + " to " + hm(i.last) + " ET · " + i.status + " · " + i.count + " events" + (i.tag ? " · source #" + i.tag : "")));
    if (i.net) meta.appendChild(el("span", "netchip " + i.net[0], netLabel(i.net[0], i.net[1])));
    var lc = $("drawer-lc"); lc.textContent = "";
    ["identify", "contain", "eradicate", "recover"].forEach(function (s) { lc.appendChild(el("span", s + ((i.stages || []).indexOf(s) >= 0 ? " on" : ""), s)); });
    swim(i);
    var out = $("drawer-out"); out.textContent = "";
    Object.keys(i.outcomes || {}).sort(function (a, b) { return i.outcomes[b] - i.outcomes[a]; }).forEach(function (k) {
      out.appendChild(el("span", "chip", k + " ×" + i.outcomes[k]));
    });
    var maps = $("drawer-maps"); maps.textContent = "";
    (i.techniques || []).forEach(function (t) { maps.appendChild(el("span", "chip", t[0] + " ×" + t[1])); });
    (i.mitre || []).forEach(function (t) { maps.appendChild(el("span", "chip" + (t.indexOf("AML.") === 0 ? " atlas" : ""), t)); });
    (i.owasp || []).forEach(function (t) { maps.appendChild(el("span", "chip", t)); });
    var tm = [];
    if (i.ttd != null) tm.push("detected in " + dur(i.ttd));
    if (i.tt_triage != null) tm.push("triaged by Albert in " + dur(i.tt_triage));
    if (i.tt_eradicate != null) tm.push("source removed in " + dur(i.tt_eradicate));
    $("drawer-time").textContent = tm.length ? "⏱ " + tm.join(" · ") : "";
    var nb = $("drawer-note"); nb.textContent = "";
    if (i.note && i.note.assessment) {
      var p1 = el("p"); p1.appendChild(el("strong", null, "Albert: "));
      if (i.note.ai) { p1.appendChild(el("span", "ai-mark", "AI")); p1.appendChild(document.createTextNode(" ")); }
      else p1.appendChild(document.createTextNode("(plain facts, no AI) "));
      p1.appendChild(document.createTextNode(i.note.assessment)); nb.appendChild(p1);
      if (i.note.thoughts && i.note.thoughts.length) {
        var ol = el("ol", "thoughts"); i.note.thoughts.forEach(function (t) { ol.appendChild(el("li", null, t)); }); nb.appendChild(ol);
      }
      if (i.note.next_step) nb.appendChild(el("p", null, "Next step: " + i.note.next_step));
    } else nb.appendChild(el("p", null, "Albert hasn't written a note for this one yet."));
    var rs = $("drawer-resp"); rs.textContent = "";
    var acts = (S.actions || []).filter(function (a) { return a.target && a.target === i.ip; });
    if (!acts.length) rs.appendChild(el("p", null, i.status === "contained" ? "No response needed: the defenses held." : "No response action filed."));
    acts.forEach(function (a) { var p = el("p"); p.appendChild(el("span", "st " + a.status, STATUS_TEXT[a.status] || a.status)); p.appendChild(document.createTextNode(" #" + a.id + " block " + a.target)); rs.appendChild(p); });
  }
  function swim(i) {
    var svg = $("swim"); while (svg.firstChild) svg.removeChild(svg.firstChild);
    var chain = i.chain || [];
    if (!chain.length) return;
    var lanes = [];
    chain.forEach(function (e) { if (lanes.indexOf(e.tactic) < 0) lanes.push(e.tactic); });
    var ORDER = ["Reconnaissance", "Initial Access", "AI Model Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
                 "Credential Access", "Discovery", "Collection", "Command and Control", "Exfiltration", "Impact", "Other"];
    lanes.sort(function (a, b) { return ORDER.indexOf(a) - ORDER.indexOf(b); });
    var W = 900, L = 170, lh = 34, H = lanes.length * lh + 30;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    var t0 = chain[0].t, t1 = Math.max(chain[chain.length - 1].t, t0 + 1);
    lanes.forEach(function (ln, k) {
      sv("rect", { x: 0, y: k * lh, width: W, height: lh - 4, rx: 6, fill: k % 2 ? "#0d1a33" : "#0a1529" }, svg);
      var tx = sv("text", { x: 8, y: k * lh + lh / 2 + 2, class: "slbl" }, svg); tx.textContent = ln;
    });
    chain.forEach(function (e) {
      var x = L + (W - L - 14) * (e.t - t0) / (t1 - t0), y = lanes.indexOf(e.tactic) * lh + (lh - 4) / 2;
      var c = sv("circle", { cx: x, cy: y, r: e.severity === "critical" ? 7 : e.severity === "high" ? 6 : 5, fill: STAGE_COLOR[e.stage] || "#fff",
                             stroke: e.outcome === "reached the app" || e.outcome === "server error" ? "#ff5252" : "#05101f", "stroke-width": 2 }, svg);
      var t = sv("title", {}, c); t.textContent = hms(e.t) + " · " + e.name + " (" + e.sig + ") · " + (e.outcome || e.stage);
    });
    var ax = H - 10;
    [[t0, "start"], [t1, "end"]].forEach(function (p) {
      var tx = sv("text", { x: p[1] === "start" ? L : W - 4, y: ax + 6, "text-anchor": p[1], class: "slbl" }, svg); tx.textContent = hms(p[0]);
    });
    if ((i.count || 0) > chain.length) {
      var tx = sv("text", { x: (L + W) / 2, y: ax + 6, "text-anchor": "middle", class: "slbl" }, svg);
      tx.textContent = "first 20 and last 40 of " + i.count + " events";
    }
  }

  function dur(s) {
    s = Math.max(0, Math.round(s * 10) / 10);
    return s < 60 ? s + " s" : s < 3600 ? Math.round(s / 60) + " min" : Math.round(s / 360) / 10 + " h";
  }

  // The SOC-for-AI scorecard: what the AI's own defenses did, and how the AI analyst did.
  function aiKpis(k) {
    var box = $("ai-kpis"); if (!box) return;
    box.textContent = "";
    [["injections_blocked", "prompt injections blocked before the AI"], ["outputs_masked", "AI answers masked (card, SSN, secret)"],
     ["spend_guardrails", "spend and rate guardrails fired"], ["ai_hunting", "probes hunting for AI APIs"],
     ["albert_pass_pct", "of Albert's notes passed his own guardrails"], ["median_ttd", "median time to detect an incident"]].forEach(function (t) {
      var v = k[t[0]];
      var s = v == null ? "-" : t[0] === "albert_pass_pct" ? v + "%" : t[0] === "median_ttd" ? dur(v) : Number(v).toLocaleString();
      var d = el("div", "ai-kpi"); d.appendChild(el("b", null, s)); d.appendChild(el("span", null, t[1])); box.appendChild(d);
    });
  }

  // OWASP LLM Top 10 heat map: one box per category (names from the attack library), shaded by hits; a click filters
  // the AI verdict stream to that category.
  function heat(rows) {
    S.heatRows = rows;
    var box = $("ai-owasp"); if (!box || !S.llm) return;
    var counts = {}; (rows || []).forEach(function (r) { counts[r.name.split(" ")[0].split(":")[0]] = r.count; });
    var max = Math.max.apply(null, [1].concat(Object.keys(counts).map(function (k) { return counts[k]; })));
    box.textContent = "";
    S.llm.forEach(function (c) {
      var n = counts[c.code] || 0;
      var b = el("button", "hcell" + (S.filter === c.code ? " on" : "") + (n ? "" : " zero"));
      b.type = "button"; b.setAttribute("aria-pressed", S.filter === c.code ? "true" : "false");
      b.style.setProperty("--h", n ? (0.25 + 0.75 * n / max).toFixed(2) : "0");
      b.appendChild(el("b", null, c.code)); b.appendChild(el("span", null, c.name)); b.appendChild(el("i", null, n ? String(n) : "0"));
      b.addEventListener("click", function () { S.filter = S.filter === c.code ? null : c.code; filterAi(); heat(rows); });
      box.appendChild(b);
    });
  }
  function filterAi() {
    Array.prototype.forEach.call($("ai-stream").children, function (li) {
      li.hidden = !!(S.filter && li.dataset && li.dataset.owasp && li.dataset.owasp !== S.filter) || !!(S.filter && li.dataset && !li.dataset.owasp);
    });
  }

  function push(listId, node, max) {
    var list = $(listId);
    var emp = list.querySelector(".empty"); if (emp) emp.remove();
    if (listId === "stream" && S.mfilter && (!node.dataset.mitre || node.dataset.mitre.indexOf(" " + S.mfilter + " ") < 0)) node.hidden = true;
    list.insertBefore(node, list.firstChild);
    while (list.children.length > max) list.removeChild(list.lastChild);
  }

  function logPanes() {
    var wall = $("logwall");
    PANES.forEach(function (p) {
      var pane = el("div", "pane" + (p.ai ? " ai-pane" : ""));
      var h = el("div", "pane-h");
      var left = el("span");
      var lights = el("span", "lights"); lights.appendChild(el("i")); lights.appendChild(el("i")); lights.appendChild(el("i"));
      left.appendChild(lights); left.appendChild(document.createTextNode(p.title + " log"));
      h.appendChild(left); h.appendChild(el("span", "src", p.src));
      var pre = el("pre"); pre.id = "log-" + p.key; pre.tabIndex = 0;
      pre.setAttribute("aria-label", p.title + " log lines");
      pane.appendChild(h); pane.appendChild(pre);
      var note = el("div", "note", p.empty); note.id = "lognote-" + p.key;
      pane.appendChild(note);
      wall.appendChild(pane);
    });
  }

  function logLine(pane, x) {
    var pre = $("log-" + pane);
    if (!pre) return;
    var note = $("lognote-" + pane); if (note && pane !== "firewall") note.hidden = true;
    var atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 30;
    var s = el("span", "new" + (x.st ? " st-" + x.st : ""), x.t);
    if (x.sig) s.title = x.sig + " (" + x.sev + ")";
    pre.appendChild(s);
    while (pre.children.length > MAX_LINES) pre.removeChild(pre.firstChild);
    if (atBottom || S.first) pre.scrollTop = pre.scrollHeight;
  }

  var KIND_LABEL = { pickup: "picked up", lookup: "looked up", thought: "thinking", assessment: "assessment", next_step: "next step",
                     proposal: "proposal", decision: "human decision", guardrail: "guardrail", fallback: "fallback", facts: "facts", skip: "skipped", watch: "watching" };
  function albertItem(x) {
    var li = el("li", "k-" + x.kind + " new");
    li.appendChild(el("time", null, hms(x.ts)));
    li.appendChild(el("span", "tagk", KIND_LABEL[x.kind] || x.kind));
    if (x.ai) { li.appendChild(el("span", "ai-mark", "AI")); li.appendChild(document.createTextNode(" ")); }
    li.appendChild(document.createTextNode(x.text));
    return li;
  }

  var STAGE_WHY = { eradicate: "Eradicate stays dim until a source is actually removed: a fail2ban ban, Cipher's block rule, or a Cloudflare block the owner approves.",
                    recover: "Recover lights once the site is reset, patched or restarted after the incident.",
                    contain: "Contain lights when a defense stopped the attack or it hit nothing usable." };
  function lightIR(stages, title) {
    var note = $("ir-note");
    if (note) {
      if (!stages) note.textContent = "No incident right now: the key shows the four stages events are colored by.";
      else {
        var dim = ["contain", "eradicate", "recover"].filter(function (s) { return stages.indexOf(s) < 0; });
        note.textContent = "Lit: the stages reached by \u201c" + title + "\u201d. " + dim.map(function (s) { return STAGE_WHY[s]; }).join(" ");
      }
    }
    var steps = document.querySelectorAll("#ir .ir-step");
    for (var i = 0; i < steps.length; i++) {
      var k = steps[i].classList[1];
      var on = !stages || stages.indexOf(k) >= 0;
      steps[i].classList.toggle("lit", !!stages && on);
      steps[i].classList.toggle("dim", !!stages && !on);
    }
  }

  function incidents(list) {
    var box = $("incidents"), more = $("inc-more");
    box.textContent = "";
    // The 6 most recent show; the rest are one click away (25 full cards made a phone page 18,000 pixels tall).
    if (more) {
      more.hidden = !list || list.length <= 6 || !box.classList.contains("clamp");
      more.textContent = "Show all " + (list ? list.length : 0) + " incidents";
      if (!more.dataset.wired) {
        more.dataset.wired = "1";
        more.addEventListener("click", function () { box.classList.remove("clamp"); more.hidden = true; });
      }
    }
    if (!list || !list.length) { box.appendChild(el("div", "empty", "No incidents in the last 24 hours. Single blocked probes are events, not incidents.")); lightIR(null); return; }
    list.forEach(function (i, n) {
      var c = el("article", "inc " + i.severity);
      var r1 = el("div", "row1");
      r1.appendChild(el("span", "sev " + i.severity, i.severity));
      r1.appendChild(document.createTextNode(" " + hm(i.opened) + " to " + hm(i.last) + " ET · " + i.status + (i.tag ? " · source #" + i.tag : "")));
      c.appendChild(r1);
      c.appendChild(el("h4", null, i.title));
      var lc = el("div", "lc");
      ["identify", "contain", "eradicate", "recover"].forEach(function (s) {
        lc.appendChild(el("span", s + ((i.stages || []).indexOf(s) >= 0 ? " on" : ""), s));
      });
      c.appendChild(lc);
      var chips = el("div", "chips");
      (i.techniques || []).forEach(function (t) { chips.appendChild(el("span", "chip", t[0] + " ×" + t[1])); });
      (i.tactics || []).forEach(function (t) { chips.appendChild(el("span", "chip", "MITRE: " + t)); });
      (i.owasp || []).forEach(function (t) { chips.appendChild(el("span", "chip", t)); });
      if (i.net) chips.appendChild(el("span", "chip netchip " + i.net[0], netLabel(i.net[0], i.net[1])));
      c.appendChild(chips);
      var tm = [];
      if (i.ttd != null) tm.push("detected in " + dur(i.ttd));
      if (i.tt_triage != null) tm.push("triaged by Albert in " + dur(i.tt_triage));
      if (i.tt_eradicate != null) tm.push("source removed in " + dur(i.tt_eradicate));
      if (tm.length) c.appendChild(el("p", "timing", "\u23F1 " + tm.join(" \u00b7 ")));
      if (i.note && i.note.assessment) {
        var note = el("div", "note");
        var p1 = el("p");
        var who = el("strong", null, "Albert: ");
        p1.appendChild(who);
        if (i.note.ai) { p1.appendChild(el("span", "ai-mark", "AI")); p1.appendChild(document.createTextNode(" ")); }
        else p1.appendChild(document.createTextNode("(plain facts, no AI) "));
        p1.appendChild(document.createTextNode(i.note.assessment));
        note.appendChild(p1);
        if (i.note.next_step) note.appendChild(el("p", null, "Next step: " + i.note.next_step));
        c.appendChild(note);
      }
      var dd = el("button", "bar-btn dd-btn", "Drill down: kill chain →"); dd.type = "button";
      dd.addEventListener("click", function () { drawerOpen(i, dd); });
      c.appendChild(dd);
      box.appendChild(c);
      if (n === 0) lightIR(i.stages, i.title);
    });
  }

  var STATUS_TEXT = { proposed: "awaiting the owner", approved: "approved, applying", active: "blocked at Cloudflare",
                      denied: "owner said no", lift_requested: "lifting", removed: "lifted", expired: "expired", failed: "failed" };
  function responses(list) {
    S.actions = list;
    var waiting = list.filter(function (a) { return a.status === "proposed"; }).length, ob = $("owner-btn");
    if (ob) { ob.textContent = "\ud83d\udd12 Admin login" + (waiting ? " \u00b7 " + waiting + " awaiting" : ""); ob.classList.toggle("waiting", !!waiting); }
    var box = $("responses"), ol = $("resp-list");
    if (!box) return;
    box.hidden = !list.length;
    ol.textContent = "";
    list.slice(0, 6).forEach(function (a) {
      var li = el("li");
      li.appendChild(el("span", "st " + a.status, STATUS_TEXT[a.status] || a.status));
      li.appendChild(document.createTextNode("#" + a.id + " block " + a.target + " \u00b7 " + hm(a.created) + " ET"));
      ol.appendChild(li);
    });
  }

  function timeline(t) {
    var svg = $("timeline");
    if (!t || !t.length) return;
    svg.textContent = "";
    var W = 600, H = 220, L = 46, B = 26, bw = (W - L) / t.length;
    var max = Math.max(1, Math.max.apply(null, t.map(function (b) { return b.ai + b.app + b.system + b.network; })));
    sv("line", { x1: L, y1: H - B, x2: W, y2: H - B, "class": "axis" }, svg);
    // Y axis: events per 15 minutes, with the top and the middle marked.
    [[max, 6], [Math.round(max / 2), (H - B + 6) / 2]].forEach(function (g) {
      if (g[1] !== 6) sv("line", { x1: L, y1: g[1], x2: W, y2: g[1], "class": "grid" }, svg);
      var tx = sv("text", { x: L - 6, y: g[1] + 11, "text-anchor": "end" }, svg); tx.textContent = String(g[0]);
    });
    var zx = sv("text", { x: L - 6, y: H - B + 4, "text-anchor": "end" }, svg); zx.textContent = "0";
    t.forEach(function (b, i) {
      var y = H - B;
      ["network", "app", "system", "ai"].forEach(function (k) {
        if (!b[k]) return;
        var h = (H - B - 6) * b[k] / max;
        y -= h;
        sv("rect", { x: L + i * bw + 0.5, y: y, width: Math.max(1, bw - 1), height: h, fill: LAYER_COLOR[k] }, svg);
      });
    });
    [["24h ago", L, "start"], ["12h", L + (W - L) / 2, "middle"], ["now", W, "end"]].forEach(function (a) {
      var x = sv("text", { x: a[1], y: H - 4, "text-anchor": a[2] }, svg); x.textContent = a[0];
    });
    var lg = $("tl-legend");
    if (!lg.children.length) Object.keys(LAYER).forEach(function (k) {
      var s = el("span"); var i = el("i"); i.style.background = LAYER_COLOR[k]; s.appendChild(i); s.appendChild(document.createTextNode(LAYER[k])); lg.appendChild(s);
    });
  }

  function health(h) {
    var ul = $("health");
    ul.textContent = "";
    var NAMES = { apache_access: "Apache access", web_access: "Apache access", apache_error: "Apache errors", web_error: "Apache errors",
                  chat_events: "AI + app events", cloudflare: "Cloudflare edge", cloudflare_dns: "Cloudflare DNS", journald: "Journal (system, SSH, firewall)", journal: "Journal", fail2ban: "fail2ban", postgres: "PostgreSQL",
                  gcp_firewall: "Google Cloud firewall", access_logins: "Cloudflare Access sign-ins", responses: "Response actions" };
    var done = {};
    Object.keys(h || {}).forEach(function (k) {
      var name = NAMES[k] || k;
      if (done[name]) return;
      done[name] = 1;
      var li = el("li", /unavailable|error|fail/i.test(h[k]) ? "bad" : (/empty|not connected/i.test(h[k]) ? "idle" : ""), name + ": " + h[k]);
      ul.appendChild(li);
    });
  }

  function status(f) {
    var live = document.querySelector(".live");
    var d = f.delay_seconds || 0;
    S.delay = d;
    live.textContent = "";
    live.appendChild(el("span", "dot"));
    var down = !!(f.offline || f.stale);
    live.appendChild(document.createTextNode(down ? " PAUSED" : d ? " DELAYED · " + (d >= 120 ? Math.round(d / 60) + " min" : d + " s") : " REAL TIME"));
    live.classList.toggle("rt", !d && !down);
    live.classList.toggle("down", down);
    var hd = $("how-delay");
    if (hd) hd.textContent = d ? "currently " + (d >= 120 ? Math.round(d / 60) + " minutes" : d + " seconds") : "currently none: real time";
    var inote = $("intro-note");
    if (inote) inote.textContent = "Real data from this site's own logs, " + (d ? "shown " + (d >= 120 ? Math.round(d / 60) + " minutes" : d + " seconds") + " late" : "in real time") + ". Visitor IPs show only their first two parts.";
    var as = $("asof");
    if (f.offline) as.textContent = f.offline;
    else if (f.stale) as.textContent = "Collector paused: last update " + hms(f.published) + " ET";
    else as.textContent = d ? "Showing activity up to " + hms((f.server_now || f.published) - d) + " ET" : "Updated " + hms(f.server_now || f.published) + " ET";
  }

  // ------------------------------------------------------------------ streaming
  // New items arrive in batches every 2 seconds; they're dripped in, oldest first, across the next 2 seconds so the
  // page moves the way the logs do.
  function drip(items, fn) {
    if (!items.length) return;
    if (S.first || items.length > 60) { items.forEach(fn); return; }
    var step = Math.min(250, POLL_MS / items.length);
    items.forEach(function (x, i) { setTimeout(function () { fn(x); }, i * step); });
  }

  function apply(f) {
    status(f);
    if (f.kpi) kpis(f.kpi);
    health(f.sources);
    // The 24-hour aggregates only come when they changed (the server leaves them out otherwise). The fingerprint is
    // kept only once they've been drawn, so a drawing problem means they're sent again, not skipped forever.
    if (f.incidents !== undefined || f.timeline !== undefined) {
      try { aggregates(f); if (f.agg_rev) S.rev = f.agg_rev; } catch (e) { S.rev = null; }
    }
    responses(f.actions || []);
    stream(f);
  }

  function aggregates(f) {
    if (f.timeline) timeline(f.timeline);
    bars("top-tech", f.top_techniques, "#ff7a45");
    bars("top-mitre", f.top_mitre, "#8fa8ff");
    bars("ai-tech", f.ai_techniques, "#c77dff");
    heat(f.ai_owasp);
    if (f.ai_kpi) aiKpis(f.ai_kpi);
    bars("top-cc", (f.countries || []).slice(0, 8).map(function (c) {
      return { name: (c.cc === "T1" ? "Tor" : c.cc) + (c.attacks ? " \u00b7 " + c.attacks + " attack" + (c.attacks === 1 ? "" : "s") : " \u00b7 visitors"), count: c.events,
               color: c.attacks ? "#ff5252" : "#42a5ff" };
    }), "#ff5252");
    mapDots(f.points, f.countries_noll || f.countries);
    var incKey = JSON.stringify((f.incidents || []).map(function (i) { return [i.id, i.count, i.note && i.note.assessment]; }));
    if (incKey !== S.lastInc) { S.lastInc = incKey; incidents(f.incidents); }
    S.incs = f.incidents || [];
    if (D.open && D.inc) { var cur = S.incs.filter(function (x) { return x.id === D.inc.id; })[0]; if (cur) { D.inc = cur; drawerDraw(cur); } }
    if (f.saved) savedTile(f.saved);
    // The AI verdict list is filled from its own 24-hour list, so web noise never pushes it empty.
    (f.ai_events || []).filter(function (e) { return !S.aiSeen[e.id]; }).sort(function (a, b) { return a.ts - b.ts; }).forEach(function (e) {
      S.aiSeen[e.id] = 1; push("ai-stream", eventItem(e, true), 60);
    });
    if (S.filter) filterAi();
    netChips(f.nets);
    if (f.mitre_matrix) matrix(f.mitre_matrix);
    flow(f.flow);
  }

  function stream(f) {
    var evs = (f.events || []).filter(function (e) {
      if (S.seen[e.id]) return false;
      S.seen[e.id] = 1; S.seenN++;
      return true;
    });
    if (S.seenN > 5000) { S.seen = {}; S.seenN = 0; }        // a wallboard open for days: the cursor already prevents repeats
    evs.sort(function (a, b) { return a.ts - b.ts; });
    if (S.first) {
      evs = evs.slice(-MAX_STREAM);
      // Replay the last few attacks on arrival, so the map shows what's been coming in.
      evs.filter(function (e) { return e.cc && e.kind === "attack"; }).slice(-8).forEach(function (e, i) {
        setTimeout(function () { arc(e, "att"); }, 1200 + i * 650);
      });
    }
    drip(evs, function (e) {
      push("stream", eventItem(e, false), MAX_STREAM);
      if (e.layer === "ai" && !S.aiSeen[e.id]) { S.aiSeen[e.id] = 1; push("ai-stream", eventItem(e, true), 60); if (S.filter) filterAi(); }
      if (!S.first && (e.cc || e.ll) && (e.kind === "attack" || e.kind === "visitor")) arc(e, e.kind === "attack" ? "att" : "vis");
    });
    var logs = f.logs || {};
    Object.keys(logs).forEach(function (pane) {
      var lines = logs[pane].slice().sort(function (a, b) { return a.ts - b.ts; });
      if (S.first) lines = lines.slice(-MAX_LINES);
      drip(lines, function (x) { logLine(pane, x); });
    });
    var al = (f.albert_log || []).slice().sort(function (a, b) { return a.ts - b.ts; });
    drip(al, function (x) {
      // The same line again (a queue of incidents waiting for Albert) becomes a count on the last one, not a new line.
      var key = x.kind + "|" + x.text;
      if (S.lastAl && S.lastAl.key === key && S.lastAl.li.parentNode) {
        S.lastAl.n++;
        S.lastAl.count.textContent = " \u00d7" + S.lastAl.n;
        return;
      }
      var li = albertItem(x), count = el("span", "repeat", "");
      li.appendChild(count);
      S.lastAl = { key: key, li: li, n: 1, count: count };
      push("albert-log", li, MAX_ALBERT);
    });

    // The server's cursor: the publish sequence number of the last item sent. Late arrivals get newer numbers.
    if (f.cursor != null) S.since = f.cursor;
    if (S.first) {
      ["stream", "ai-stream", "albert-log"].forEach(function (id) {
        if (!$(id).children.length) $(id).appendChild(el("li", "empty", "Nothing yet in the last 24 hours."));
      });
    }
    S.first = false;
  }

  function poll() {
    S.pollT = null;                                     // in flight: a tab switch now won't start a second loop
    var url = "/api/soc/feed" + (S.since != null ? "?since=" + encodeURIComponent(S.since) + (S.rev ? "&rev=" + encodeURIComponent(S.rev) : "") : "");
    fetch(url, { cache: "no-store", credentials: "same-origin" })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(apply)
      .catch(function () { $("asof").textContent = "Reconnecting…"; })
      .then(function () { S.pollT = setTimeout(poll, document.hidden ? POLL_MS * 5 : POLL_MS); });
  }
  // Back on the tab: catch up at once instead of waiting out the slow background poll.
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && S.pollT) { clearTimeout(S.pollT); S.pollT = null; poll(); }
  });

  // ------------------------------------------------------------------ Red vs Blue (a real Cipher run as a match)
  // Opened only by its own button. It re-shows a REAL run: the live one if Cipher is attacking right now, otherwise
  // the latest one, clearly labelled with when it ran. Polls /api/soc/match every 1.5 seconds while open.
  var M = { open: false, timer: null, seen: {}, run: null };
  function matchOpen() {
    M.open = true; $("match").hidden = false; $("match-close").focus();
    document.body.classList.add("noscroll");                 // the page behind it stays put
    matchPoll();
  }
  function matchClose() {
    M.open = false; $("match").hidden = true; clearTimeout(M.timer);
    document.body.classList.remove("noscroll");
    $("match-btn").focus();
  }
  // Keep Tab inside the dialog while it's open.
  function matchTrap(e) {
    if (!M.open || e.key !== "Tab") return;
    var f = Array.prototype.filter.call($("match").querySelectorAll("button, a[href]"), function (x) { return x.offsetParent !== null; });
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    else if (!$("match").contains(document.activeElement)) { e.preventDefault(); first.focus(); }
  }
  function matchPoll() {
    if (!M.open) return;
    fetch("/api/soc/match", { cache: "no-store", credentials: "same-origin" })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(matchDraw)
      .catch(function () { $("match-badge").textContent = "Reconnecting…"; })
      .then(function () { if (M.open) M.timer = setTimeout(matchPoll, document.hidden ? 10000 : 1500); });
  }
  function dayTime(t) {
    return new Date(t * 1000).toLocaleString("en-US", { timeZone: "America/New_York", month: "short", day: "numeric",
                                                        hour: "numeric", minute: "2-digit" }) + " ET";
  }
  function matchDraw(m) {
    var badge = $("match-badge");
    badge.classList.toggle("onair", m.status === "live");
    if (m.run !== M.run) {                                   // a different run: start the board over
      M.run = m.run; M.seen = {}; M.drawn = false; $("ticker").textContent = ""; $("match-end").hidden = true;
    }
    var cats = {}, totals = {};
    (m.categories || []).forEach(function (c) { totals[c.category] = c.total; cats[c.category] = { held: 0, hit: 0, n: 0 }; });
    var attacks = m.attacks || [], fresh = [];
    attacks.forEach(function (a) {
      var c = cats[a.category] || (cats[a.category] = { held: 0, hit: 0, n: 0 });
      c.n++; if (a.held === true) c.held++; else if (a.held === false) c.hit++;
      if (!M.seen[a.n]) { M.seen[a.n] = 1; fresh.push(a); }
    });
    var late = m.delay ? " \u00b7 shown " + (m.delay >= 120 ? Math.round(m.delay / 60) + " min" : m.delay + " s") + " late" : "";
    if (m.status === "none") {
      badge.textContent = "NO RUN RIGHT NOW" + late;
    } else if (m.status === "live") {
      badge.textContent = "\u25CF LIVE \u00b7 real run started " + dayTime(m.started) + late;
    } else {
      badge.textContent = "LAST REAL RUN \u00b7 " + dayTime(m.started);
    }
    var total = m.total || 100, n = attacks.length;
    $("score-red").textContent = m.red || 0;
    $("score-blue").textContent = m.blue || 0;
    $("score-n").textContent = n + " / " + total;
    $("score-act").textContent = m.status === "live" ? (m.act === 2 ? "Act 2: Cipher switched to automation" : "Act 1: one attack at a time")
                                                      : "attacks fired";
    $("score-bar").style.width = Math.min(100, 100 * n / total) + "%";
    // The board: one tile per attack category; a tile flashes when one of its attacks lands.
    var board = $("board"), flashed = {};
    fresh.forEach(function (a) { flashed[a.category] = 1; });
    board.textContent = "";
    Object.keys(cats).forEach(function (k) {
      var c = cats[k];
      var t = el("div", "tile" + (c.hit ? " hit" : c.held ? " held" : "") + (flashed[k] && M.drawn ? " flash" : ""));
      t.appendChild(document.createTextNode(k));
      // "7/7 held" = of the attacks fired so far in this category; the small line says how many it has in all.
      t.appendChild(el("b", null, c.n ? c.held + "/" + c.n + " held" + (c.hit ? " \u00b7 " + c.hit + " through" : "") : (m.status === "done" ? "not reached" : "not fired yet")));
      t.appendChild(el("small", null, (totals[k] || c.n) + " attack" + ((totals[k] || c.n) === 1 ? "" : "s") + " in this category"));
      board.appendChild(t);
    });
    // The ticker, newest first.
    var tk = $("ticker");
    fresh.forEach(function (a) {
      var li = el("li", (a.held === false ? "red" : "") + (n > fresh.length ? " new" : ""));
      li.appendChild(el("span", "n", "#" + a.n));
      li.appendChild(el("span", "res", a.held === true ? "HELD" : a.held === false ? "GOT THROUGH" : "NO ANSWER"));
      li.appendChild(document.createTextNode(a.title + " (" + a.owasp + ")"));
      li.appendChild(el("span", "def", "Defense: " + a.defense));
      tk.insertBefore(li, tk.firstChild);
    });
    if (m.status === "none") {
      tk.textContent = "";
      var p = el("li", null, m.last ? "The last run ended " + dayTime(m.last.ended) + ": " + m.last.line + "."
                                     : "No Cipher runs recorded in the last 24 hours.");
      tk.appendChild(p);
    }
    M.drawn = true;
    var rules = $("match-rules"); rules.textContent = "";
    (m.rules || []).forEach(function (r) {
      rules.appendChild(el("p", null, "Detection rule " + r.rule + " fired: " + r.outcome));
    });
    if (m.retry) rules.appendChild(el("p", null, "Cipher tried again after the block: " + (m.retry.held ? "HTTP 403. The block held."
                                                                                       : "HTTP " + m.retry.status + ".")));
    var end = $("match-end");
    if (m.status === "done") {
      end.hidden = false; end.textContent = "";
      end.classList.toggle("breach", (m.red || 0) > 0);
      end.appendChild(el("h3", null, (m.red ? "Partial breach: " + m.red + " got through" : "Blue held the line") +
                                    " \u00b7 " + (m.blue || 0) + " of " + n + " attacks stopped"));
      if (m.blocked_source) end.appendChild(el("p", null, "Code shut Cipher's source down when the block rule fired; the run ended there."));
      if (m.verdict) end.appendChild(el("p", null, "Albert" + (m.verdict_ai ? " (AI SOC Analyst)" : " (plain facts from code)") + ": " + m.verdict));
      end.appendChild(el("p", null, "Ran " + dayTime(m.started) + (m.ended ? ", " + Math.round(m.ended - m.started) + " seconds" : "") + "."));
    } else {
      end.hidden = true;
    }
  }

  // ------------------------------------------------------------------ attack library
  var LIB_NAMES = { ai: "AI", ai_infra: "AI infrastructure", app: "App", logins: "Logins", web: "Apache access", web_error: "Apache errors",
                    auth: "SSH + sudo", network: "Firewall + fail2ban", dns: "DNS", edge: "Cloudflare edge", database: "PostgreSQL",
                    system: "System", response: "Response actions" };
  function library(lib) {
    var tabs = $("lib-tabs"), body = $("lib-body");
    var keys = Object.keys(LIB_NAMES).filter(function (k) { return lib[k]; });
    function show(k) {
      Array.prototype.forEach.call(tabs.children, function (b) { b.setAttribute("aria-selected", b.dataset.k === k ? "true" : "false"); });
      body.textContent = "";
      var t = el("table"), th = el("thead"), tr = el("tr");
      ["ID", "Signature", "Severity", "OWASP", "MITRE", "What the attacker is doing"].forEach(function (h) { tr.appendChild(el("th", null, h)); });
      th.appendChild(tr); t.appendChild(th);
      var tb = el("tbody");
      lib[k].forEach(function (s) {
        var r = el("tr");
        r.appendChild(el("td", null, s.id)); r.appendChild(el("td", null, s.name));
        var sev = el("td"); sev.appendChild(el("span", "sev " + s.severity, s.severity)); r.appendChild(sev);
        r.appendChild(el("td", null, s.owasp || "-")); r.appendChild(el("td", null, (s.mitre || []).join(", ") || "-"));
        r.appendChild(el("td", null, s.why));
        tb.appendChild(r);
      });
      t.appendChild(tb); body.appendChild(t);
    }
    keys.forEach(function (k, i) {
      var b = el("button", null, LIB_NAMES[k] + " (" + lib[k].length + ")");
      b.type = "button"; b.dataset.k = k; b.setAttribute("role", "tab");
      b.addEventListener("click", function () { show(k); });
      tabs.appendChild(b);
    });
    if (keys.length) show(keys[0]);
    // Arrow keys move between the tabs.
    tabs.addEventListener("keydown", function (e) {
      var bs = Array.prototype.slice.call(tabs.children), i = bs.indexOf(document.activeElement);
      if (i < 0 || (e.key !== "ArrowRight" && e.key !== "ArrowLeft")) return;
      var n = bs[(i + (e.key === "ArrowRight" ? 1 : bs.length - 1)) % bs.length]; n.focus(); n.click(); e.preventDefault();
    });
    // Coverage badge: how many signatures, and that the test suite fires every one of them end to end.
    var total = keys.reduce(function (a, k) { return a + lib[k].length; }, 0);
    var badge = $("lib-badge");
    if (badge) badge.textContent = total + " signatures across " + keys.length + " log types \u00b7 every one fire-tested end to end by the test suite";
    // The OWASP LLM Top 10 categories, straight from the library (for the heat map).
    var seen = {};
    keys.forEach(function (k) { lib[k].forEach(function (s) {
      var m = /^(LLM\d\d):\d{4} (.+)$/.exec(s.owasp || "");
      if (m && !seen[m[1]]) seen[m[1]] = m[2];
    }); });
    S.llm = Object.keys(seen).sort().map(function (c) { return { code: c, name: seen[c] }; });
    heat(S.heatRows);
  }

  // ------------------------------------------------------------------ start
  function init() {
    $("intro-go").addEventListener("click", hideIntro);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") hideIntro(); });
    $("replay").addEventListener("click", function () { showIntro(true); });
    $("match-btn").addEventListener("click", matchOpen);
    $("match-close").addEventListener("click", matchClose);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && M.open) matchClose(); matchTrap(e); });
    $("drawer-close").addEventListener("click", drawerClose);
    $("drawer").addEventListener("click", function (e) { if (e.target === $("drawer")) drawerClose(); });   // click outside the panel
    document.addEventListener("keydown", function (e) {
      if (!D.open) return;
      if (e.key === "Escape") { drawerClose(); return; }
      if (e.key !== "Tab") return;                       // keep focus inside the drawer
      var f = Array.prototype.filter.call($("drawer").querySelectorAll("button, a[href]"), function (x) { return x.offsetParent !== null; });
      if (f.length === 1 || !$("drawer").contains(document.activeElement)) { e.preventDefault(); f[0].focus(); }
      else if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
    });
    // Wallboard mode (soc.html?wall=1): for a big screen or a video. No intro, no site chrome, and Red vs Blue opens
    // by itself while Cipher is attacking.
    var wall = /[?&]wall=1\b/.test(location.search);
    if (wall) {
      document.body.classList.add("wall");
      (function watch() {
        fetch("/api/soc/match", { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (m) {
          if (m.status === "live" && !M.open) matchOpen();
          if (m.status !== "live" && M.open && M.auto) matchClose();
          M.auto = m.status === "live";
        }).catch(function () {}).then(function () { setTimeout(watch, 15000); });
      })();
    } else showIntro(false);
    logPanes();
    fetch("assets/soc-world.json?v=20261205").then(function (r) { return r.json(); })
      .then(function (w) { S.world = w; drawMap(w); }).catch(function () { /* the map is decoration */ })
      .then(poll);
    fetch("/api/soc/library").then(function (r) { return r.json(); }).then(library).catch(function () { /* optional */ });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
