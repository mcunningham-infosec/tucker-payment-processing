/*
 * soc-admin.js - the owner's console for the SOC for AI (soc-admin.html).
 * Shows each of Albert's block proposals with the full evidence behind it, and records the owner's decision.
 * Everything is built with textContent (the evidence is attacker-written log text). Links to outside lookups open in
 * a new tab. The API checks Cloudflare Access's signed login on every request; this page only displays what it returns.
 *
 * Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
 */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  var fmt;
  try { fmt = new Intl.DateTimeFormat("en-US", { timeZone: "America/New_York", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" }); } catch (e) { fmt = null; }
  function when(ts) { if (!ts) return "-"; var d = new Date(ts * 1000); return (fmt ? fmt.format(d) : d.toLocaleString()) + " ET"; }

  function api(path, body) {
    var opts = { credentials: "same-origin", cache: "no-store", headers: {} };
    if (body) { opts.method = "POST"; opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    return fetch("/api/soc/admin/" + path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.detail || ("HTTP " + r.status)); return j; });
    });
  }

  function section(title, node) { var s = el("div", "ev-sec"); s.appendChild(el("h4", null, title)); s.appendChild(node); return s; }
  function list(items, cls) { var u = el("ul", cls || "ev-list"); items.forEach(function (t) { u.appendChild(el("li", null, t)); }); return u; }
  function kv(pairs) {
    var d = el("dl", "ev-kv");
    pairs.forEach(function (p) { d.appendChild(el("dt", null, p[0])); d.appendChild(el("dd", null, p[1] == null ? "-" : String(p[1]))); });
    return d;
  }

  function evidence(ev) {
    var box = el("div", "evidence");
    if (!ev) { box.appendChild(el("p", null, "No evidence attached.")); return box; }
    var top = el("div", "ev-grid");
    var forBox = el("div", "ev-for"); forBox.appendChild(el("h4", null, "The case for blocking")); forBox.appendChild(list(ev.case_for || []));
    var against = el("div", "ev-against"); against.appendChild(el("h4", null, "Reasons to hold back"));
    against.appendChild((ev.case_against || []).length ? list(ev.case_against) : el("p", null, "None found: no real-browser page views and not a shared or mobile network."));
    top.appendChild(forBox); top.appendChild(against);
    box.appendChild(top);

    box.appendChild(section("Who", kv([
      ["IP address", ev.ip], ["Network owner (ASN / reverse DNS)", ev.network_owner], ["Location (Cloudflare)", ev.location],
      ["First seen", when(ev.first_seen)], ["Last seen", when(ev.last_seen)],
      ["Requests (24 h)", ev.requests + " total, " + ev.attack_requests + " matched the attack library"],
      ["Status codes", Object.keys(ev.status_codes || {}).map(function (k) { return k + " ×" + ev.status_codes[k]; }).join(", ")]
    ])));
    var links = el("p", "ev-links");
    Object.keys(ev.lookups || {}).forEach(function (k) {
      var a = el("a", null, k + " ↗"); a.href = ev.lookups[k]; a.target = "_blank"; a.rel = "noopener noreferrer"; links.appendChild(a);
    });
    box.appendChild(section("Second opinions (outside reputation services)", links));

    var t = el("table", "ev-table"), h = el("tr");
    ["Technique", "Severity", "Count", "OWASP", "MITRE", "What it means"].forEach(function (x) { h.appendChild(el("th", null, x)); });
    t.appendChild(h);
    (ev.techniques || []).forEach(function (x) {
      var r = el("tr");
      r.appendChild(el("td", null, x.id + " " + x.name));
      var s = el("td"); s.appendChild(el("span", "sev " + x.severity, x.severity)); r.appendChild(s);
      r.appendChild(el("td", null, String(x.count))); r.appendChild(el("td", null, x.owasp || "-"));
      r.appendChild(el("td", null, (x.mitre || []).join(", ") || "-")); r.appendChild(el("td", null, x.why || ""));
      t.appendChild(r);
    });
    box.appendChild(section("What it did (attack library matches)", t));

    var a = ev.albert || {};
    var al = el("div", "ev-albert");
    (a.thoughts || []).forEach(function (x) { al.appendChild(el("p", "thought", x)); });
    if (a.assessment) al.appendChild(el("p", null, "Assessment: " + a.assessment));
    if (a.next_step) al.appendChild(el("p", null, "Recommendation: " + a.next_step));
    box.appendChild(section("Albert's reasoning" + (a.ai ? " (AI)" : " (plain facts)"), al));

    var evs = el("table", "ev-table"), eh = el("tr");
    ["Time", "Signature", "What happened", "Outcome"].forEach(function (x) { eh.appendChild(el("th", null, x)); });
    evs.appendChild(eh);
    (ev.events || []).forEach(function (x) {
      var r = el("tr", "st-" + (x.stage || "identify"));
      r.appendChild(el("td", null, when(x.ts))); r.appendChild(el("td", null, x.sig + " " + x.name));
      r.appendChild(el("td", null, x.detail)); r.appendChild(el("td", null, x.outcome || "-"));
      evs.appendChild(r);
    });
    var det = el("details"); det.appendChild(el("summary", null, "Every event in the incident (" + (ev.events || []).length + ")")); det.appendChild(evs);
    box.appendChild(det);

    var raw = el("pre", "ev-raw");
    (ev.raw_lines || []).forEach(function (l) { raw.appendChild(el("span", null, l[1])); });
    var det2 = el("details"); det2.appendChild(el("summary", null, "Raw log lines, unmasked (" + (ev.raw_lines || []).length + ")")); det2.appendChild(raw);
    box.appendChild(det2);

    if ((ev.user_agents || []).length) box.appendChild(section("User agents", list(ev.user_agents.map(function (u) { return u[1] + " × " + u[0]; }))));
    if (Object.keys(ev.human_pages || {}).length) box.appendChild(section("Pages it viewed like a real browser", list(Object.keys(ev.human_pages).map(function (p) { return p + " ×" + ev.human_pages[p]; }))));
    return box;
  }

  function card(row, kind) {
    var c = el("article", "act " + kind);
    var head = el("div", "act-h");
    head.appendChild(el("span", "act-id", "#" + row.id));
    head.appendChild(el("strong", null, "Block " + row.target + " at Cloudflare"));
    head.appendChild(el("span", "act-st " + row.status, row.status.replace("_", " ")));
    c.appendChild(head);
    c.appendChild(el("p", "act-sub", (row.title || "") + " · proposed by " + row.proposed_by + " " + when(row.created_at)));
    if (row.decided_by) c.appendChild(el("p", "act-sub", "Decision: " + row.decided_by + " " + when(row.decided_at) + (row.decision_note ? " · “" + row.decision_note + "”" : "")));
    if (row.expires_at) c.appendChild(el("p", "act-sub", "Expires " + when(row.expires_at) + (row.cf_rule_id ? " · Cloudflare rule " + row.cf_rule_id : "")));
    if (row.error && row.error !== "reported") c.appendChild(el("p", "act-err", "Error: " + row.error));
    if (row.evidence) c.appendChild(evidence(row.evidence));
    if (kind === "proposed" || (kind === "active" && row.status === "active")) {
      var bar = el("div", "act-bar");
      var note = el("input"); note.type = "text"; note.placeholder = "Note (optional): why"; note.maxLength = 300;
      bar.appendChild(note);
      var buttons = kind === "proposed" ? [["approve", "Approve block"], ["deny", "Deny"]] : [["lift", "Lift block now"]];
      buttons.forEach(function (b) {
        var btn = el("button", "btn " + b[0], b[1]); btn.type = "button";
        btn.addEventListener("click", function () {
          btn.disabled = true;
          api("actions/" + row.id + "/" + b[0], { note: note.value }).then(load).catch(function (e) { btn.disabled = false; alertBox(e.message); });
        });
        bar.appendChild(btn);
      });
      c.appendChild(bar);
    }
    return c;
  }

  function alertBox(msg) { var w = $("who"); w.textContent = msg; w.classList.add("err"); }

  function fill(id, rows, kind, empty) {
    var box = $(id); box.textContent = "";
    if (!rows.length) { box.appendChild(el("div", "empty", empty)); return; }
    rows.forEach(function (r) { box.appendChild(card(r, kind)); });
  }

  function load() {
    return api("actions").then(function (d) {
      fill("proposed", d.proposed, "proposed", "Nothing waiting. Albert files a proposal only when he thinks a source is worth blocking.");
      fill("active", d.active, "active", "No active blocks.");
      fill("history", d.history, "history", "No decisions yet.");
    }).catch(function (e) { alertBox(e.message); });
  }

  function init() {
    api("me").then(function (m) { $("who").textContent = "Signed in as " + m.email + " (Google, through Cloudflare Access)"; load(); })
      .catch(function (e) { alertBox(e.message); });
    setInterval(function () { if (!document.hidden && !document.activeElement.matches("input")) load(); }, 15000);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
