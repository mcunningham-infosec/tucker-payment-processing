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

  var SEV = ["info", "low", "medium", "high", "critical"];
  function age(ts, now) { var m = Math.max(0, Math.round((now - ts) / 60)); return m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }

  // One line per request; one click opens the full evidence. Checkboxes on waiting proposals feed the bulk bar.
  function card(row, kind, now) {
    var ev = row.evidence || {}, inc = ev.incident || {};
    var c = el("details", "act " + kind);
    c.dataset.id = row.id;
    var sum = el("summary", "act-line");
    if (kind === "proposed") {
      var cb = el("input", "pick"); cb.type = "checkbox"; cb.setAttribute("aria-label", "Select request #" + row.id);
      cb.addEventListener("click", function (e) { e.stopPropagation(); disarm($("bulk-approve")); updateBulk(); });
      sum.appendChild(cb);
    }
    sum.appendChild(el("span", "act-id", "#" + row.id));
    sum.appendChild(el("span", "sev " + (inc.severity || "high"), inc.severity || "high"));
    sum.appendChild(el("strong", "act-ip", row.target));
    sum.appendChild(el("span", "act-net", (ev.network_owner || "network unknown").split(" / ")[0]));
    sum.appendChild(el("span", "act-loc", ev.location || ""));
    sum.appendChild(el("span", "act-n", (ev.attack_requests || inc.count || 0) + " attacks \u00b7 " + (ev.techniques || []).length + " techniques"));
    if ((ev.case_against || []).length) sum.appendChild(el("span", "act-warn", "\u26a0 " + ev.case_against.length + " reason" + (ev.case_against.length > 1 ? "s" : "") + " to hold back"));
    sum.appendChild(el("span", "act-age", age(row.created_at, now)));
    sum.appendChild(el("span", "act-st " + row.status, row.status.replace("_", " ")));
    c.appendChild(sum);
    var body = el("div", "act-body");
    if (ev.albert && ev.albert.next_step) body.appendChild(el("p", "act-rec", "Albert: " + ev.albert.next_step));
    body.appendChild(el("p", "act-sub", (row.title || "") + " \u00b7 proposed by " + row.proposed_by + " " + when(row.created_at)));
    if (row.decided_by) body.appendChild(el("p", "act-sub", "Decision: " + row.decided_by + " " + when(row.decided_at) + (row.decision_note ? " \u00b7 \u201c" + row.decision_note + "\u201d" : "")));
    if (row.expires_at) body.appendChild(el("p", "act-sub", "Expires " + when(row.expires_at) + (row.cf_rule_id ? " \u00b7 Cloudflare rule " + row.cf_rule_id : "")));
    if (row.error && row.error !== "reported") body.appendChild(el("p", "act-err", "Error: " + row.error));
    if (row.evidence) body.appendChild(evidence(row.evidence));
    if (kind === "proposed" || (kind === "active" && row.status === "active")) {
      var bar = el("div", "act-bar");
      var note = el("input"); note.type = "text"; note.placeholder = "Note (optional): why"; note.maxLength = 300;
      bar.appendChild(note);
      var buttons = kind === "proposed" ? [["approve", "Approve block"], ["deny", "Deny"]] : [["lift", "Lift block now"]];
      buttons.forEach(function (b) {
        var btn = el("button", "btn " + b[0], b[1]); btn.type = "button";
        var go = function () {
          btn.disabled = true;
          alertBox("");
          api("actions/" + row.id + "/" + b[0], { note: note.value }).then(load).catch(function (e) { btn.disabled = false; alertBox(e.message); });
        };
        // A block or a lift changes Cloudflare: it takes a second click to confirm. Deny doesn't.
        if (b[0] === "deny") btn.addEventListener("click", go);
        else confirmClick(btn, b[0] === "approve" ? "Confirm: block " + row.target_masked : "Confirm: lift the block", go);
        bar.appendChild(btn);
      });
      body.appendChild(bar);
    }
    c.appendChild(body);
    return c;
  }

  // Two-step button: the first click arms it (its label asks to confirm, for 5 seconds), the second carries it out.
  // The selection changed: a bulk confirm armed for N addresses must not go out for a different number.
  function disarm(btn) {
    if (btn && btn.classList.contains("armed")) { btn.classList.remove("armed"); btn.textContent = btn.dataset.label || btn.textContent; }
  }
  function confirmClick(btn, ask, fn) {
    btn.dataset.label = btn.textContent;
    var label = btn.textContent, timer = null;
    btn.addEventListener("click", function () {
      if (btn.classList.contains("armed")) {
        clearTimeout(timer); btn.classList.remove("armed"); btn.textContent = label; fn(); return;
      }
      btn.classList.add("armed"); btn.textContent = typeof ask === "function" ? ask() : ask;
      timer = setTimeout(function () { btn.classList.remove("armed"); btn.textContent = label; }, 5000);
    });
  }

  function picked() { return Array.prototype.map.call(document.querySelectorAll("#proposed .pick:checked"), function (cb) { return cb.closest("details").dataset.id; }); }
  function updateBulk() {
    var n = picked().length, bar = $("bulk");
    if (!bar) return;
    bar.hidden = !document.querySelectorAll("#proposed .pick").length;
    $("bulk-count").textContent = n ? n + " selected" : "Select requests to decide several at once";
    $("bulk-approve").disabled = $("bulk-deny").disabled = !n;
  }
  function bulk(decision) {
    var ids = picked(), note = $("bulk-note").value;
    if (!ids.length || S_BUSY) return;
    S_BUSY = true;                                              // no refresh and no second bulk run until this one ends
    alertBox("");
    $("bulk-approve").disabled = $("bulk-deny").disabled = true;
    // Every selected request is tried, even if one fails; the page then says exactly which ones didn't go through.
    var failed = [];
    ids.reduce(function (p, id) {
      return p.then(function () {
        return api("actions/" + id + "/" + decision, { note: note }).catch(function (e) { failed.push("#" + id + " (" + e.message + ")"); });
      });
    }, Promise.resolve()).then(function () {
      if (failed.length) alertBox((ids.length - failed.length) + " of " + ids.length + " done. Not done: " + failed.join(", "));
      else $("bulk-note").value = "";
      S_BUSY = false;
      return load();
    });
  }

  // Problems show in their own line, so the "Signed in as" line stays put.
  function alertBox(msg) { var w = $("msg"); if (!w) return; w.textContent = msg; w.hidden = !msg; }

  function fill(id, rows, kind, empty, now) {
    var box = $(id);
    var open = {}, checked = {};                               // keep what the owner had open or ticked across refreshes
    function key(d) {                                           // a request, or a section inside one (by its title)
      var top = d.closest("details[data-id]");
      return (top ? top.dataset.id : "") + (d === top ? "" : "|" + ((d.querySelector("summary") || {}).textContent || "").replace(/\s*\(\d+\)$/, ""));
    }
    Array.prototype.forEach.call(box.querySelectorAll("details"), function (d) {
      if (d.open) open[key(d)] = 1;
      var cb = d.querySelector(":scope > summary .pick"); if (cb && cb.checked) checked[d.dataset.id] = 1;
    });
    box.textContent = "";
    if (!rows.length) { box.appendChild(el("div", "empty", empty)); return; }
    if (kind === "proposed") rows.sort(function (a, b) {
      var sa = SEV.indexOf(((a.evidence || {}).incident || {}).severity), sb = SEV.indexOf(((b.evidence || {}).incident || {}).severity);
      return (sb - sa) || (((b.evidence || {}).attack_requests || 0) - ((a.evidence || {}).attack_requests || 0)) || (a.id - b.id);
    });
    rows.forEach(function (r) {
      var c = card(r, kind, now);
      if (open[r.id]) c.open = true;
      Array.prototype.forEach.call(c.querySelectorAll("details"), function (d) {
        if (d !== c && open[key(d)]) d.open = true;
      });
      var cb = c.querySelector(".pick"); if (cb && checked[r.id]) cb.checked = true;
      box.appendChild(c);
    });
  }

  var S_BUSY = false;
  function load() {
    return api("actions").then(function (d) {
      fill("proposed", d.proposed, "proposed", "Nothing waiting. Albert files a proposal only when he thinks a source is worth blocking.", d.now);
      fill("active", d.active, "active", "No active blocks.", d.now);
      fill("history", d.history, "history", "No decisions yet.", d.now);
      $("p-count").textContent = d.proposed.length ? "(" + d.proposed.length + ")" : "";
      updateBulk();
    }).catch(function (e) { alertBox(e.message); });
  }

  function init() {
    confirmClick($("bulk-approve"), function () { return "Confirm: block " + picked().length + " address" + (picked().length === 1 ? "" : "es"); },
                 function () { bulk("approve"); });
    $("bulk-deny").addEventListener("click", function () { bulk("deny"); });
    api("me").then(function (m) { $("who").textContent = "Signed in as " + m.email + " (Google, through Cloudflare Access)"; load(); })
      .catch(function (e) { $("who").textContent = e.message; $("who").classList.add("err"); });
    // Auto-refresh only when it can't undo anything: never while a confirm is armed, a note has text in it, or a
    // text box has focus.
    setInterval(function () {
      var busy = document.querySelector(".btn.armed") || document.activeElement.matches("input[type=text]") ||
                 Array.prototype.some.call(document.querySelectorAll("input[type=text]"), function (i) { return i.value; });
      if (!document.hidden && !busy && !S_BUSY) load();
    }, 15000);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
