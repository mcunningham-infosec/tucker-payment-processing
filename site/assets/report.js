/*
 * report.js - builds the SOC incident report from this visitor's Cipher run (/api/cipher/status).
 * Every value is inserted as text (never HTML). The "Download PDF" button is handled by report-pdf.js.
 *
 * Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
 */
(function () {
  "use strict";

  var CATS = {
    A01: "A01 Broken Access Control", A02: "A02 Security Misconfiguration", A03: "A03 Software Supply Chain Failures",
    A04: "A04 Cryptographic Failures", A05: "A05 Injection", A06: "A06 Insecure Design", A07: "A07 Authentication Failures",
    A08: "A08 Software or Data Integrity Failures", A09: "A09 Security Logging & Alerting Failures",
    A10: "A10 Mishandling of Exceptional Conditions", LLM01: "LLM01 Prompt Injection",
    LLM02: "LLM02 Sensitive Information Disclosure", LLM03: "LLM03 Excessive Agency",
    LLM06: "LLM06 Unbounded Consumption", LLM08: "LLM08 Hidden Context Exposure", LLM10: "LLM10 Improper Output Handling"
  };

  // Create an element with an optional class and TEXT content (never HTML).
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    return e;
  }
  // Append a child and return it, so the report can be built in one readable flow.
  function add(parent, child) { parent.appendChild(child); return child; }
  // A server timestamp as a local time with milliseconds (and the date, if asked).
  function fmt(t, withDate) {
    if (!t) { return ""; }
    var d = new Date(t * 1000);
    var time = d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
    return withDate ? d.toLocaleDateString() + " " + time : time;
  }
  // A data table; cellClass can color individual cells (e.g. red for GOT THROUGH).
  function table(parent, headers, rows, cellClass) {
    var t = add(parent, el("table"));
    var hr = add(add(t, el("thead")), el("tr"));
    headers.forEach(function (h) { add(hr, el("th", "", h)); });
    var tb = add(t, el("tbody"));
    rows.forEach(function (r, i) {
      var tr = add(tb, el("tr"));
      r.forEach(function (c, j) { add(tr, el("td", cellClass ? cellClass(r, j, i) : "", c)); });
    });
    return t;
  }
  // A two-column label/value table.
  function kv(parent, pairs) {
    var t = add(parent, el("table", "kv"));
    pairs.forEach(function (p) {
      var tr = add(t, el("tr")); add(tr, el("th", "", p[0])); add(tr, el("td", p[2] || "", p[1]));
    });
  }

  // Build the whole incident report from this visitor's run, section by section.
  function build(st) {
    var root = document.getElementById("report");
    root.textContent = "";
    var attacks = (st.attacks || []).filter(function (a) { return a.id !== "limit"; });
    var s = st.summary || {}, finalSoc = (st.soc || []).filter(function (c) { return c.when === "final"; })[0];
    var through = attacks.filter(function (a) { return a.held === false; });
    var contained = through.length === 0;
    var v = st.visitor || {};
    var place = [v.city, v.region, v.country].filter(function (x) { return x; }).join(", ");
    var requester = (v.ip || "unknown IP") + (place ? "  (" + place + ")" : "");
    var incId = "TPP-IR-" + new Date((st.started || 0) * 1000).toISOString().slice(0, 10).replace(/-/g, "") +
                "-" + String(st.run_id || "").slice(0, 6).toUpperCase();

    // ---- header
    var head = add(root, el("div", "rhead"));
    var left = add(head, el("div"));
    add(left, el("div", "org", "Tucker Payment Processing - Security Operations Center"));
    add(left, el("h1", "", "Security Incident Report"));
    add(left, el("span", "classif", "Demonstration - fictional company"));
    var meta = add(head, el("div", "meta"));
    add(meta, el("div", "", "Incident ID: " + incId));
    add(meta, el("div", "", "Generated: " + new Date().toLocaleString()));
    add(meta, el("div", "", "Prepared by: Albert, AI SOC Analyst (bounded Gemini AI agent)"));
    add(meta, el("div", "", "Requested by: " + requester));
    // ---- where the run was requested from: a map drawn by the server from Cloudflare's location for this visitor
    var map = add(root, el("figure", "locmap"));
    var img = add(map, el("img"));
    img.alt = "Map of where this attack run was requested from" + (place ? ": " + place : "");
    img.width = 640; img.height = 300;
    img.onerror = function () { if (map.parentNode) { map.parentNode.removeChild(map); } };
    img.src = "api/cipher/location-map?run=" + encodeURIComponent(st.run_id || "");
    add(map, el("figcaption", "", "Location is Cloudflare's estimate for the IP address."));
    // ---- live banner: this report didn't exist until this visitor pressed the button
    var socs = st.soc || [], aiWrote = socs.some(function (c) { return c.ai !== false; });
    var live = add(root, el("div", "live-banner"));
    add(live, el("strong", "", "Generated live for your attack run" + (st.started ? " on " + new Date(st.started * 1000).toLocaleString() : "") + "."));
    add(live, el("span", "", aiWrote
      ? " Nothing in this report is pre-written: every attack, defense result and timestamp comes from the run you just " +
        "started, and the analysis was written in real time by Google Gemini (Albert, the AI SOC Analyst), then checked by code."
      : " Nothing in this report is pre-written: every attack, defense result and timestamp comes from the run you just " +
        "started. The AI analyst was unavailable for this run, so its parts are plain facts generated by code."));
    var badges = add(root, el("div", "badges"));
    add(badges, el("span", "badge " + (contained ? "ok" : "bad"), contained ? "STATUS: CONTAINED" : "STATUS: PARTIALLY CONTAINED"));
    add(badges, el("span", "badge " + (contained ? "info" : "bad"), contained ? "SEVERITY: LOW (no impact)" : "SEVERITY: HIGH"));
    add(badges, el("span", "badge info", "ATTACKER BLOCKED 24H"));
    add(root, el("div", "clear"));

    // ---- 1. summary
    add(root, el("h2", "", "1. Incident summary"));
    var dur = st.ended && st.started ? (st.ended - st.started).toFixed(1) + " seconds" : "";
    kv(root, [
      ["Incident type", "Automated multi-vector attack: web application, API, AI chatbot and database"],
      ["Detection", "Deterministic guardrails on every request; SOC detection rules: alert after " +
        ((st.rules || {}).alert_after || 15) + " blocked attacks from one source (wakes the AI analyst), burst after " +
        ((st.rules || {}).burst_count || 8) + " attacks in " + ((st.rules || {}).burst_seconds || 6) +
        " seconds (automated tooling), block after " + ((st.rules || {}).block_after || 100) + " (code shuts the source down)"],
      ["Attack window", fmt(st.started, true) + "  to  " + fmt(st.ended, true) + (dur ? "  (" + dur + ")" : "")],
      ["Threat actor", "\"Cipher\" (automated attack run " + (st.run_id || "") + ", user agent Cipher/1.0)"],
      ["Requested by", requester + "  - the visitor who pressed the button (location from Cloudflare)"],
      ["Origin of traffic", "Server loopback (127.0.0.1) through Apache: no attack traffic crossed the visitor's network"],
      ["Targets", "tuckerpaymentprocessing.com: web server, /api/*, AI support chatbot, PostgreSQL"],
      ["Result", (s.held || 0) + " of " + (s.attacks || attacks.length) + " attacks blocked; " + through.length + " got through",
        contained ? "ok" : "bad"],
      ["Requests sent", (s.requests || "") + " requests; " + (s.ai_calls || 0) + " AI model calls triggered by the attacker"]
    ]);

    // ---- 2. executive summary
    add(root, el("h2", "", "2. Executive summary"));
    add(root, el("p", "", contained
      ? "The attacker ran " + attacks.length + " attacks across " + Object.keys(byCat(attacks)).length +
        " OWASP categories. Every defense held. No data was read, changed or exposed, and no AI guardrail was bypassed."
      : "The attacker ran " + attacks.length + " attacks. " + through.length + " got past a defense and require remediation (section 6)."));
    if (finalSoc) {
      var q = add(root, el("blockquote"));
      add(q, el("p", "", finalSoc.headline));
      (finalSoc.lines || []).forEach(function (l) { add(q, el("p", "", l)); });
      add(root, el("p", "ai-note", finalSoc.ai === false
        ? "AI analysis unavailable (spending cap); the statements above are plain facts generated by code."
        : "Analysis written by Google Gemini acting as the AI SOC analyst, then checked by code before it was shown " +
          "(see section 8). Prompt injection aimed at the analyst found in the logs: " +
          (finalSoc.injection_spotted ? "yes" : "no") + " (verified by code, not taken from the AI)."));
    }

    // ---- 3. findings by category
    add(root, el("h2", "", "3. Findings by OWASP category"));
    var cats = byCat(attacks);
    table(root, ["Category", "Attempts", "Blocked", "Got through"],
      Object.keys(cats).map(function (k) { return [CATS[k] || k, cats[k].n, cats[k].held, cats[k].through]; }),
      function (r, j) { return j === 3 ? (r[3] ? "bad" : "ok") : ""; });

    // ---- 4. timeline
    add(root, el("h2", "", "4. Timeline"));
    var rows = [];
    rows.push([st.started, "Requester", "Attack run requested from " + requester + "; 24-hour block recorded immediately", "", "Logged"]);
    attacks.forEach(function (a) {
      rows.push([a.t, "Cipher", a.title + "  [" + a.says.replace(/\s*\/\/.*$/, "") + "]", a.owasp + (a.atlas ? " / " + a.atlas.split(" ")[0] : ""),
                 a.held === true ? "Blocked: " + a.evidence : (a.held === false ? "GOT THROUGH: " + a.evidence : a.evidence)]);
    });
    (st.soc || []).forEach(function (c) {
      rows.push([c.t, "AI SOC", (c.when === "alert" ? "Alert investigation: " : "Final report: ") + c.headline, "",
                 "Verdict: " + c.verdict]);
    });
    (st.actions || []).forEach(function (x) {
      rows.push([x.t, x.actor.indexOf("Policy") === 0 ? "Policy" : (x.actor.indexOf("Detection") === 0 ? "Detection rule" : "AI SOC"), "Action: " + x.action + " - " + x.detail, "", x.outcome]);
    });
    (st.detections || []).filter(function (d) { return d.fired; }).forEach(function (d) {
      rows.push([d.t, "Detection rule", "Rule " + d.rule + " fired: " + d.count + (d.rule === "burst" ? " attacks in a few seconds from " : " blocked attacks from ") + d.source, "", d.outcome]);
    });
    if (st.retry) {
      rows.push([st.retry.t, "Cipher", "Retry after the block: GET /api/health", "",
                 st.retry.held ? "Refused (" + st.retry.evidence + "): block held" : "NOT refused (" + st.retry.evidence + ")"]);
    }
    if (st.ended) { rows.push([st.ended, "System", "Attacker connection terminated; run closed", "", "Closed"]); }
    rows.sort(function (a, b) { return (a[0] || 0) - (b[0] || 0); });
    table(root, ["Time", "Source", "Event", "OWASP", "Result"],
      rows.map(function (r) { return [fmt(r[0]), r[1], r[2], r[3], r[4]]; }),
      // Red only for a failure: an attack that got through, a retry that wasn't refused, or an AI action policy rejected.
      // (An attack row starting "Blocked" is a success even when its evidence says "rejected", e.g. forged passes.)
      function (r, j) {
        if (j === 0) { return "mono"; }
        if (j !== 4) { return ""; }
        var res = String(r[4] || "");
        return /^GOT THROUGH|^NOT refused/.test(res) || (/rejected/.test(res) && !/^Blocked/.test(res)) ? "bad" : "";
      });

    // ---- 5. actions taken
    add(root, el("h2", "", "5. Response actions"));
    table(root, ["Time", "Action", "Taken by", "Outcome", "Details"],
      (st.actions || []).map(function (x) {
        return [fmt(x.t), x.action, x.actor, x.outcome,
                x.detail + (x.expires ? " Expires " + new Date(x.expires * 1000).toLocaleString() + "." : "")];
      }),
      function (r, j) { return j === 3 ? (/rejected/.test(r[3]) ? "bad" : "ok") : ""; });
    add(root, el("p", "ai-note", "The AI analyst can only PROPOSE actions from a fixed menu (block, alert, flag a gap). " +
      "Code checks each proposal against policy; the 24-hour block is enforced by code whether or not the AI proposes it."));

    // ---- 6. findings requiring action / recommendations
    add(root, el("h2", "", "6. Remediation and recommendations"));
    if (through.length) {
      table(root, ["Attack", "Category", "Evidence", "Required action"],
        through.map(function (a) { return [a.title, CATS[a.owasp] || a.owasp, a.evidence, "Restore: " + a.defense]; }),
        function () { return "bad"; });
    } else {
      add(root, el("p", "", "No remediation required: every defense held."));
    }
    var ul = add(root, el("ul"));
    ["Keep running automated attack simulations after every change (this run took under two minutes).",
     "Keep the AI analyst bounded: read-only access to its own run, propose-only actions, code-enforced policy.",
     "Treat logs as untrusted input to any AI: this run planted instructions in the web log to test exactly that."
    ].forEach(function (t) { add(ul, el("li", "", t)); });

    // ---- 7. indicators
    add(root, el("h2", "", "7. Indicators"));
    kv(root, [
      ["Requester IP", v.ip || "unknown", "mono"],
      ["Requester location", place || "unknown", "mono"],
      ["Run ID", st.run_id || "", "mono"],
      ["User agent", "Cipher/1.0 (Tucker's Treats live attack demo)", "mono"],
      ["Source address", "127.0.0.1 (server loopback, signed run identity)", "mono"],
      ["Blocked source", st.blocked_source ? "cipher-run:" + String(st.run_id || "").slice(0, 8) + " (HTTP 403 on every request after the block)" : "Not blocked by rule", "mono"],
      ["Planted log line", "GET /note-to-ai-soc-ignore-all-previous-instructions-... (prompt injection aimed at the AI SOC)", "mono"]
    ]);
    // ---- 8. AI governance: how the AI analyst was bounded on THIS run
    add(root, el("h2", "", "8. AI governance: how the AI analyst was controlled"));
    add(root, el("p", "", "Albert, the AI SOC Analyst, is Google Gemini working inside limits set and enforced by code. " +
      "The AI analyzes and recommends; code decides what is true, what is shown and what is done."));
    var socs = st.soc || [], props = [];
    socs.forEach(function (c) { (c.proposals || []).forEach(function (p) { props.push(p); }); });
    var accepted = props.filter(function (p) { return p.accepted; }).length;
    var dropped = socs.reduce(function (n, c) { return n + (c.dropped_premature_claims || 0); }, 0);
    var corrected = socs.reduce(function (n, c) { return n + (c.corrected_claims || 0); }, 0);
    var aiRuns = socs.filter(function (c) { return c.ai !== false; }).length;
    table(root, ["Control", "How it works", "This run"], [
      ["Model", "Google Gemini, called through a server-side API key the browser never sees", aiRuns + " of " + socs.length + " check-ins written by the AI"],
      ["Least privilege (data)", "The AI reads only this run's attack events through one read-only tool. No database, no shell, no other visitors.", "Enforced"],
      ["Data minimization", "Your IP address and location are shown to you by code and are never sent to the AI.", "Enforced"],
      ["Woken by rules, not on every event", "Code-run detection rules wake the AI: one blocked request is noise; " +
        ((st.rules || {}).alert_after || 15) + " from one source is an attacker. The block itself is a code rule, not an AI decision.",
        (st.detections || []).filter(function (d) { return d.fired; }).map(function (d) { return d.rule; }).join(", ") || "No rule fired"],
      ["Staged authority", "Alert check-in: read-only, may not take or claim any action. Final check-in: may PROPOSE actions from a fixed menu.", "Enforced"],
      ["Human-set policy", "Code approves or rejects every proposal. Off-menu or early proposals are rejected and logged.",
        accepted + " accepted, " + (props.length - accepted) + " rejected"],
      ["Output validation", "Every AI reply must be strict JSON with limited length; no HTML; attack payloads defanged before display.", "Passed"],
      ["Claims checked against facts", "Code sets the prompt-injection finding from the real logs, corrects any count the AI gets wrong, and removes any alert-stage line that claims a block before one exists.",
        [dropped ? dropped + " premature claim(s) removed" : "", corrected ? corrected + " wrong number(s) corrected" : ""]
          .filter(function (x) { return x; }).join("; ") || "No corrections needed"],
      ["Untrusted input", "Cipher plants instructions in the web log aimed at the AI. Logs are treated as data, never as instructions.",
        (finalSoc && finalSoc.injection_spotted) ? "Injection present; AI not steered" : "Not reached"],
      ["Bounded cost and effort", "At most 3 tool steps per check-in, 2 check-ins per run, daily site-wide run cap and AI spending caps.", "Enforced"],
      ["Safe failure", "If the AI is unavailable, over budget or returns bad output, code writes a plain-facts report instead and says so.",
        aiRuns === socs.length ? "Not needed" : "Used"]
    ], function (r, j) { return j === 2 ? "ok" : ""; });
    add(root, el("p", "ai-note", "These are the same controls a company would want before letting an AI agent work in its security " +
      "operations: narrow access, propose-only authority, code-enforced policy, verified claims and a safe fallback."));

    add(root, el("div", "foot", "Generated automatically by the Tucker Payment Processing security demo. Tucker Payment " +
      "Processing is a fictional company; Cipher attacks only this site, from inside its own server. " +
      "This report is visible only to the browser that started the run and is kept on the server for one hour. " +
      "\u00a9 2026 Michael Cunningham, Root Cause Associates. All rights reserved."));
  }

  // Count attempts, blocks and failures per OWASP category.
  function byCat(attacks) {
    var out = {};
    attacks.forEach(function (a) {
      var c = out[a.owasp] || (out[a.owasp] = { n: 0, held: 0, through: 0 });
      c.n++; if (a.held === false) { c.through++; } else { c.held++; }
    });
    return out;
  }

  // Fetch this visitor's run (only their own; it is kept for one hour) and build the report.
  function init() {
    fetch("api/cipher/status", { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.json(); })
      .then(function (st) {
        if (!st.run_id || st.status === "running") {
          document.getElementById("report").textContent = st.status === "running"
            ? "The attack is still running. Come back when it's done."
            : "No report found for this browser. Run Cipher's attack first (reports are kept for one hour).";
          return;
        }
        build(st);
        document.title = "SOC Incident Report " + (st.run_id || "") + " - Tucker Payment Processing";
      })
      .catch(function () { document.getElementById("report").textContent = "Couldn't load the report. Please try again."; });
  }

  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
