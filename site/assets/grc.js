/*
 * grc.js - the AI GRC Platform: TPP's internal audit system, built in the browser from /api/grc/*.
 *
 *   grc.html                 public, read-only: the PUBLISHED audits (finished, assessor-approved content only)
 *   grc-admin.html           the assessor's workspace: the WORKING copy, behind Cloudflare Access (owner only)
 *
 *   ?                        platform home: the client profile and every audit's status
 *   ?a=csf|airmf|iso42001|iso27001|pci|euaia    one audit: dashboard, then each stage one at a time (#plan ... #remediation), #outputs
 *
 * Every value is inserted as text (never as HTML), so nothing in an audit record can run as code. Outputs (report,
 * evidence request list, workbook, registers) are generated here, from the same data the pages show.
 *
 * Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
 */
(function () {
  "use strict";
  var TOURING = /[?&]tour=/.test(location.search);    // read before tour.js tidies the address

  var ADMIN = document.body.getAttribute("data-grc-admin") === "1";
  var API = ADMIN ? "api/grc/admin" : "api/grc";
  var PAGE = ADMIN ? "grc-admin.html" : "grc.html";
  var root = document.getElementById("grc");
  var params = new URLSearchParams(location.search);
  var auditId = params.get("a");
  var state = { audit: null, home: null, item: null, filter: { group: "", rating: "", q: "" } };

  // ---------- tiny DOM helpers (text only, never innerHTML) ----------
  function h(tag, attrs, kids) {
    var el = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    });
    (kids || []).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    });
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function list(arr) { return h("ul", { class: "grc-list" }, (arr || []).map(function (x) { return h("li", null, [x]); })); }
  function field(label, value) {
    if (value === undefined || value === null || value === "" || (Array.isArray(value) && !value.length)) return null;
    return h("div", { class: "grc-field" }, [h("div", { class: "grc-k", text: label }),
      Array.isArray(value) ? list(value) : h("div", { class: "grc-v", text: String(value) })]);
  }
  function chip(text, kind) { return h("span", { class: "grc-chip " + (kind || "") , text: text }); }
  function isIso(a) { return a.family === "iso" || a.kind === "iso42001" || a.kind === "iso27001"; }
  function plural(label, n) { return n === 1 ? label : label.replace(/y$/, "ie") + "s"; }
  function ratingKind(r) {
    r = (r || "").toLowerCase();
    if (!r) return "none";
    if (/not applicable|excluded/.test(r)) return "na";
    if (/major|other than|not met|not implemented|^high$/.test(r)) return "bad";
    if (/partial|minor|^moderate$/.test(r)) return "part";
    if (/ofi|^low$/.test(r)) return "low";
    return "good";
  }
  function pctBar(pct) {
    var bar = h("span", { class: "grc-bar" }, [h("span", { class: "grc-bar-fill" })]);
    bar.firstChild.style.width = Math.max(0, Math.min(100, pct || 0)) + "%";
    bar.firstChild.className = "grc-bar-fill " + (pct >= 85 ? "good" : pct >= 60 ? "part" : "bad");
    return bar;
  }
  function ring(pct) {
    var r = h("div", { class: "grc-ring", role: "img", "aria-label": pct + "% complete" }, [h("span", { text: pct + "%" })]);
    r.style.background = "conic-gradient(var(--athena) " + (pct * 3.6) + "deg, #e6eef0 0deg)";
    return r;
  }
  function msg(text, bad) {
    var m = document.getElementById("grc-msg");
    if (!m) return;
    m.textContent = text;
    m.className = "grc-msg " + (bad ? "bad" : "ok");
    m.hidden = !text;
    if (text && !bad) setTimeout(function () { if (m.textContent === text) m.hidden = true; }, 3500);
  }

  // ---------- data ----------
  function get(path) {
    return fetch(path, { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (r) {
      if (r.status === 403) throw new Error("Sign in through Cloudflare Access to use the assessor workspace.");
      if (!r.ok) throw new Error("Couldn't load the AI GRC Platform (" + r.status + ").");
      return r.json();
    });
  }
  function post(path, body) {
    return fetch(API + path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(body || {}) })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (r.status === 413) throw new Error("That's too much text in one save. Shorten it and try again.");
          if (!r.ok) throw new Error(j.detail || ("Save failed (" + r.status + ")"));
          return j;
        });
      });
  }
  function reloadAudit() { return get(API + "/audit/" + auditId).then(function (d) { state.audit = d; render(); }); }

  // Athena's chat on every GRC page knows what you're looking at: the audit, the stage and the control.
  function setContext() {
    var a = state.audit;
    window.TPP_CHAT_CONTEXT = { audit: auditId || "", stage: currentStage(), item: state.item || "" };
    var why = document.getElementById("try-why"), ev = document.getElementById("try-evidence");
    if (why) why.setAttribute("data-say", state.item ? "Why was " + state.item + " rated the way it was?" :
      a ? "How is the " + a.short + " audit scored?" : "What does the AI GRC Platform show?");
    if (ev) ev.setAttribute("data-say", state.item ? "What evidence supports " + state.item + "?" :
      a ? "What evidence was requested for the " + a.short + " audit?" : "Which audits are in the AI GRC Platform?");
  }

  // ---------- audit terms, in plain English ----------
  var TERMS = [
    ["Evidence request list (PBC)", "What the auditor asks the client to provide. PBC means \"prepared by client\"."],
    ["Fieldwork", "Testing each control against the evidence: reading documents, checking configuration, interviewing people, watching it work."],
    ["Finding", "A gap the audit found, written up with the condition, the requirement it misses, the cause, the effect and a recommendation."],
    ["Nonconformity (NC), major or minor", "ISO's word for a requirement not met. Major means the requirement isn't working at all; minor means a lapse."],
    ["Opportunity for improvement (OFI)", "Not a failure, just something that could work better. ISO audits note these alongside nonconformities."],
    ["Statement of Applicability (SoA)", "The ISO list of which Annex A controls apply, which don't and why."],
    ["POA&M", "Plan of Action and Milestones: the US federal name for a remediation plan. Each gap, who fixes it, the steps and the due date."],
    ["Current and target state", "Where the company scores today and where management decides it should be. The gap between them drives the roadmap."],
    ["Risk acceptance", "Management deciding, in writing, to live with a gap for now, with an owner and a date to look again."],
    ["Compensating control (CCW)", "PCI DSS's way to meet a requirement another way when the exact one can't be met, documented on a worksheet."]];
  function glossary() {
    var dl = h("dl", { class: "grc-terms" });
    TERMS.forEach(function (t) { dl.appendChild(h("dt", { text: t[0] })); dl.appendChild(h("dd", { text: t[1] })); });
    return h("details", { class: "card grc-glossary" }, [h("summary", { text: "Audit terms, in plain English" }), dl]);
  }

  // ---------- platform home ----------
  function renderHome(d) {
    var c = d.client;
    clear(root);
    root.appendChild(h("section", { class: "card intro grc-hero" }, [
      h("h1", { text: ADMIN ? "AI GRC Platform: assessor workspace" : "AI GRC Platform" }),
      h("p", { text: ADMIN ?
        "The working copy of every audit. Edit anything, run Athena's review, approve or override her drafts, then " +
        "publish. Visitors see only what you publish." :
        "TPP's internal audit system. Each audit is shown stage by stage, from the plan to remediation, with every " +
        "control, the evidence behind its rating, the findings and management's decisions. Athena, the AI GRC Analyst, " +
        "can draft; the assessor approves every word before it counts. You're seeing the published, read-only audits." }),
      h("p", { id: "grc-msg", class: "grc-msg", hidden: true, role: "status" }),
      h("div", { class: "grc-hero-btns" }, [
        h("button", { type: "button", class: "grc-replay", text: "How an audit flows ▶", onclick: function () { showIntro(true); } }),
        ADMIN ? h("a", { class: "grc-replay", href: "grc.html", text: "Public view" }) :
          h("a", { class: "grc-replay", href: "grc-admin.html", title: "Owner only: Google sign-in through Cloudflare Access", text: "🔒 Assessor login" }),
        // Same sign-in for this one-person demo; a real product would give management its own separate access.
        ADMIN ? null : h("a", { class: "grc-replay", href: "grc-admin.html", title: "Owner only: same Cloudflare Access sign-in as the assessor in this one-person demo; a real product would give management separate access", text: "🔒 Management login" })])
    ]));
    root.appendChild(clientCard(c));
    var grid = h("section", { class: "grc-audits", "aria-label": "Audits" });
    d.audits.forEach(function (s) { grid.appendChild(auditCard(s)); });
    root.appendChild(grid);
    root.appendChild(glossary());
    window.TPP_CHAT_CONTEXT = { audit: "", stage: "home", item: "" };
  }

  function clientCard(c) {
    var sec = h("section", { class: "card grc-client" }, [h("h2", { text: "Client: " + c.name })]);
    var rows = [["Business", "business"], ["Industry", "industry"], ["Size", "size"], ["Systems in scope", "systems"],
      ["AI systems", "ai_systems"], ["Regulatory context", "regulatory"], ["Providers", "providers"],
      ["Prior assessments", "prior_assessments"]];
    var grid = h("div", { class: "grc-fields two" });
    rows.forEach(function (r) {
      var f = field(r[0], c[r[1]]);
      if (f && ADMIN) f.appendChild(editButton(r[0], c[r[1]], function (val) {
        return post("/client", { field: r[1], value: val }).then(function () { return init().then(function () { msg("Saved."); }); });
      }));
      if (f) grid.appendChild(f);
    });
    sec.appendChild(grid);
    if (ADMIN) sec.appendChild(h("p", { class: "muted-line", text: "The client profile is pre-filled from what TPP has on record. Every field is editable." }));
    return sec;
  }

  function auditCard(s) {
    var p = s.progress;
    var head = h("div", { class: "grc-audit-head" }, [ring(p.pct), h("div", null, [
      h("h2", { text: s.short }), h("div", { class: "muted-line", text: s.framework }),
      h("div", { class: "grc-stage-now", text: p.current ? "Now: " + stageName(p.current) : "Audit complete \u00b7 remediation tracking" })])]);
    var res = h("div", { class: "grc-mini" });
    (s.functions || []).forEach(function (f) {
      res.appendChild(h("div", { class: "grc-mini-row" }, [h("span", { text: f.name }), pctBar(f.score),
        h("span", { class: "grc-mini-num", text: f.score + "%" })]));
    });
    var fsum = Object.keys(s.findings || {}).map(function (k) { return s.findings[k] + " " + k; }).join(", ");
    var open = s.open, openTxt = [];
    if (open.drafts) openTxt.push(open.drafts + " drafts to approve");
    if (open.unrated) openTxt.push(open.unrated + " not yet rated");
    if (open.evidence_outstanding) openTxt.push(open.evidence_outstanding + " evidence requests open");
    if (open.decisions_pending) openTxt.push(open.decisions_pending + " risk decisions pending");
    return h("article", { class: "card grc-audit" }, [head,
      h("p", { class: "grc-score" }, [h("strong", { text: s.overall === null ? "Not yet scored" : s.overall + "%" }),
        " overall across " + s.items + " " + plural(s.item_label, s.items)]),
      res,
      h("p", { class: "muted-line", text: "Findings: " + (fsum || "none yet") }),
      h("p", { class: "muted-line", text: openTxt.length ? "Open: " + openTxt.join(", ") : "No open items." }),
      h("a", { class: "cta grc-open", href: PAGE + "?a=" + s.id, text: "Open the " + s.short + " audit" })]);
  }

  // ---------- one audit ----------
  function stageInfo() { return (state.audit && state.audit.stage_info) || []; }
  function stageName(id) {
    var s = stageInfo().filter(function (x) { return x.id === id; })[0];
    return s ? s.name : ({ plan: "Plan", kickoff: "Kickoff", pbc: "Evidence requests", fieldwork: "Fieldwork",
      findings: "Findings", validation: "Validation", future: "Future state", report: "Report", readout: "Readout",
      remediation: "Remediation" })[id] || id;
  }
  function currentStage() {
    var hsh = (location.hash || "").replace("#", "");
    return hsh || (auditId ? "overview" : "home");
  }

  function stepper() {
    var a = state.audit, cur = currentStage();
    var nav = h("nav", { class: "grc-stepper", "aria-label": "Audit stages" });
    var steps = [{ id: "overview", name: "Dashboard", status: "complete" }].concat(a.summary.progress.stages)
      .concat([{ id: "outputs", name: "Outputs", status: a.summary.progress.complete ? "complete" : "locked" }]);
    steps.forEach(function (s, i) {
      nav.appendChild(h("a", { href: "#" + s.id, class: "grc-step " + s.status + (cur === s.id ? " on" : ""),
        "aria-current": cur === s.id ? "step" : null }, [
        h("span", { class: "grc-step-n", text: i === 0 ? "⌂" : s.id === "outputs" ? "↓" : String(i) }),
        h("span", { class: "grc-step-t", text: s.name })]));
    });
    return nav;
  }

  function adminBar() {
    if (!ADMIN) return null;
    function act(what, label, warn) {
      return h("button", { type: "button", class: "ghost", text: label, onclick: function () {
        var typed = window.prompt(warn + '\n\nType "' + what + '" to confirm.');
        if (typed !== what) { if (typed !== null) msg('Cancelled: type "' + what + '" exactly to confirm.', true); return; }
        post("/audit/" + auditId + "/" + what, { confirm: what }).then(function () { return reloadAudit().then(function () { msg("Done: " + label + "."); }); })
          .catch(function (e) { msg(e.message, true); });
      } });
    }
    return h("div", { class: "grc-adminbar" }, [
      h("span", { class: "grc-k", text: "Assessor actions" }),
      act("publish", "Publish", "Publish the working copy? Visitors will see it in place of the current published audit."),
      act("reset", "Reset to published", "Throw away every unpublished change and restore the published audit?"),
      act("blank", "Start blank engagement", "Start this audit from scratch on the working copy? The client profile and control list stay; every stage, rating, finding and decision is emptied. The published audit is untouched."),
      act("reload", "Reload from the repository", "Replace BOTH copies with the canonical audit from the repository?"),
      h("a", { class: "ghost", href: "#trail", text: "Audit trail" })]);
  }

  function renderAudit() {
    var a = state.audit, cur = currentStage();
    clear(root);
    root.appendChild(h("section", { class: "card grc-title" }, [
      h("a", { class: "grc-back", href: PAGE, text: "← AI GRC Platform" }),
      h("h1", { text: a.short + " audit" }),
      h("p", { class: "muted-line", text: a.framework + " · Tucker Payment Processing · " +
        (ADMIN ? "working copy (only you can see this)" : "published, read-only") }),
      h("p", { id: "grc-msg", class: "grc-msg", hidden: true, role: "status" }),
      adminBar(), stepper()]));
    root.appendChild(pickView(cur.split(":")[0])());
    var nextPrev = pager(cur);
    if (nextPrev) root.appendChild(nextPrev);
    setContext();
  }

  // The stage name comes from the address, so it is matched against fixed names, never used to look anything up.
  function pickView(name) {
    switch (name) {
      case "plan": return viewPlan;
      case "kickoff": return viewKickoff;
      case "pbc": return viewPbc;
      case "fieldwork": return viewFieldwork;
      case "findings": return viewFindings;
      case "validation": return viewValidation;
      case "future": return viewFuture;
      case "report": return viewReport;
      case "readout": return viewReadout;
      case "remediation": return viewRemediation;
      case "outputs": return viewOutputs;
      case "disclosure": return viewDisclosure;
      case "trail": return ADMIN ? viewTrail : viewOverview;
      default: return viewOverview;
    }
  }

  function pager(cur) {
    var order = ["overview"].concat(stageInfo().map(function (s) { return s.id; })).concat(["outputs"]);
    var i = order.indexOf(cur);
    if (i < 0) return null;
    return h("nav", { class: "grc-pager", "aria-label": "Previous and next stage" }, [
      i > 0 ? h("a", { class: "ghost", href: "#" + order[i - 1], text: "← " + (order[i - 1] === "overview" ? "Dashboard" : stageName(order[i - 1])) }) : h("span"),
      i < order.length - 1 ? h("a", { class: "cta", href: "#" + order[i + 1], text: (order[i + 1] === "outputs" ? "Outputs" : stageName(order[i + 1])) + " →" }) : h("span")]);
  }

  function stageCard(sid, kids) {
    var info = stageInfo().filter(function (s) { return s.id === sid; })[0] || { name: sid, about: "" };
    var st = state.audit.stages[sid] || {};
    var status = st.status || "not_started";
    var head = h("div", { class: "grc-stage-head" }, [h("h2", { text: info.name }),
      chip(status.replace("_", " "), status === "complete" ? "good" : status === "in_progress" ? "part" : "none")]);
    var card = h("section", { class: "card grc-stage" }, [head, h("p", { class: "muted-line", text: info.about })]);
    if (st.approved_by) card.appendChild(h("p", { class: "grc-signoff", text: "Approved by " + st.approved_by +
      (st.approved_at ? ", " + st.approved_at : "") + (st.approved_by_management ? " (management sign-off)" : "") }));
    kids.forEach(function (k) { if (k) card.appendChild(k); });
    if (ADMIN && sid !== "remediation") card.appendChild(h("div", { class: "grc-stage-actions" }, [
      status !== "complete" ? h("button", { type: "button", class: "cta", text: "Mark " + info.name.toLowerCase() + " complete",
        onclick: function () { post("/audit/" + auditId + "/stage/" + sid, { status: "complete" })
          .then(function () { return reloadAudit().then(function () { msg(info.name + " complete."); }); }).catch(function (e) { msg(e.message, true); }); } }) :
        h("button", { type: "button", class: "ghost", text: "Reopen",
          onclick: function () { post("/audit/" + auditId + "/stage/" + sid, { status: "in_progress" }).then(reloadAudit).catch(function (e) { msg(e.message, true); }); } })]));
    return card;
  }

  // Edit-in-place for one stage field (text, or a list edited one item per line).
  function editButton(label, value, save) {
    return h("button", { type: "button", class: "grc-edit", text: "Edit", "aria-label": "Edit " + label, onclick: function (ev) {
      var holder = ev.target.parentNode;
      var open = holder.querySelector(".grc-editbox");
      if (open) { open.querySelector("textarea").focus(); return; }
      var isList = Array.isArray(value);
      var ta = h("textarea", { rows: isList ? Math.max(3, value.length + 1) : 4, class: "grc-ta" });
      ta.value = isList ? value.join("\n") : (value || "");
      var box = h("div", { class: "grc-editbox" }, [ta, h("div", { class: "grc-row" }, [
        h("button", { type: "button", class: "cta", text: "Save", onclick: function () {
          var v = isList ? ta.value.split("\n").map(function (x) { return x.trim(); }).filter(Boolean) : ta.value;
          save(v).catch(function (e) { msg(e.message, true); });
        } }),
        h("button", { type: "button", class: "ghost", text: "Cancel", onclick: function () { box.remove(); } }),
        isList ? h("span", { class: "muted-line", text: "One per line." }) : null])]);
      holder.appendChild(box);
      ta.focus();
    } });
  }
  function stageField(sid, key, label, value) {
    var f = field(label, value) || (ADMIN ? h("div", { class: "grc-field" }, [h("div", { class: "grc-k", text: label }),
      h("div", { class: "grc-v muted-line", text: "Not recorded yet." })]) : null);
    if (f && ADMIN) f.appendChild(editButton(label, value === undefined ? (Array.isArray(value) ? [] : "") : value, function (v) {
      var body = { fields: {} }; body.fields[key] = v;
      return post("/audit/" + auditId + "/stage/" + sid, body).then(function () { return reloadAudit().then(function () { msg("Saved."); }); });
    }));
    return f;
  }

  // Dashboard
  function viewOverview() {
    var a = state.audit, s = a.summary, p = s.progress, open = s.open;
    var wrap = h("div", { class: "grc-dash" });
    var nowTxt = p.current ? stageName(p.current) : "Audit complete, remediation being tracked";
    var nextAction = p.current ? (open.drafts ? "Review " + open.drafts + " Athena drafts" :
      open.unrated ? "Rate " + open.unrated + " " + plural(a.item_label, 2) :
      open.evidence_outstanding ? "Chase " + open.evidence_outstanding + " evidence requests" :
      open.decisions_pending ? "Get management's sign-off on " + open.decisions_pending + " risk decisions" :
      "Complete the " + stageName(p.current).toLowerCase() + " stage") : "Track remediation to closure";
    wrap.appendChild(h("section", { class: "card grc-where" }, [ring(p.pct), h("div", null, [
      h("h2", { text: "Where this audit stands" }),
      h("p", null, [h("strong", { text: "Current stage: " }), nowTxt]),
      h("p", null, [h("strong", { text: "Next action: " }), nextAction]),
      h("div", { class: "grc-row" }, [h("a", { class: "cta", href: "#" + (p.current || "outputs"), text: p.current ? "Go to " + nowTxt : "See the outputs" }),
        p.current ? null : h("a", { class: "ghost", href: "#remediation", text: "Remediation tracking" })])])]));
    var tiles = h("div", { class: "grc-tiles" });
    [["Drafts awaiting approval", open.drafts], ["Not yet rated", open.unrated], ["Evidence outstanding", open.evidence_outstanding],
      ["Responses pending", open.responses_pending], ["Risk decisions pending", open.decisions_pending]].forEach(function (t) {
      tiles.appendChild(h("div", { class: "grc-tile " + (t[1] ? "warn" : "ok") }, [h("strong", { text: String(t[1]) }), h("span", { text: t[0] })]));
    });
    wrap.appendChild(h("section", { class: "card" }, [h("h2", { text: "Open items" }), tiles]));
    if (s.overall !== null) {
      var tbl = h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, [h("th", { text: a.kind === "csf" || a.kind === "airmf" ? "Function" : "Area" }),
        h("th", { text: "Score" }), h("th", { text: "Current" }), h("th", { text: "Target" })])])]);
      var tb = h("tbody");
      s.functions.forEach(function (f) {
        tb.appendChild(h("tr", null, [h("td", { text: f.name }), h("td", null, [pctBar(f.score), " " + f.score + "%"]),
          h("td", { text: f.current }), h("td", { text: f.target })]));
      });
      tbl.appendChild(tb);
      var fs = Object.keys(s.findings).map(function (k) { return chip(s.findings[k] + " " + k, ratingKind(k)); });
      wrap.appendChild(h("section", { class: "card" }, [h("h2", { text: "Headline results" }),
        h("p", null, [h("strong", { text: s.overall + "%" }), " overall across " + s.items + " " + plural(s.item_label, s.items)]), h("div", { class: "grc-scroll" }, [tbl]),
        h("p", { class: "grc-chips" }, [h("span", { class: "grc-k", text: "Findings " })].concat(fs))]));
    }
    var dec = keyDecisions();
    if (dec.length) wrap.appendChild(h("section", { class: "card" }, [h("h2", { text: "Key decisions so far" }), list(dec)]));
    wrap.appendChild(aiPanel(true));
    return wrap;
  }

  function keyDecisions() {
    var a = state.audit, st = a.stages, out = [];
    var plan = st.plan || {}, cat = plan.categorization || {};
    if (cat.overall) out.push("Categorization: " + cat.overall + (cat.why ? ". " + cat.why : ""));
    if (plan.population) out.push("Population: " + plan.population);
    if ((st.future || {}).target_tier) out.push("Target: " + st.future.target_tier + (st.future.target_note ? " - " + st.future.target_note : ""));
    a.findings.forEach(function (f) {
      var d = f.decision || {};
      if (d.type === "Accept") out.push(f.ref + " risk accepted by management: " + (d.rationale || "") + (d.review ? " Review: " + d.review + "." : ""));
    });
    return out;
  }

  function viewPlan() {
    var p = state.audit.stages.plan || {}, c = p.categorization || {};
    return stageCard("plan", [
      h("div", { class: "grc-fields" }, [
        stageField("plan", "objectives", "Objectives (why)", p.objectives || []),
        stageField("plan", "scope", "Scope (what)", p.scope),
        stageField("plan", "period", "Period", p.period),
        stageField("plan", "criteria", "Criteria (against what)", p.criteria || []),
        c.overall ? field("Categorization", [c.C ? "Confidentiality: " + c.C : null, c.I ? "Integrity: " + c.I : null,
          c.A ? "Availability: " + c.A : null, "Overall: " + c.overall, c.why].filter(Boolean)) : null,
        stageField("plan", "population", "Population", p.population),
        stageField("plan", "methods", "Methods (how)", p.methods || []),
        stageField("plan", "sampling", "Sampling", p.sampling),
        stageField("plan", "rating", "Rating and scoring", p.rating),
        stageField("plan", "independence", "Roles and independence", p.independence)]),
      state.audit.plan_file ? h("p", null, [h("a", { href: state.audit.plan_file, target: "_blank", rel: "noopener noreferrer", text: "The signed-off assessment plan (PDF)" })]) : null]);
  }

  function viewKickoff() {
    var k = state.audit.stages.kickoff || {};
    return stageCard("kickoff", [h("p", { class: "grc-note", text: "Meetings aren't simulated: this is the record the kickoff produced." }),
      h("div", { class: "grc-fields" }, [stageField("kickoff", "date", "Date", k.date),
        stageField("kickoff", "attendees", "Attendees", k.attendees || []),
        stageField("kickoff", "confirmed_scope", "Confirmed scope", k.confirmed_scope),
        stageField("kickoff", "assumptions", "Assumptions", k.assumptions || []),
        stageField("kickoff", "evidence_due", "Evidence due", k.evidence_due)])]);
  }

  function viewPbc() {
    var reqs = (state.audit.stages.pbc || {}).requests || [];
    var counts = {};
    reqs.forEach(function (r) { counts[r.status] = (counts[r.status] || 0) + 1; });
    var tb = h("tbody");
    reqs.forEach(function (r) {
      var statusCell = ADMIN ? select(["requested", "received", "accepted", "insufficient", "re-requested"], r.status, function (v) {
        post("/audit/" + auditId + "/pbc/" + r.id, { status: v }).then(function () { return reloadAudit().then(function () { msg("Saved."); }); }).catch(function (e) { msg(e.message, true); });
      }) : chip(r.status, r.status === "accepted" ? "good" : r.status === "insufficient" ? "bad" : "part");
      tb.appendChild(h("tr", null, [h("td", { text: r.id }), h("td", { class: "grc-mono", text: r.request }),
        h("td", { text: r.supports.length + " " + plural(state.audit.item_label, r.supports.length), title: r.supports.join(", ") }),
        h("td", null, [statusCell])]));
    });
    return stageCard("pbc", [
      h("p", null, [reqs.length + " requests · " + Object.keys(counts).map(function (k) { return counts[k] + " " + k; }).join(", ")]),
      h("div", { class: "grc-row" }, [h("button", { type: "button", class: "ghost", text: "Download the evidence request list (CSV)", onclick: function () {
        csv("evidence-request-list-" + auditId + ".csv", [["Request", "Evidence requested", "Supports", "Status"]].concat(
          reqs.map(function (r) { return [r.id, r.request, r.supports.join(" "), r.status]; })));
      } })]),
      h("div", { class: "grc-scroll" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, [h("th", { text: "#" }),
        h("th", { text: "Evidence requested" }), h("th", { text: "Supports" }), h("th", { text: "Status" })])]), tb])])]);
  }

  function select(options, value, onchange, placeholder) {
    var s = h("select", { class: "grc-select", onchange: function () { onchange(s.value); } });
    if (placeholder !== undefined) s.appendChild(h("option", { value: "", text: placeholder }));
    options.forEach(function (o) { var op = h("option", { value: o, text: o }); if (o === value) op.selected = true; s.appendChild(op); });
    return s;
  }

  function scaleFor(it) {
    var a = state.audit, sc = a.scales;
    if (isIso(a)) return sc[it.section === "annex_a" ? "iso_annex_a" : "iso_clauses"];
    return sc[a.kind];
  }

  // Fieldwork: the one grid-style page.
  function viewFieldwork() {
    var a = state.audit, f = state.filter;
    var groups = a.groups.map(function (g) { return g.name; });
    var ratings = [];
    a.items.forEach(function (it) { if (it.rating && ratings.indexOf(it.rating) < 0) ratings.push(it.rating); });
    var q = h("input", { type: "search", class: "grc-search", placeholder: "Search controls and evidence", value: f.q });
    q.addEventListener("input", function () { f.q = q.value; drawRows(); });
    var gsel = select(groups, f.group, function (v) { f.group = v; drawRows(); }, "All " + ({ csf: "families", airmf: "functions", pci: "requirements", euaia: "duties" }[a.kind] || "clauses and Annex A"));
    var filters = h("div", { class: "grc-filters" }, [gsel,
      select(ratings, f.rating, function (v) { f.rating = v; drawRows(); }, "Any rating"), q]);
    var gsum = h("div", { class: "grc-groups" });
    a.groups.forEach(function (g) {
      gsum.appendChild(h("button", { type: "button", class: "grc-group" + (f.group === g.name ? " on" : ""), "data-group": g.name, "aria-pressed": f.group === g.name ? "true" : "false", onclick: function () {
        f.group = f.group === g.name ? "" : g.name; gsel.value = f.group; drawRows(); } }, [h("span", { text: g.code || g.name }),
        h("small", { text: g.score === null ? "n/a" : g.score + "%" })]));
    });
    var tb = h("tbody"), shown = h("p", { class: "muted-line" });
    function drawRows() {
      clear(tb);
      Array.prototype.forEach.call(gsum.children, function (b) {
        var on = b.getAttribute("data-group") === f.group;
        b.className = "grc-group" + (on ? " on" : ""); b.setAttribute("aria-pressed", on ? "true" : "false");
      });
      var n = 0, qq = (f.q || "").toLowerCase();
      a.items.forEach(function (it) {
        if (f.group && (it.group_name || it.group) !== f.group) return;
        if (f.rating && it.rating !== f.rating) return;
        if (qq && JSON.stringify([it.id, it.title, it.narrative, it.evidence]).toLowerCase().indexOf(qq) < 0) return;
        n++;
        var pending = it.ai && it.ai.draft && (!it.ai.outcome || it.ai.outcome === "pending");
        tb.appendChild(h("tr", { class: "grc-click" + (state.item === it.id ? " on" : ""), tabindex: "0", role: "button", "data-id": it.id,
          "aria-label": it.id + " " + it.title + ", " + (it.rating || "not rated") + ". Open details.",
          onclick: function () { openItem(it.id); },
          onkeydown: function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openItem(it.id); } } }, [
          h("td", { class: "grc-mono", text: it.id }), h("td", { text: it.title }),
          h("td", null, [it.rating ? chip(it.rating, ratingKind(it.applicable === false ? "not applicable" : it.rating)) : chip("not rated", "none"),
            pending ? chip("Athena draft", "ai") : null]),
          h("td", { text: String((it.evidence || []).length + (it.notes || []).length) }),
          h("td", { text: (it.findings || []).join(", ") })]));
      });
      shown.textContent = n + " of " + a.items.length + " " + a.item_label + "s shown. Click one for its evidence, narrative and history.";
    }
    drawRows();
    var detail = h("div", { id: "grc-detail" });
    var card = stageCard("fieldwork", [gsum, filters, shown,
      h("div", { class: "grc-scroll tall" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, [
        h("th", { text: "ID" }), h("th", { text: "Title" }), h("th", { text: "Rating" }), h("th", { text: "Evidence" }),
        h("th", { text: "Finding" })])]), tb])]), detail,
      ADMIN ? athenaControls() : null]);
    if (state.item) setTimeout(function () { drawDetail(detail); }, 0);
    return card;
  }

  function openItem(id) {
    state.item = id;
    Array.prototype.forEach.call(document.querySelectorAll("tr.grc-click"), function (r) { r.classList.toggle("on", r.getAttribute("data-id") === id); });
    var d = document.getElementById("grc-detail");
    if (d) { drawDetail(d); d.scrollIntoView({ behavior: "smooth", block: "start" }); }
    setContext();
  }

  function itemById(id) { return state.audit.items.filter(function (x) { return x.id === id; })[0]; }

  function drawDetail(box) {
    clear(box);
    var it = itemById(state.item);
    if (!it) return;
    var a = state.audit;
    var card = h("article", { class: "grc-detail" }, [h("h3", null, [h("span", { class: "grc-mono", text: it.id + " " }), it.title])]);
    var meta = [it.group_name, it.baseline ? "Baseline: " + it.baseline : null, it.responsibility ? "Responsibility: " + it.responsibility : null,
      it.method ? "Method: " + it.method : null].filter(Boolean).join(" · ");
    card.appendChild(h("p", { class: "muted-line", text: meta }));
    if (ADMIN) {
      var basis = h("input", { type: "text", class: "grc-input", maxlength: "1000", placeholder: "Basis for judgment (required to change a rating)" });
      var rs = select(scaleFor(it) || [], it.rating, function () {}, "Not rated");
      var app = h("input", { type: "checkbox" }); app.checked = it.applicable !== false;
      var nar = h("textarea", { class: "grc-ta", rows: "4" }); nar.value = it.narrative || "";
      card.appendChild(h("div", { class: "grc-edit-grid" }, [h("label", null, ["Rating ", rs]), h("label", null, [app, " Applicable"]), basis]));
      card.appendChild(h("label", { class: "grc-k", text: it.section === "annex_a" ? "Justification / narrative" : "Assessment narrative" }));
      card.appendChild(nar);
      card.appendChild(h("div", { class: "grc-row" }, [h("button", { type: "button", class: "cta", text: "Save", onclick: function () {
        var body = { narrative: nar.value, basis: basis.value };
        if (app.checked !== (it.applicable !== false)) body.applicable = app.checked;
        if (rs.value !== (it.rating || "")) body.rating = rs.value;
        if (it.section === "annex_a") body.justification = nar.value;
        post("/audit/" + auditId + "/item/" + encodeURIComponent(it.id), body).then(function () { return reloadAudit().then(function () { msg("Saved " + it.id + "."); }); })
          .catch(function (e) { msg(e.message, true); });
      } })]));
    } else {
      card.appendChild(h("p", null, [h("strong", { text: "Rating: " }), chip(it.rating || "not rated", ratingKind(it.rating))]));
      card.appendChild(field("Assessment narrative", it.narrative));
    }
    // Athena's draft for this control, waiting for the assessor
    if (it.ai && it.ai.draft) card.appendChild(draftBox(it));
    // Evidence
    var ev = h("div", { class: "grc-evidence" }, [h("h4", { text: "Evidence (" + (it.evidence || []).length + ")" })]);
    (it.evidence || []).forEach(function (e, i) {
      ev.appendChild(h("div", { class: "grc-ev" }, [chip(e.type, "ev"), " ",
        e.type === "link" && /^https:\/\//.test(e.ref) ? h("a", { href: e.ref, target: "_blank", rel: "noopener noreferrer", text: e.ref }) : h("span", { class: "grc-mono", text: e.ref || "" }),
        e.text ? h("div", { class: "muted-line", text: e.text }) : null,
        ADMIN ? h("button", { type: "button", class: "grc-x", text: "Remove", "aria-label": "Remove evidence", onclick: function () {
          post("/audit/" + auditId + "/item/" + encodeURIComponent(it.id), { remove_evidence: i }).then(reloadAudit).catch(function (er) { msg(er.message, true); });
        } }) : null]));
    });
    if (ADMIN) {
      var et = select(["artifact", "link", "description", "test", "sample"], "artifact", function () {});
      var er = h("input", { type: "text", class: "grc-input", maxlength: "300", placeholder: "File, config, report or https:// link" });
      var ex = h("input", { type: "text", class: "grc-input", maxlength: "1500", placeholder: "What it shows (optional)" });
      ev.appendChild(h("div", { class: "grc-add" }, [et, er, ex, h("button", { type: "button", class: "ghost", text: "Add evidence", onclick: function () {
        if (!er.value.trim() && !ex.value.trim()) { msg("Say what the evidence is first.", true); return; }
        post("/audit/" + auditId + "/item/" + encodeURIComponent(it.id), { add_evidence: { type: et.value, ref: er.value, text: ex.value } }).then(function () { return reloadAudit().then(function () { msg("Evidence added."); }); })
          .catch(function (e) { msg(e.message, true); });
      } })]));
    }
    card.appendChild(ev);
    // Interviews, observations and judgment notes
    var notes = h("div", { class: "grc-evidence" }, [h("h4", { text: "Interviews, observations and judgment" })]);
    if (!(it.notes || []).length) notes.appendChild(h("p", { class: "muted-line", text: "None recorded." }));
    (it.notes || []).forEach(function (n) {
      notes.appendChild(h("div", { class: "grc-ev" }, [chip(n.type, n.type === "judgment" ? "ai" : "ev"), " ", h("span", { text: n.text }),
        h("div", { class: "muted-line", text: [n.who, n.when].filter(Boolean).join(", ") })]));
    });
    if (ADMIN) {
      var nt = select(["interview", "observation", "note"], "interview", function () {});
      var nw = h("input", { type: "text", class: "grc-input", maxlength: "120", placeholder: "Who (role)" });
      var nx = h("input", { type: "text", class: "grc-input", maxlength: "1500", placeholder: "What was said or seen" });
      notes.appendChild(h("div", { class: "grc-add" }, [nt, nw, nx, h("button", { type: "button", class: "ghost", text: "Add", onclick: function () {
        post("/audit/" + auditId + "/item/" + encodeURIComponent(it.id), { add_note: { type: nt.value, who: nw.value, text: nx.value } })
          .then(function () { return reloadAudit().then(function () { msg("Added."); }); }).catch(function (e) { msg(e.message, true); });
      } })]));
      notes.appendChild(h("p", { class: "muted-line", text: "How Athena weighs these: an interview alone is a lead; an interview backed by an observation or an artifact is credible; your own observation is strong evidence the control operated when you saw it." }));
    }
    card.appendChild(notes);
    if (it.ccw) {
      var cw = h("div", { class: "grc-note" }, [h("h4", { text: "Compensating control worksheet" })]);
      [["Requirement", it.ccw.req], ["Constraint", it.ccw.constraint], ["Objective", it.ccw.objective], ["Identified risk", it.ccw.risk],
        ["Compensating controls", it.ccw.controls], ["Validation", it.ccw.validation], ["Maintenance", it.ccw.maintenance]]
        .forEach(function (r) { var f = field(r[0], r[1]); if (f) cw.appendChild(f); });
      card.appendChild(cw);
    }
    if ((it.foundation || []).length) card.appendChild(field("ISO/IEC 42001 foundation", it.foundation.join(", ")));
    if ((it.findings || []).length) card.appendChild(field("Linked findings", it.findings.join(", ")));
    if ((it.maps_to || []).length) card.appendChild(field("Maps to", it.maps_to.join(", ")));
    box.appendChild(card);
  }

  function draftBox(it) {
    var ai = it.ai, d = ai.draft || {};
    var pending = !ai.outcome || ai.outcome === "pending";
    var box = h("div", { class: "grc-draft" + (pending ? " pending" : "") }, [
      h("h4", { text: pending ? "Athena's draft (not counted until you decide)" : "Athena's draft (" + ai.outcome + ")" }),
      h("p", null, [h("strong", { text: "Proposed: " }), chip(d.rating || "?", ratingKind(d.rating)), " confidence " + (d.confidence || "?")]),
      field("Rationale", d.rationale), field("Evidence check", d.evidence_check ? ((d.evidence_check.sufficient ? "Sufficient" : "Insufficient") +
        (d.evidence_check.gaps && d.evidence_check.gaps.length ? ". Gaps: " + d.evidence_check.gaps.join("; ") : "")) : null),
      field("Design or operation", d.design_vs_operating), field("Draft finding", d.finding_draft ? (d.finding_draft.title || "") + ": " + (d.finding_draft.condition || "") : null),
      field("Follow-up questions she would ask", d.follow_up_questions), d.flags && d.flags.length ? field("Flags", d.flags) : null,
      !pending && ai.basis ? field("Assessor's reason", ai.basis) : null]);
    if (ADMIN && pending) {
      var basis = h("input", { type: "text", class: "grc-input", maxlength: "1000", placeholder: "Your reason (required to override or reject)" });
      var rs = select(scaleFor(it) || [], d.rating, function () {});
      box.appendChild(h("div", { class: "grc-row" }, [
        h("button", { type: "button", class: "cta", text: "Approve as is", onclick: function () { decide(it.id, "approve", null, ""); } }),
        rs, h("button", { type: "button", class: "ghost", text: "Edit then approve", onclick: function () { decide(it.id, "edit", rs.value, basis.value); } }),
        h("button", { type: "button", class: "ghost", text: "Reject", onclick: function () { decide(it.id, "reject", null, basis.value); } }), basis]));
    }
    return box;
  }
  function decide(id, action, rating, basis) {
    var body = { action: action, basis: basis || "" };
    if (rating) body.rating = rating;
    post("/audit/" + auditId + "/item/" + encodeURIComponent(id) + "/decide", body).then(function () { return reloadAudit().then(function () { msg("Decision recorded."); }); })
      .catch(function (e) { msg(e.message, true); });
  }

  // Athena's review controls (assessor workspace only). The endpoints live in app/grc/athena.py.
  function athenaControls() {
    var a = state.audit;
    var gsel = select(a.groups.map(function (g) { return g.name; }), "", function () {}, "Choose a family, function or clause group");
    var out = h("p", { class: "muted-line", id: "athena-est" });
    return h("div", { class: "grc-athena" }, [h("h4", { text: "Ask Athena to review" }),
      h("p", { class: "muted-line", text: "Athena drafts a rating, rationale, evidence check, follow-up questions and any finding for each control in the group. Nothing counts until you approve, edit or reject it. Evidence is passed to her as untrusted data; attack test records go as labels and counts, never raw attack text." }),
      h("div", { class: "grc-row" }, [gsel,
        h("button", { type: "button", class: "ghost", text: "Estimate cost", onclick: function () {
          if (!gsel.value) return;
          post("/audit/" + auditId + "/athena/estimate", { group: gsel.value }).then(function (r) {
            out.textContent = r.items + " " + a.item_label + "s, about " + r.tokens + " tokens, about $" + r.usd.toFixed(3) +
              ". Budget left this month: $" + r.month_left.toFixed(2) + ".";
          }).catch(function (e) { msg(e.message, true); });
        } }),
        h("button", { type: "button", class: "cta", text: "Run Athena's review", onclick: function (ev) {
          if (!gsel.value) return;
          ev.target.disabled = true; out.textContent = "Athena is reviewing…";
          post("/audit/" + auditId + "/athena/review", { group: gsel.value }).then(function (r) {
            msg("Athena drafted " + r.drafted + " " + a.item_label + "s. Review them below."); reloadAudit();
          }).catch(function (e) { msg(e.message, true); ev.target.disabled = false; out.textContent = ""; });
        } }),
        h("button", { type: "button", class: "ghost", text: "Calibration run (blind)", title: "Athena rates the group without seeing your ratings; results go to the disclosure page, not the audit", onclick: function (ev) {
          if (!gsel.value) return;
          ev.target.disabled = true;
          loop("calibrate", gsel.value, out, function (tot, last) {
            msg("Calibration: Athena agreed with you on " + (last.agreement === null ? "-" : last.agreement + "%") + " of " + last.n + ". See the disclosure page.");
            reloadAudit();
          }, function () { ev.target.disabled = false; });
        } })]), out]);
  }

  // Athena works one batch per request; ask for the next until the group is done.
  function loop(kind, group, out, done, always) {
    var tot = { drafted: 0, usd: 0, problems: [] };
    function step(offset) {
      out.textContent = (kind === "review" ? "Athena is reviewing" : "Athena is rating blind") + "\u2026 " + offset + " done";
      return post("/audit/" + auditId + "/athena/" + kind, { group: group, offset: offset }).then(function (r) {
        tot.drafted += r.drafted || 0; tot.usd += r.usd || 0; tot.problems = tot.problems.concat(r.problems || []);
        if (r.next_offset !== null && r.next_offset !== undefined) return step(r.next_offset);
        out.textContent = ""; done(tot, r);
      });
    }
    step(0).catch(function (e) { msg(e.message, true); out.textContent = ""; }).then(always);
  }

  function findingCard(f, extra) {
    var isNc = f.kind === "nc" || f.kind === "ofi";
    var c = h("article", { class: "grc-finding " + ratingKind(f.grade || f.risk) }, [
      h("h3", null, [h("span", { class: "grc-mono", text: f.ref + " " }), f.title || ""]),
      h("p", null, [chip(f.grade ? f.grade : f.risk + " risk", ratingKind(f.grade || f.risk)), " ", chip(f.status || "Open", "none"),
        f.ai && f.ai.draft ? chip("drafted by Athena", "ai") : null])]);
    [["Clause", f.clause], ["Requirement", f.requirement], ["Condition" + (isNc ? " (objective evidence)" : ""), f.condition],
      ["Criteria", f.criteria], ["Cause" + (isNc ? " (root cause)" : ""), f.cause], ["Effect", f.effect],
      ["Correction", f.correction], [isNc ? (f.kind === "ofi" ? "Opportunity" : "Corrective action") : "Recommendation", f.recommendation],
      ["Maps to", (f.maps_to || []).join(", ")], ["Controls", (f.controls || []).join(", ")]].forEach(function (r) {
      var el = field(r[0], r[1]); if (el) c.appendChild(el);
    });
    (extra || []).forEach(function (x) { if (x) c.appendChild(x); });
    return c;
  }

  function findingEditor(f) {
    if (!ADMIN) return null;
    var keys = ["title", "condition", "criteria", "cause", "effect", "recommendation"];
    if (isIso(state.audit)) keys = ["title", "clause", "requirement", "condition", "cause", "correction", "recommendation"];
    var box = h("details", { class: "grc-editbox" }, [h("summary", { text: "Edit this finding" })]);
    var inputs = {};
    keys.forEach(function (k) {
      var ta = h("textarea", { class: "grc-ta", rows: "2" }); ta.value = f[k] || ""; inputs[k] = ta;
      box.appendChild(h("label", { class: "grc-k", text: k })); box.appendChild(ta);
    });
    var sev = isIso(state.audit) ? select(["Major", "Minor", "OFI"], f.grade, function () {}) : select(["High", "Moderate", "Low"], f.risk, function () {});
    var basis = h("input", { type: "text", class: "grc-input", placeholder: "Basis for judgment (why this changed)" });
    box.appendChild(h("div", { class: "grc-row" }, [sev, basis, h("button", { type: "button", class: "cta", text: "Save finding", onclick: function () {
      var fields = { basis: basis.value };
      keys.forEach(function (k) { if (inputs[k].value !== (f[k] || "")) fields[k] = inputs[k].value; });
      var sk = isIso(state.audit) ? "grade" : "risk";
      if (sev.value !== f[sk]) fields[sk] = sev.value;
      post("/audit/" + auditId + "/finding/" + f.ref, { fields: fields }).then(function () { return reloadAudit().then(function () { msg("Saved " + f.ref + "."); }); })
        .catch(function (e) { msg(e.message, true); });
    } }), h("button", { type: "button", class: "ghost", text: "Remove finding", onclick: function () {
      if (basis.value.length < 5) { msg("Say why the finding is removed (basis for judgment).", true); return; }
      post("/audit/" + auditId + "/finding/" + f.ref, { fields: { delete: true, basis: basis.value } }).then(reloadAudit).catch(function (e) { msg(e.message, true); });
    } })]));
    return box;
  }

  function viewFindings() {
    var a = state.audit;
    var kids = [h("p", null, [a.findings.length + " findings. Every rating behind them is in Fieldwork; every finding states condition, criteria, cause, effect and recommendation."])];
    a.findings.forEach(function (f) {
      var pending = f.ai && f.ai.draft && (!f.ai.outcome || f.ai.outcome === "pending");
      kids.push(findingCard(f, [pending && ADMIN ? h("div", { class: "grc-row" }, [
        h("button", { type: "button", class: "cta", text: "Approve Athena's finding", onclick: function () {
          post("/audit/" + auditId + "/finding/" + f.ref + "/decide", { action: "approve" }).then(reloadAudit).catch(function (e) { msg(e.message, true); }); } }),
        h("button", { type: "button", class: "ghost", text: "Reject", onclick: function () {
          var why = window.prompt("Why reject this finding?"); if (!why) return;
          post("/audit/" + auditId + "/finding/" + f.ref + "/decide", { action: "reject", basis: why }).then(reloadAudit).catch(function (e) { msg(e.message, true); }); } })]) : null,
        findingEditor(f)]));
    });
    if (ADMIN) kids.push(h("button", { type: "button", class: "ghost", text: "Add a finding", onclick: function () {
      var t = window.prompt("Finding title"); if (!t) return;
      post("/audit/" + auditId + "/finding", { fields: { title: t } }).then(function () { return reloadAudit().then(function () { msg("Finding added."); }); }).catch(function (e) { msg(e.message, true); });
    } }));
    return stageCard("findings", kids);
  }

  function viewValidation() {
    var a = state.audit, v = a.stages.validation || {};
    var kids = [h("p", { class: "grc-note", text: "Findings are walked with the control owners before the report, so nothing surprises anyone at the readout. Management's position is recorded per finding." }),
      stageField("validation", "note", "Validation record", v.note)];
    a.findings.forEach(function (f) {
      var r = f.response || {};
      var row = h("div", { class: "grc-resp" }, [h("div", null, [h("span", { class: "grc-mono", text: f.ref + " " }), f.title || ""]),
        h("p", null, [chip(r.position || "No response", r.position === "Agree" ? "good" : r.position === "Disagree" ? "bad" : "part"), " ", r.text || ""])]);
      if (ADMIN) {
        var pos = select(["Agree", "Partially agree", "Disagree"], r.position || "Agree", function () {});
        var tx = h("input", { type: "text", class: "grc-input", value: r.text || "", maxlength: "2000", placeholder: "Management's response" });
        row.appendChild(h("div", { class: "grc-row" }, [pos, tx, h("button", { type: "button", class: "ghost", text: "Save", onclick: function () {
          post("/audit/" + auditId + "/finding/" + f.ref, { fields: { response: { position: pos.value, text: tx.value } } }).then(function () { return reloadAudit().then(function () { msg("Saved."); }); })
            .catch(function (e) { msg(e.message, true); });
        } })]));
      }
      kids.push(row);
    });
    return stageCard("validation", kids);
  }

  function viewFuture() {
    var a = state.audit, fu = a.stages.future || {};
    var kids = [h("p", { class: "grc-note", text: "The assessor recommends; management decides. The target and every risk decision below are management's sign-off, not the assessor's, and Athena never accepts risk." }),
      stageField("future", "target_tier", "Target", fu.target_tier), stageField("future", "target_note", "Target note", fu.target_note)];
    var s = a.summary;
    var tb = h("tbody");
    s.functions.forEach(function (f) { tb.appendChild(h("tr", null, [h("td", { text: f.name }), h("td", { text: f.score + "%" }), h("td", { text: f.current }), h("td", { text: f.target })])); });
    kids.push(h("h3", { text: "Current vs target" }));
    kids.push(h("div", { class: "grc-scroll" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, [h("th", { text: "Area" }), h("th", { text: "Score" }), h("th", { text: "Current" }), h("th", { text: "Target" })])]), tb])]));
    if (a.profile) {
      var gap = a.profile.filter(function (p) { return p.current !== p.target; }).length;
      kids.push(h("p", { class: "muted-line", text: a.profile.length + " CSF subcategories in the profile; " + gap + " below their target of Achieved. The full current vs target profile is in the outputs." }));
    }
    kids.push(h("h3", { text: "Prioritized roadmap" }));
    a.roadmap.forEach(function (b) {
      kids.push(h("h4", { text: "Within " + b.within_days + " days" }));
      kids.push(h("div", { class: "grc-scroll" }, [h("table", { class: "grc-table" }, [h("tbody", null, b.items.map(function (x) {
        return h("tr", null, [h("td", { class: "grc-mono", text: x.ref }), h("td", null, [chip(x.risk, ratingKind(x.risk))]), h("td", { text: x.action || x.title }), h("td", { text: x.decision })]);
      }))])]));
    });
    kids.push(h("h3", { text: "Risk decisions (management)" }));
    a.findings.forEach(function (f) {
      var d = f.decision || {};
      var row = h("div", { class: "grc-resp" }, [h("div", null, [h("span", { class: "grc-mono", text: f.ref + " " }), f.title || ""]),
        h("p", null, [chip(d.type || "Undecided", d.type === "Accept" ? "part" : "good"), " Owner: " + (d.owner || "-") + " · due in " + (d.due_days || "?") + " days" +
          (d.review ? " · review " + d.review : "") + (d.approved_by_management ? " · signed off by management (" + d.approved_by_management + ")" : " · not signed off")]),
        d.rationale ? h("p", { class: "muted-line", text: d.rationale }) : null]);
      if (ADMIN) {
        var types = isIso(state.audit) && f.kind === "nc" ? ["Corrective action"] : isIso(state.audit) && f.kind === "ofi" ? ["Improve", "Accept"] : ["Mitigate", "Accept", "Transfer", "Avoid"];
        var ty = select(types, d.type, function () {});
        var ow = h("input", { type: "text", class: "grc-input", value: d.owner || "", placeholder: "Owner" });
        var du = h("input", { type: "number", class: "grc-input short", value: d.due_days || 90, min: "1", max: "730" });
        var rv = h("input", { type: "text", class: "grc-input", value: d.review || "", placeholder: "Review date (needed to accept)" });
        var ra = h("input", { type: "text", class: "grc-input", value: d.rationale || "", placeholder: "Rationale (needed to accept)" });
        var so = h("input", { type: "checkbox" }); so.checked = !!d.approved_by_management;
        row.appendChild(h("div", { class: "grc-row wrap" }, [ty, ow, du, rv, ra, h("label", null, [so, " Management sign-off"]),
          h("button", { type: "button", class: "ghost", text: "Save decision", onclick: function () {
            post("/audit/" + auditId + "/finding/" + f.ref, { fields: { decision: { type: ty.value, owner: ow.value, due_days: Math.max(1, parseInt(du.value, 10) || 90), review: rv.value, rationale: ra.value, signoff: so.checked } } })
              .then(function () { return reloadAudit().then(function () { msg("Saved."); }); }).catch(function (e) { msg(e.message, true); });
          } })]));
      }
      kids.push(row);
    });
    return stageCard("future", kids);
  }

  function viewReport() {
    var a = state.audit, r = a.stages.report || {};
    var kids = [h("p", null, ["The report is generated from the approved audit record, never by the AI. Until every stage before it is complete it renders as a watermarked DRAFT."]),
      stageField("report", "exec_summary", "Executive summary (assessor's words; Athena may draft it, you approve)", r.exec_summary)];
    if ((r.qa || []).length) kids.push(h("h3", { text: "Quality review checklist" }), list(r.qa.map(function (q) { return (q.ok ? "✓ " : "✗ ") + q.check; })));
    kids.push(h("div", { class: "grc-row" }, [h("button", { type: "button", class: "cta", text: a.summary.progress.complete ? "Generate the report (PDF)" : "Preview the DRAFT report (PDF)",
      onclick: function () { makeReport(!a.summary.progress.complete); } }),
      r.file ? h("a", { class: "ghost", href: r.file, target: "_blank", rel: "noopener noreferrer", text: "The original signed-off report (PDF)" }) : null]));
    return stageCard("report", kids);
  }

  function viewReadout() {
    var r = state.audit.stages.readout || {};
    return stageCard("readout", [h("p", { class: "grc-note", text: "Meetings aren't simulated: this is the record the readout produced." }),
      h("div", { class: "grc-fields" }, [stageField("readout", "date", "Date", r.date), stageField("readout", "attendees", "Attendees", r.attendees || []),
        stageField("readout", "decisions", "Decisions", r.decisions || []), stageField("readout", "follow_ups", "Follow-ups", r.follow_ups || [])])]);
  }

  function viewRemediation() {
    var a = state.audit;
    var tb = h("tbody");
    a.findings.forEach(function (f) {
      var d = f.decision || {};
      var statusCell = ADMIN ? select(["Open", "In progress", "Closed", "Closed - verified"], f.status || "Open", function (v) {
        post("/audit/" + auditId + "/finding/" + f.ref, { fields: { status: v } }).then(function () { return reloadAudit().then(function () { msg("Saved."); }); }).catch(function (e) { msg(e.message, true); });
      }) : chip(f.status || "Open", /Closed/.test(f.status || "") ? "good" : "part");
      tb.appendChild(h("tr", null, [h("td", { class: "grc-mono", text: f.ref }), h("td", { text: f.title }), h("td", { text: d.type || "" }),
        h("td", { text: d.owner || "" }), h("td", { text: (d.due_days || "?") + " days" }), h("td", null, [statusCell])]));
    });
    return stageCard("remediation", [h("p", null, ["Findings are tracked to closure through the roadmap; a closure counts only once it's verified by testing again."]),
      h("div", { class: "grc-scroll" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, ["Ref", "Finding", "Decision", "Owner", "Due", "Status"].map(function (x) { return h("th", { text: x }); }))]), tb])])]);
  }

  // ---------- AI disclosure and the disagreement view ----------
  function aiPanel(small) {
    var u = state.audit.ai_use;
    var box = h("section", { class: "card grc-disclosure" }, [h("h2", { text: "AI use in this audit" })]);
    var cal = u.calibration || {};
    if (cal.n) box.appendChild(h("p", null, [h("strong", { text: "Calibration: " }), "rating blind on " + cal.n + " " + state.audit.item_label +
      "s, Athena agreed with the assessor's final rating " + cal.agreement + "% of the time. ", h("a", { href: "#disclosure", text: "See every disagreement" })]));
    if (!u.drafted) {
      box.appendChild(h("p", { text: "No part of this audit was drafted by AI. Every rating, narrative and finding was written by the assessor. Athena can draft in the assessor workspace; when she does, this box shows how her drafts compared with the final audit." }));
      return box;
    }
    box.appendChild(h("p", { text: "Portions of this audit were drafted by Athena, an AI assistant. Every item was reviewed and approved by the assessor before it reached this report." }));
    box.appendChild(h("div", { class: "grc-tiles" }, [["Drafted", u.drafted], ["Accepted as is", u.accepted], ["Edited", u.edited], ["Rejected", u.rejected],
      ["Rating agreement", u.agreement === null ? "-" : u.agreement + "%"]].map(function (t) { return h("div", { class: "grc-tile" }, [h("strong", { text: String(t[1]) }), h("span", { text: t[0] })]); })));
    box.appendChild(h("a", { class: "cta", href: "#disclosure", text: "Show where the assessor and Athena disagreed" }));
    return box;
  }

  function viewDisclosure() {
    var u = state.audit.ai_use;
    var tb = h("tbody");
    u.disagreements.forEach(function (d) {
      tb.appendChild(h("tr", null, [h("td", { class: "grc-mono", text: d.id }), h("td", null, [chip(d.athena.rating || "-", ratingKind(d.athena.rating)), h("div", { class: "muted-line", text: d.athena.rationale || "" })]),
        h("td", null, [chip(d.final.rating || "-", ratingKind(d.final.rating)), h("div", { class: "muted-line", text: d.final.narrative || "" })]),
        h("td", { text: d.type }), h("td", { text: d.basis || "" })]));
    });
    var cal = u.calibration || {}, ctb = h("tbody");
    (cal.disagreements || []).forEach(function (d) {
      ctb.appendChild(h("tr", null, [h("td", { class: "grc-mono", text: d.id }), h("td", null, [chip(d.athena, ratingKind(d.athena)), h("div", { class: "muted-line", text: d.rationale || "" })]),
        h("td", null, [chip(d.assessor, ratingKind(d.assessor))]), h("td", { text: d.confidence || "" })]));
    });
    var calSec = cal.n ? h("div", null, [h("h3", { text: "Calibration (blind runs)" }),
      h("p", null, ["Athena rated " + cal.n + " " + state.audit.item_label + "s without seeing the assessor's ratings and agreed " + cal.agreement + "% of the time. Every disagreement:"]),
      h("div", { class: "grc-scroll" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, ["Item", "Athena (blind)", "Assessor's final", "Her confidence"].map(function (x) { return h("th", { text: x }); }))]), ctb])])]) : null;
    return h("section", { class: "card" }, [h("h2", { text: "Where the assessor and Athena disagreed" }), calSec,
      h("p", null, [u.disagreements.length ? u.disagreements.length + " items where the assessor's final answer differs from Athena's draft. The AI is checked, not trusted." : "No disagreements recorded yet."]),
      h("div", { class: "grc-scroll tall" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, ["Item", "Athena drafted", "Assessor's final", "Type", "Assessor's reason"].map(function (x) { return h("th", { text: x }); }))]), tb])])]);
  }

  function viewTrail() {
    var sec = h("section", { class: "card" }, [h("h2", { text: "Audit trail" }), h("p", { class: "muted-line", text: "Every change and decision, newest first. Append-only: the database won't let the app rewrite it." })]);
    var tb = h("tbody");
    sec.appendChild(h("div", { class: "grc-scroll tall" }, [h("table", { class: "grc-table" }, [h("thead", null, [h("tr", null, ["When", "Who", "Action", "Target", "Note"].map(function (x) { return h("th", { text: x }); }))]), tb])]));
    get(API + "/audit/" + auditId + "/trail").then(function (d) {
      d.trail.forEach(function (t) {
        tb.appendChild(h("tr", null, [h("td", { text: new Date(t.at * 1000).toLocaleString() }), h("td", { text: t.who }), h("td", { text: t.action }),
          h("td", { class: "grc-mono", text: t.target }), h("td", { text: t.note || "" })]));
      });
    }).catch(function (e) { msg(e.message, true); });
    return sec;
  }

  // ---------- outputs ----------
  function viewOutputs() {
    var a = state.audit, done = a.summary.progress.complete;
    var outs = [
      ["Final report", "Executive summary, scope and approach, results, findings, roadmap, risk acceptance register and the AI-use disclosure.", function () { makeReport(!done); }],
      ["Evidence request list", "Every artifact requested, what it supports and its status.", function () {
        csv("evidence-request-list-" + auditId + ".csv", [["Request", "Evidence requested", "Supports", "Status"]].concat(
          ((a.stages.pbc || {}).requests || []).map(function (r) { return [r.id, r.request, r.supports.join(" "), r.status]; }))); }],
      ["Fieldwork workbook", "Every " + a.item_label + ": rating, narrative, evidence, notes and linked findings.", function () { workbookCsv(); }],
      ["Findings register and " + (isIso(a) ? "corrective action plan" : a.kind === "pci" ? "Part 4 action plan" : "remediation plan (POA&M)"), "Every finding with risk, recommendation, management response, owner, due date and status.", function () { findingsCsv(); }],
      ["Risk acceptance register", "Every risk management accepted, with rationale, owner and review date.", function () { acceptCsv(); }],
      ["Prioritized roadmap", "Findings sequenced by due date and risk.", function () { roadmapCsv(); }]];
    if (a.profile) outs.push(["Current vs target profile", "Every CSF 2.0 subcategory: score, current and target.", function () {
      csv("csf-profile-" + auditId + ".csv", [["Function", "Category", "Subcategory", "Outcome", "Score", "Current", "Target", "Basis"]].concat(
        a.profile.map(function (p) { return [p.function, p.category, p.id, p.outcome, p.score === null ? "" : Math.round(p.score * 100) + "%", p.current, p.target, p.derived ? "Derived from category" : "Mapped controls"]; }))); }]);
    if (isIso(a)) outs.push(["Statement of Applicability and nonconformity register", "All " + a.items.filter(function (i) { return i.section === "annex_a"; }).length + " Annex A controls with applicability, status and justification, plus every nonconformity.", function () { soaCsv(); }]);
    outs.push(["Readout summary", "Attendees, decisions and follow-ups from the readout.", function () {
      var r = a.stages.readout || {};
      csv("readout-" + auditId + ".csv", [["Date", r.date || ""]].concat((r.attendees || []).map(function (x) { return ["Attendee", x]; }))
        .concat((r.decisions || []).map(function (x) { return ["Decision", x]; })).concat((r.follow_ups || []).map(function (x) { return ["Follow-up", x]; }))); }]);
    var grid = h("div", { class: "grc-outputs" });
    outs.forEach(function (o) {
      grid.appendChild(h("div", { class: "grc-out" }, [h("h3", { text: o[0] }), h("p", { class: "muted-line", text: o[1] }),
        h("button", { type: "button", class: done ? "cta" : "ghost", disabled: !done && o[0] !== "Final report", text: done ? "Download" : (o[0] === "Final report" ? "Preview DRAFT" : "Locked until 100%"), onclick: o[2] })]));
    });
    return h("div", { class: "grc-dash" }, [aiPanel(false), h("section", { class: "card" }, [h("h2", { text: "Outputs" }),
      h("p", null, [done ? "The audit is complete, so every output can be generated. Each is built here, now, from the approved audit record." :
        "Outputs unlock when every stage is complete (" + a.summary.progress.pct + "% now). Until then the report renders as a watermarked draft."]),
      grid, a.workbook ? h("p", { class: "muted-line" }, ["The original workbook and report are also on the ", h("a", { href: "standards.html", text: "Standards page" }), "."]) : null])]);
  }

  function csv(name, rows) {
    var text = rows.map(function (r) { return r.map(function (c) {
      var s = String(c === null || c === undefined ? "" : c);
      if (/^[=+\-@]/.test(s)) s = "'" + s;                        // no spreadsheet formulas from data
      return '"' + s.replace(/"/g, '""') + '"';
    }).join(","); }).join("\r\n");
    var url = URL.createObjectURL(new Blob(["﻿" + text], { type: "text/csv" }));
    var link = h("a", { href: url, download: name });
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }
  function workbookCsv() {
    var a = state.audit;
    csv("fieldwork-workbook-" + auditId + ".csv", [["ID", "Group", "Title", "Applicable", "Rating", "Narrative", "Evidence", "Interviews / observations", "Findings", "Maps to", "Approved by", "AI draft outcome"]].concat(
      a.items.map(function (it) { return [it.id, it.group_name || it.group, it.title, it.applicable === false ? "No" : "Yes", it.rating, it.narrative,
        (it.evidence || []).map(function (e) { return e.type + ": " + e.ref + (e.text ? " (" + e.text + ")" : ""); }).join("; "),
        (it.notes || []).map(function (n) { return n.type + ": " + n.text; }).join("; "), (it.findings || []).join(" "), (it.maps_to || []).join(" "),
        (it.approval || {}).by || "", it.ai && it.ai.draft ? (it.ai.outcome || "pending") : ""]; })));
  }
  function findingsCsv() {
    var a = state.audit;
    csv("findings-register-" + auditId + ".csv", [["Ref", "Risk / grade", "Title", "Condition", "Criteria", "Cause", "Effect", "Recommendation", "Management response", "Decision", "Owner", "Due (days)", "Status"]].concat(
      a.findings.map(function (f) { var d = f.decision || {}, r = f.response || {};
        return [f.ref, f.grade || f.risk, f.title, f.condition, f.criteria, f.cause, f.effect, f.recommendation, (r.position || "") + ": " + (r.text || ""), d.type, d.owner, d.due_days, f.status]; })));
  }
  function acceptCsv() {
    var a = state.audit;
    csv("risk-acceptance-register-" + auditId + ".csv", [["Ref", "Finding", "Risk", "Rationale", "Owner", "Review", "Signed off by management"]].concat(
      a.findings.filter(function (f) { return (f.decision || {}).type === "Accept"; }).map(function (f) { var d = f.decision;
        return [f.ref, f.title, f.risk || f.grade, d.rationale, d.owner, d.review, d.approved_by_management || ""]; })));
  }
  function roadmapCsv() {
    var rows = [["Within (days)", "Ref", "Risk", "Action", "Decision"]];
    state.audit.roadmap.forEach(function (b) { b.items.forEach(function (x) { rows.push([b.within_days, x.ref, x.risk, x.action, x.decision]); }); });
    csv("roadmap-" + auditId + ".csv", rows);
  }
  function soaCsv() {
    var a = state.audit;
    var rows = [["Control", "Title", "Applicable", "Status", "Justification", "Evidence"]].concat(a.items.filter(function (i) { return i.section === "annex_a"; }).map(function (i) {
      return [i.id, i.title, i.applicable === false ? "No" : "Yes", i.rating, i.justification || i.narrative, (i.evidence || []).map(function (e) { return e.ref; }).join("; ")]; }));
    rows.push([]); rows.push(["NC / OFI", "Grade", "Clause", "Objective evidence", "Root cause", "Correction", "Corrective action", "Due (days)"]);
    a.findings.forEach(function (f) { rows.push([f.ref, f.grade, f.clause, f.condition, f.cause, f.correction, f.recommendation, (f.decision || {}).due_days]); });
    csv("soa-and-nc-register-" + auditId + ".csv", rows);
  }

  // The report: built in the browser with pdfmake (self-hosted, loaded only when asked for), from approved content.
  function loadPdf() {
    if (window.pdfMake) return Promise.resolve();
    function load(src) { return new Promise(function (ok, bad) { var s = h("script", { src: src }); s.onload = ok; s.onerror = bad; document.head.appendChild(s); }); }
    return load("assets/vendor/pdfmake.min.js").then(function () { return load("assets/vendor/vfs_fonts.js"); });
  }
  function makeReport(draft) {
    var a = state.audit, s = a.summary, plan = a.stages.plan || {};
    loadPdf().then(function () {
      var T = function (t, st) { return { text: t === null || t === undefined ? "" : String(t), style: st }; };
      var content = [
        T("TUCKER PAYMENT PROCESSING · " + (draft ? "DRAFT" : "FINAL") + " · GENERATED BY THE GRC PLATFORM", "kicker"),
        T(a.short + (isIso(a) ? " Audit Report" : " Assessment Report"), "title"),
        T(a.framework + ". Generated " + new Date().toISOString().slice(0, 10) + " from the approved audit record.", "muted"),
        T("1  Executive summary", "h1"),
        T((a.stages.report || {}).exec_summary || (s.overall === null ? "Not yet scored: no " + plural(s.item_label, 2) + " have been rated." :
          "Overall result: " + s.overall + "% across " + s.items + " " + plural(s.item_label, s.items) + ". " +
          (Object.keys(s.findings).length ? Object.keys(s.findings).map(function (k) { return s.findings[k] + " " + k; }).join(", ") + " findings." : "No findings recorded."))),
        { table: { headerRows: 1, widths: ["*", "auto", "*", "*"], body: [["Area", "Score", "Current", "Target"].map(function (x) { return T(x, "th"); })]
          .concat(s.functions.map(function (f) { return [f.name, s.overall === null ? "-" : f.score + "%", s.overall === null ? "Not scored" : f.current, f.target]; })) }, layout: "lightHorizontalLines", margin: [0, 8, 0, 8] },
        T("2  Scope and approach", "h1"),
        T("Objectives", "h2"), { ul: plan.objectives || [] }, T("Scope", "h2"), T(plan.scope), T("Criteria", "h2"), { ul: plan.criteria || [] },
        T("Methods", "h2"), { ul: plan.methods || [] }, T("Sampling", "h2"), T(plan.sampling), T("Independence", "h2"), T(plan.independence),
        T("3  Findings", "h1")];
      a.findings.forEach(function (f) {
        content.push(T(f.ref + "  " + (f.title || "") + "  (" + (f.grade || f.risk) + ")", "h2"));
        [["Condition", f.condition], ["Criteria", f.criteria], ["Cause", f.cause], ["Effect", f.effect], ["Correction", f.correction],
          ["Recommendation", f.recommendation], ["Management response", (f.response || {}).text ? ((f.response.position || "Agree") + ": " + f.response.text) : ""], ["Decision", (f.decision || {}).type ? f.decision.type + ", owner " + (f.decision.owner || "-") + ", due in " + (f.decision.due_days || "?") + " days" : ""]]
          .forEach(function (r) { if (r[1]) content.push({ text: [{ text: r[0] + ": ", bold: true }, String(r[1])], margin: [0, 1, 0, 1] }); });
      });
      content.push(T("4  Remediation roadmap", "h1"));
      a.roadmap.forEach(function (b) {
        content.push(T("Within " + b.within_days + " days", "h2"));
        content.push({ table: { widths: ["auto", "auto", "*"], body: b.items.map(function (x) { return [x.ref, x.risk, x.action || ""]; }) }, layout: "lightHorizontalLines" });
      });
      var acc = a.findings.filter(function (f) { return (f.decision || {}).type === "Accept"; });
      content.push(T("5  Risk acceptance register", "h1"));
      content.push(acc.length ? { table: { widths: ["auto", "*", "*", "auto"], body: [["Ref", "Risk", "Rationale", "Review"].map(function (x) { return T(x, "th"); })]
        .concat(acc.map(function (f) { return [f.ref, f.title, f.decision.rationale || "", f.decision.review || ""]; })) }, layout: "lightHorizontalLines" } : T("No risks were accepted."));
      content.push(T("Management sign-off: ____________________   Date: __________   (sample: not signed)", "muted"));
      content.push(T("Appendix A  AI assistance disclosure", "h1"));
      var u = a.ai_use;
      content.push(T(u.drafted ? "Portions of this audit were drafted by Athena, an AI assistant. Every item was reviewed and approved by the assessor before it reached this report. Drafted: " +
        u.drafted + "; accepted as is: " + u.accepted + "; edited: " + u.edited + "; rejected: " + u.rejected + "; rating agreement: " + (u.agreement === null ? "-" : u.agreement + "%") + "." :
        "No part of this audit was drafted by AI. Every rating, narrative and finding was written by the assessor."));
      content.push(T("Appendix B  Results by " + a.item_label, "h1"));
      content.push({ table: { headerRows: 1, widths: ["auto", "*", "auto"], body: [["ID", "Title", "Result"].map(function (x) { return T(x, "th"); })]
        .concat(a.items.map(function (it) { return [it.id, it.title, it.applicable === false ? "Not applicable" : (it.rating || "Not rated")]; })) }, layout: "lightHorizontalLines", fontSize: 7 });
      var doc = { content: content, pageMargins: [40, 40, 40, 40], defaultStyle: { fontSize: 9.5, lineHeight: 1.2 },
        watermark: draft ? { text: "DRAFT", color: "#b3261e", opacity: 0.12, bold: true } : undefined,
        footer: function (p, n) { return { text: "Self-assessment of a fictional company's live demonstration system. Not an independent audit or attestation.   Page " + p + " of " + n, fontSize: 7, color: "#5b6470", margin: [40, 10] }; },
        styles: { kicker: { fontSize: 8, color: "#0b7a75", bold: true }, title: { fontSize: 22, bold: true, color: "#1f5fbf", margin: [0, 6, 0, 4] },
          muted: { fontSize: 8.5, color: "#5b6470", margin: [0, 2, 0, 8] }, h1: { fontSize: 14, bold: true, color: "#1f5fbf", margin: [0, 14, 0, 6] },
          h2: { fontSize: 10.5, bold: true, margin: [0, 8, 0, 3] }, th: { bold: true } } };
      window.pdfMake.createPdf(doc).download((draft ? "DRAFT-" : "") + auditId + "-report.pdf");
    }).catch(function () { msg("Couldn't build the PDF here. Try again, or use the original report link.", true); });
  }

  // ---------- intro: how an audit flows through the AI GRC Platform ----------
  var SVGNS = "http://www.w3.org/2000/svg";
  function sv(tag, attrs, parent) {
    var el = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, attrs[k]); });
    if (parent) parent.appendChild(el);
    return el;
  }
  var IN = [
    { t: "Policies + documents", s: "governance program, standards", c: "#7ff0e0" },
    { t: "Configuration + code", s: "the live system and its repo", c: "#7ff0e0" },
    { t: "Interviews", s: "a lead, not evidence, until confirmed", c: "#8fa8ff" },
    { t: "Observations", s: "the assessor saw it operate", c: "#8fa8ff" },
    { t: "Tests + scans", s: "test suite, Qualys, code review", c: "#ff9e57" },
    { t: "Attack runs", s: "labels + counts, never raw payloads", c: "#ff9e57" }];
  var PIPE = [
    { t: "Plan + scope", s: "objectives, criteria, sampling" },
    { t: "Evidence requests", s: "one per artifact, tracked" },
    { t: "Fieldwork", s: "every control rated on evidence" },
    { t: "Athena, AI GRC Analyst", s: "drafts ratings, findings, questions", c: "athena" },
    { t: "Assessor approves", s: "nothing counts until a human decides", c: "human" },
    { t: "Management signs off", s: "target, roadmap, risk acceptance", c: "human" }];
  var OUT = [
    { t: "Audit report", s: "built from approved content only" },
    { t: "Action plan", s: "who fixes what, by when" },
    { t: "Risk register", s: "accepted risks, owners, reviews" },
    { t: "Gaps + what applies", s: "the ISO 42001 records" },
    { t: "AI-use disclosure", s: "Athena vs assessor, side by side" }];

  function reducedMotion() { return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches); }
  // A wire with packets of data travelling along it (dots: how many ride it at once).
  function flowWire(svg, d, color, delay, id, dots, dur) {
    sv("path", { d: d, "class": "wire-base", stroke: color }, svg);
    var w = sv("path", { d: d, "class": "wire", stroke: color, id: "grcf-" + id }, svg);
    w.style.animationDelay = (-delay) + "s";
    if (reducedMotion()) return;
    dots = dots || 2; dur = dur || 2.6;
    for (var k = 0; k < dots; k++) {
      // At 0,0 (the motion path supplies the position) and hidden until its motion starts.
      var dot = sv("circle", { r: k === 0 ? 4 : 3, fill: color, cx: 0, cy: 0, visibility: "hidden", "class": "pkt" }, svg);
      var begin = (delay + k * dur / dots) + "s";
      sv("set", { attributeName: "visibility", to: "visible", begin: begin }, dot);
      var am = sv("animateMotion", { dur: dur + "s", repeatCount: "indefinite", begin: begin }, dot);
      sv("mpath", { href: "#grcf-" + id }, am);
    }
  }
  // A band of light that sweeps around the hub's border, over and over.
  function sheen(svg, defs, box, id) {
    if (reducedMotion()) return;
    var g = sv("linearGradient", { id: id, gradientUnits: "userSpaceOnUse", x1: box.x - 300, y1: box.y, x2: box.x, y2: box.y + box.h }, defs);
    sv("stop", { offset: "0", "stop-color": "#fff", "stop-opacity": "0" }, g);
    sv("stop", { offset: ".5", "stop-color": "#fff", "stop-opacity": ".9" }, g);
    sv("stop", { offset: "1", "stop-color": "#fff", "stop-opacity": "0" }, g);
    sv("animateTransform", { attributeName: "gradientTransform", type: "translate", from: "0 0", to: (box.w + 600) + " 0", dur: "3.6s", begin: "1.6s", repeatCount: "indefinite" }, g);
    sv("rect", { x: box.x, y: box.y, width: box.w, height: box.h, rx: 22, "class": "hub-sheen", stroke: "url(#" + id + ")" }, svg);
  }
  function text(parent, x, y, cls, t, anchor) {
    var el = sv("text", { x: x, y: y, "class": cls, "text-anchor": anchor || "start" }, parent);
    el.textContent = t;
    return el;
  }
  function drawIntro() {
    var svg = document.getElementById("grc-flow");
    if (!svg || svg.childNodes.length) return;
    var defs = sv("defs", {}, svg);
    var lg = sv("linearGradient", { id: "grc-band-l", x1: "0", x2: "1" }, defs);
    sv("stop", { offset: "0", "stop-color": "#3ddcc8", "stop-opacity": ".55" }, lg);
    sv("stop", { offset: "1", "stop-color": "#3ddcc8", "stop-opacity": "0" }, lg);
    // The client, where the evidence comes from.
    sv("rect", { x: 0, y: 30, width: 26, height: 540, rx: 6, "class": "band-l fadein" }, svg);
    text(svg, 18, 300, "band-label fadein", "THE CLIENT", "middle").setAttribute("transform", "rotate(-90 18 300)");

    var hub = { x: 430, y: 40, w: 340, h: 530 };
    IN.forEach(function (n, i) {
      var y = 40 + i * 88, x = 60, w = 250, hh = 60, cy = y + hh / 2;
      var ty = hub.y + 70 + i * ((hub.h - 140) / (IN.length - 1));
      flowWire(svg, "M" + (x + w) + "," + cy + " C" + (x + w + 80) + "," + cy + " " + (hub.x - 80) + "," + ty + " " + hub.x + "," + ty, n.c, i * 0.35, "i" + i, 3);
      if (i < 4) flowWire(svg, "M26," + cy + " L" + x + "," + cy, "#3ddcc8", 0.2 + i * 0.2, "c" + i, 1, 1.4);   // the client supplies these
      var g = sv("g", { "class": "node fadein" }, svg);
      g.style.animationDelay = (0.15 * i) + "s";
      sv("rect", { x: x, y: y, width: w, height: hh, rx: 12, stroke: n.c }, g);
      sv("rect", { x: x, y: y, width: 6, height: hh, rx: 3, fill: n.c }, g);
      text(g, x + 18, y + 26, "t1", n.t);
      text(g, x + 18, y + 45, "t2", n.s);
    });
    var hg = sv("g", { "class": "fadein" }, svg);
    hg.style.animationDelay = "0.5s";
    sv("rect", { x: hub.x, y: hub.y, width: hub.w, height: hub.h, rx: 22, "class": "hub-box" }, hg);
    var ht = text(hg, hub.x + hub.w / 2, hub.y + 42, "hub-title", "AI GRC ", "middle");
    sv("tspan", { "class": "plat" }, ht).textContent = "Platform";
    var sy = hub.y + 64, sh = 60, sg = 17, cx = hub.x + hub.w / 2;
    PIPE.forEach(function (p, i) {
      var y = sy + i * (sh + sg);
      var pg = sv("g", { "class": "stage fadein " + (p.c || "") }, hg);
      pg.style.animationDelay = (0.8 + i * 0.25) + "s";
      sv("rect", { x: hub.x + 30, y: y, width: hub.w - 60, height: sh, rx: 10 }, pg);
      text(pg, cx, y + 25, "", p.t, "middle");
      text(pg, cx, y + 44, "sub", p.s, "middle");
      if (i < PIPE.length - 1) sv("path", { d: "M" + cx + "," + (y + sh) + " L" + cx + "," + (y + sh + sg), "class": "inner" }, hg);
    });
    // The loop that makes it an audit: the assessor sends a draft back to Athena with a reason, and she tries again.
    var yA = sy + 3 * (sh + sg) + sh / 2, yH = sy + 4 * (sh + sg) + sh / 2, lx = hub.x + 30;
    var loop = "M" + lx + "," + yH + " C" + (lx - 26) + "," + yH + " " + (lx - 26) + "," + yA + " " + lx + "," + yA;
    flowWire(hg, loop, "#ffcc33", 2.2, "loop", 1, 1.6);
    var rx = hub.x + hub.w - 30;
    var loop2 = "M" + rx + "," + yA + " C" + (rx + 26) + "," + yA + " " + (rx + 26) + "," + yH + " " + rx + "," + yH;
    flowWire(hg, loop2, "#c77dff", 1.4, "loop2", 1, 1.6);
    sheen(svg, defs, hub, "grc-sheen");
    OUT.forEach(function (o, i) {
      var x = 940, w = 230, hh = 62, y = 60 + i * 100, cy = y + hh / 2;
      var fy = hub.y + 90 + i * ((hub.h - 180) / (OUT.length - 1));
      flowWire(svg, "M" + (hub.x + hub.w) + "," + fy + " C" + (hub.x + hub.w + 70) + "," + fy + " " + (x - 70) + "," + cy + " " + x + "," + cy, "#ffcc33", 1.2 + i * 0.3, "o" + i, 2);
      var g = sv("g", { "class": "out fadein" }, svg);
      g.style.animationDelay = (1.4 + i * 0.2) + "s";
      sv("rect", { x: x, y: y, width: w, height: hh, rx: 12 }, g);
      text(g, x + 16, y + 27, "t1", o.t);
      text(g, x + 16, y + 46, "t2", o.s);
    });
  }

  function showIntro(force) {
    var box = document.getElementById("grc-intro");
    if (!box) return;
    var seen = false;
    try { seen = sessionStorage.getItem("grc_intro_seen") === "1"; } catch (e) { /* storage blocked: show it */ }
    if (!force && TOURING) return;                       // on the guided tour Athena introduces the page instead
    if (seen && !force) return;
    drawIntro();
    box.hidden = false;
    box.classList.remove("out");
    document.getElementById("grc-intro-go").focus();
  }
  function hideIntro() {
    var box = document.getElementById("grc-intro");
    if (!box || box.hidden) return;
    box.classList.add("out");
    try { sessionStorage.setItem("grc_intro_seen", "1"); } catch (e) { /* fine */ }
    setTimeout(function () { box.hidden = true; var t = root.querySelector("h1"); if (t) { t.setAttribute("tabindex", "-1"); t.focus(); } }, 600);
  }
  (function () {
    var go = document.getElementById("grc-intro-go");
    if (go) go.addEventListener("click", hideIntro);
    document.addEventListener("keydown", function (e) {
      var box = document.getElementById("grc-intro");
      if (!box || box.hidden) return;
      if (e.key === "Escape") hideIntro();
      else if (e.key === "Tab") { e.preventDefault(); go.focus(); }     // the intro is modal: focus stays on its button
    });
    if (!auditId && !ADMIN) showIntro(false);
  })();

  // ---------- boot ----------
  function render() {
    if (auditId && state.audit) renderAudit();
    else if (state.home) renderHome(state.home);
  }
  function init() {
    var p = auditId ? get(API + "/audit/" + encodeURIComponent(auditId)).then(function (d) { state.audit = d; })
      : get(API + "/home").then(function (d) { state.home = d; });
    return p.then(render).catch(function (e) {
      clear(root).appendChild(h("section", { class: "card" }, [h("h1", { text: "AI GRC Platform" }), h("p", { class: "grc-msg bad", text: e.message })]));
    });
  }
  window.addEventListener("hashchange", function () {
    render(); window.scrollTo(0, root.offsetTop - 10);
  });
  init();
})();
