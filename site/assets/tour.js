/*
 * tour.js - Tucker's guided tour of the site.
 *
 * A small Tucker with a speech bubble walks the visitor through the three things to try (in Cipher's Lair, Cipher
 * takes over as guide). Nothing is forced: Next just moves on, whether or not the visitor tries anything.
 *   1. the AI chat on the home page, 2. the treat store and its AI chat, 3. Cipher's Lair, 4. the SOC for AI (Albert
 * guides there), and finishes on About Us, section by section, ending with an invitation to connect with Michael.
 * Each "Next" highlights the next thing on the page; when the next stop is on another page, Next goes there
 * (the step travels in the address, e.g. treats.html?tour=5, so it works even if browser storage is blocked).
 *
 * No cookies, nothing sent anywhere, no third-party code. sessionStorage only remembers "already offered the tour"
 * for this browser tab. All text is set with textContent, never as HTML.
 *
 * Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
 */
(function () {
  "use strict";

  // Which page we're on: "home", "treats" or "cipher" (from the file name; "/" is the home page).
  var file = (location.pathname.split("/").pop() || "index.html").toLowerCase();
  var PAGE = { "index.html": "home", "treats.html": "treats", "cipher.html": "cipher", "soc.html": "soc", "grc.html": "grc", "about.html": "about" }[file] || "";

  // The tour. page = where the step happens; spot = what to highlight (a CSS selector, or none);
  // go = for the last step on a page, where Next takes the visitor.
  var STEPS = [
    { page: "home", spot: null,
      say: "Woof! I'm Tucker. Let me show you around: my chat, my treat store, Cipher's Lair, the SOC and the AI GRC Platform. It takes about three minutes, and you can close me any time." },
    { page: "home", spot: "#real-tech",
      say: "First, the important part: this is a real, live technology demonstration. The company and its customers are pretend, but nothing about the technology is fake: real AI, a real hardened server, real security controls and real attacks." },
    { page: "home", spot: ".chat-card",
      say: "This is me: a real AI support agent, powered by Google Gemini. If you like, ask me about company policies, or tap \"Verify as Penny\" and ask about her account. I only see a customer's data after code checks who they are. No need to try anything; just click Next whenever you're ready." },
    { page: "home", spot: ".chat-card .try .attack",
      say: "Feel free to try to trick me with this button. Prompt-injection attempts are caught before they ever reach the AI." },
    { page: "home", spot: ".bts",
      say: "If you do chat with me, every message shows up here step by step: the guardrail checks, what the AI was allowed to see, and what got masked on the way out." },
    { page: "home", spot: ".tabs a[href='treats.html']", go: "treats.html",
      say: "Next stop: my treat store. Click Next and I'll take you there." },

    { page: "treats", spot: ".products",
      say: "Welcome to Tucker's Treats! Pretend treats and pretend money, so there's nothing to buy, but you're welcome to fill a cart and check out to see how it works." },
    { page: "treats", spot: ".chat-card",
      say: "I work the store too. You can ask me about any treat, or try talking me into a free squirrel. I can look products up, but prices and orders are decided by code, never by me." },
    { page: "treats", spot: ".tabs a[href='cipher.html']", go: "cipher.html",
      say: "Now the fun part. My nemesis Cipher the cat lives in the Lair, and he'll show you around in there. Let's go!" },

    { page: "cipher", spot: ".lair-real", who: "cipher",
      say: "Muhahaha! Cipher here. Tucker doesn't come in my Lair, so I'm your guide now. Everything here is real: I run 100 actual attacks against this live website, from inside its own server." },
    { page: "cipher", spot: "#attack", who: "cipher",
      say: "When you're ready, press this and I'll start my attack (one per day). If someone else is attacking, you'll get a place in line and I'll start the moment it's your turn. Watch all three boxes. It takes about 2½ minutes." },
    { page: "cipher", spot: ".lair-box.soc", who: "cipher",
      say: "That's Albert, our AI SOC Analyst, a bounded Gemini security analyst. A detection rule wakes him, he writes your security report live, and code checks every fact he states." },
    { page: "cipher", spot: null, who: "cipher", go: "soc.html", label: "Show me the SOC",
      say: "That's my Lair! Unleash me whenever you're ready. Next, Albert will show you his SOC, where every attack on this site shows up live, mine included." },

    { page: "soc", spot: ".bar", who: "albert",
      say: "Hi, I'm Albert, the AI SOC Analyst. This is the SOC for AI: a live security operations center watching this site's AI chatbots and everything around them. Every attacker and visitor here is real." },
    { page: "soc", spot: ".map-card", who: "albert",
      say: "Each dot is a real attacker or visitor, placed from Cloudflare's coordinates rounded to about 100 km. The chips under the map show whether they came from cloud servers, Tor or ordinary internet providers." },
    { page: "soc", spot: ".ai-card", who: "albert",
      say: "This is what makes it a SOC for AI: the AI's own guardrail and output verdicts, scored and mapped to the OWASP Top 10 for LLMs. Click a box to filter." },
    { page: "soc", spot: ".albert-card", who: "albert",
      say: "And this is me at work. I triage the serious incidents from what the SOC found in the logs, never the raw lines attackers wrote, so nobody can prompt-inject me. Anything I propose, like a block, needs a human's approval." },
    { page: "soc", spot: "#incidents", who: "albert",
      say: "Incidents group one attacker's events. Open a drill-down to see the kill chain step by step: what they tried, in what order, and what stopped them." },
    { page: "soc", spot: null, who: "albert", go: "grc.html", label: "Show me the audits",
      say: "That's my SOC. Watch it as long as you like. Next, Athena will show you how this site gets audited." },

    { page: "grc", spot: ".grc-hero", who: "athena",
      say: "Hello, I'm Athena, the AI GRC Analyst. This is the AI GRC Platform: six real audits of this site, each run from the plan through fieldwork, findings and the report to remediation." },
    { page: "grc", spot: ".grc-audits", who: "athena",
      say: "Each card is one audit: NIST CSF 2.0, NIST AI RMF, ISO/IEC 42001, ISO/IEC 27001, PCI DSS and the EU AI Act. Open any of them to walk through it stage by stage, down to every control and the evidence behind its rating." },
    { page: "grc", spot: "aside.athena", who: "athena",
      say: "Ask me about any audit right here. I answer from the published record and name the control I'm citing, and code checks that the control is really in that audit." },
    { page: "grc", spot: ".grc-glossary", who: "athena",
      say: "New to audit-speak? Open this for the terms in plain English: findings, nonconformities, POA&Ms and the rest." },
    { page: "grc", spot: null, who: "athena", go: "about.html", label: "Show me how it's built",
      say: "Behind the scenes I draft ratings and findings for the assessor, but nothing counts until a human approves it, and every published audit shows where we disagreed. Tucker will take it from here." },

    { page: "about", spot: "#about-intro",
      say: "Welcome back, it's Tucker! This is the About Us page: how everything you just saw actually works." },
    { page: "about", spot: "#flow-chat", beside: true,
      say: "Here's how our AIs work, starting with me. Every chat message passes seven checkpoints in order, and I sit in the middle: code checks what goes in, decides whose data I may see, and masks what comes out." },
    { page: "about", spot: "#flow-soc", beside: true,
      say: "And here's Albert, our AI SOC Analyst, in Cipher's Lair and on the SOC for AI. Code-run rules wake him, he only sees evidence the SOC has made safe, he can only propose actions, and Python checks every number he states. Same pattern every time: code on both sides, the AI in the middle, never in charge." },
    { page: "about", spot: "#about-socai",
      say: "And the SOC for AI, step by step: every log collected, matched against a library of named attacks, grouped into incidents, triaged by Albert and decided by a human." },
    { page: "about", spot: "#about-grc",
      say: "And the AI GRC Platform: Athena drafts, the assessor decides, and every published audit shows where they disagreed." },
    { page: "about", spot: "#about-bounds",
      say: "Each AI here is bounded: what it can do, and what it can never do. Code enforces the limits, not the AI." },
    { page: "about", spot: "#about-policies",
      say: "Michael wrote the company's policies first, then built me to follow them. You can read every one on the AI Policies tab, and Athena, our AI GRC Analyst, answers questions about them right there." },
    { page: "about", spot: "#about-standards",
      say: "This one matters. Michael checked this site against eighteen recognized standards and laws, from the OWASP AI Top 10s and MITRE ATLAS to ISO 42001, the EU AI Act, bank model risk guidance, ISO 27001 and PCI DSS: every requirement mapped to the code that proves it, and every gap admitted. They're all on the Standards tab, with PDFs." },
    { page: "about", spot: "#about-tech",
      say: "The technology underneath: Google Cloud, Gemini, Cloudflare, zero-trust admin access and least privilege everywhere." },
    { page: "about", spot: "#about-scans",
      say: "Here's our site's scorecard. Don't just take our word for it: independent scanners tested this site. The first round found three gaps, Michael fixed them the same day, and the reports went from B to A+. Every report is here as a PDF, with a link to run the scan yourself." },
    { page: "about", spot: "#about-tamper",
      say: "Every hour, a check outside the server fetches every file on this site and compares it byte for byte to GitHub. If anyone ever changes a page, Michael knows right away. Lesson learned: on its first run every page 'failed' because Cloudflare adds its own scripts, so the check had to learn exactly what Cloudflare's code looks like." },
    { page: "about", spot: "#about-code",
      say: "Want to dig deeper? Every line of code is open on GitHub. These are good places to start." },
    { page: "about", spot: "#about-who", last: true,
      say: "That's the tour, thanks for visiting! Michael built me through his practice, Root Cause Associates. To learn more, visit rootcauseassociates.com or connect with him on LinkedIn." }
  ];

  // Who is talking in the bubble. Tucker guides, except in Cipher's Lair, where Cipher takes over.
  var GUIDES = {
    tucker: { pic: "assets/tucker_avatar_256.png", name: "Tucker" },
    cipher: { pic: "assets/cipher_avatar_256.png", name: "Cipher, a black cat" },
    albert: { pic: "assets/squirrel_avatar_256.png", name: "Albert, a squirrel wearing a headset" },
    athena: { pic: "assets/athena_avatar_256.png", name: "Athena, an owl wearing glasses" }
  };

  var OFFERED = "tucker-tour-offered";
  var bubble, picEl, textEl, tipEl, countEl, backBtn, nextBtn, launcher, spotted = null, current = -1, toured = false;
  var note = null;   // set while Tucker shows a one-off tip (not a tour step): where its button goes

  // Create an element with an optional class and TEXT content (never HTML).
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text) { e.textContent = text; }
    return e;
  }

  // Has Tucker already offered the tour in this browser tab?
  function offeredAlready() {
    try { return sessionStorage.getItem(OFFERED) === "1"; } catch (e) { return false; }
  }
  // Remember (for this tab only) that the tour was offered, so it doesn't pop up again.
  function markOffered() {
    try { sessionStorage.setItem(OFFERED, "1"); } catch (e) { /* storage blocked: the offer may show again */ }
  }

  // The bubble: small Tucker, what he says, and Back / Next / close.
  function build() {
    bubble = el("div", "tour");
    bubble.setAttribute("role", "dialog");
    bubble.setAttribute("aria-label", "Tour of the site with Tucker");
    bubble.hidden = true;

    var img = picEl = el("img", "tour-pic");
    img.width = 56; img.height = 56;

    var body = el("div", "tour-body");
    textEl = el("p", "tour-text");
    textEl.setAttribute("aria-live", "polite");
    // On small screens the welcome adds a friendly note: everything works, but the site shines on a big screen.
    tipEl = el("p", "tour-tip", "Tip: this site is best experienced on a full-size computer screen. Everything works on " +
                                "your phone, but the side-by-side views are easier to follow on a bigger screen.");
    tipEl.hidden = true;
    var row = el("div", "tour-row");
    countEl = el("span", "tour-count");
    backBtn = el("button", "tour-back", "Back");
    nextBtn = el("button", "tour-next", "Next");
    backBtn.type = nextBtn.type = "button";
    row.appendChild(countEl); row.appendChild(backBtn); row.appendChild(nextBtn);
    body.appendChild(textEl); body.appendChild(tipEl); body.appendChild(row);

    var close = el("button", "tour-close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "End the tour");

    bubble.appendChild(img); bubble.appendChild(body); bubble.appendChild(close);
    document.body.appendChild(bubble);

    // "Restart the Tour" sits at the end of the site's tab row, so the tour can be started again from any page.
    var tabs = document.querySelector("nav.tabs");
    launcher = el("button", "tour-tab", "Restart the Tour");
    launcher.type = "button";
    if (tabs) { tabs.appendChild(launcher); }

    nextBtn.addEventListener("click", next);
    backBtn.addEventListener("click", back);
    close.addEventListener("click", end);
    launcher.addEventListener("click", function () { show(0); });
    window.addEventListener("resize", function () { if (!bubble.hidden && current >= 0) { place(spotted); } });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !bubble.hidden) { end(); } });
  }

  // Switch the bubble's guide: Tucker, or Cipher inside his Lair.
  function guide(who) {
    var g = GUIDES[who] || GUIDES.tucker;
    if (picEl.getAttribute("src") !== g.pic) { picEl.src = g.pic; }
    picEl.alt = g.name;
    bubble.classList.toggle("tour-cipher", who === "cipher");
    bubble.classList.toggle("tour-albert", who === "albert");
  }

  // The first tour step that happens on the given page.
  function firstOn(page) {
    for (var i = 0; i < STEPS.length; i++) { if (STEPS[i].page === page) { return i; } }
    return 0;
  }

  // Remove the highlight from whatever the guide was pointing at.
  function unspot() {
    if (watcher) { watcher.disconnect(); }
    if (spotted) { spotted.classList.remove("tour-spot"); spotted = null; }
  }

  // Show step i (on this page): highlight its target, scroll it into view above the bubble, update the text.
  function show(i, tries) {
    var s = STEPS[i];
    if (!s) { return end(); }
    if (s.page !== PAGE) { location.href = pageFile(s.page) + "?tour=" + i; return; }
    current = i;
    toured = true;          // the tour ran on this page, so its follow-up tips are welcome
    note = null;
    unspot();
    var target = s.spot ? document.querySelector(s.spot) : null;
    if (s.spot && !target && (tries || 0) < 20) {         // some pages draw their content after a fetch: wait for it
      setTimeout(function () { show(i, (tries || 0) + 1); }, 150);
      return;
    }
    if (target) {
      target.classList.add("tour-spot");
      spotted = target;
      // Re-place if the item or the page around it changes size (e.g. products or images finish loading above it).
      if (watcher) { watcher.observe(target); watcher.observe(document.body); }
    }
    guide(s.who);
    textEl.textContent = s.say;
    tipEl.hidden = !(i === 0 && window.matchMedia && window.matchMedia("(max-width: 899px)").matches);
    countEl.textContent = (i + 1) + " of " + STEPS.length;
    backBtn.hidden = i === 0;
    nextBtn.textContent = s.last ? "Done" : s.label || (s.go ? "Take me there" : "Next");
    bubble.hidden = false;
    place(target);
    markOffered();
    nextBtn.focus({ preventScroll: true });
  }

  // Put the bubble right next to what the guide is talking about, never on top of it, and scroll so both are in
  // view. Preference: just below the item, then beside it (wide screens), then just above it. With nothing to
  // point at, the bubble sits in the middle of the screen.
  var watcher = window.ResizeObserver ? new ResizeObserver(function () { if (spotted && !bubble.hidden) { place(spotted); } }) : null;

  // Is the item pinned on screen while the page scrolls (CSS position:sticky, like the store's chat)?
  function pinned(node) {
    for (; node && node !== document.body; node = node.parentElement) {
      if (getComputedStyle(node).position === "sticky") { return true; }
    }
    return false;
  }

  function place(target) {
    var GAP = 14, EDGE = 10;
    bubble.classList.remove("tour-center", "tour-fixed");
    bubble.style.left = bubble.style.top = "";
    if (!target) { bubble.classList.add("tour-center"); return; }

    // Large screens zoom the body (site.css): screen pixels divide by z to get page pixels.
    var z = parseFloat(getComputedStyle(document.body).zoom) || 1;
    var vw = document.documentElement.clientWidth / z, vh = window.innerHeight / z;
    var w = bubble.offsetWidth, h = bubble.offsetHeight;
    var br = target.getBoundingClientRect();
    var r = { left: br.left / z, right: br.right / z, top: br.top / z, bottom: br.bottom / z, width: br.width / z, height: br.height / z };
    var clampX = function (v) { return Math.max(EDGE, Math.min(v, vw - w - EDGE)); };
    var side = vw - r.right >= w + GAP + EDGE ? "right" : r.left >= w + GAP + EDGE ? "left" : "";
    var besideStep = current >= 0 && STEPS[current] && STEPS[current].beside;   // e.g. one column of a two-column layout
    var x, y;

    if (pinned(target)) {
      // A pinned item stays put on screen, so the bubble is pinned next to it too, and nothing scrolls.
      bubble.classList.add("tour-fixed");
      if (r.bottom + GAP + h <= vh - EDGE) { x = clampX(r.left); y = r.bottom + GAP; }
      else if (side) { x = side === "right" ? r.right + GAP : r.left - w - GAP; y = Math.max(EDGE, Math.min(r.top, vh - h - EDGE)); }
      else { x = clampX(r.left); y = Math.max(EDGE, r.top - h - GAP); }
      bubble.style.left = x + "px";
      bubble.style.top = y + "px";
      return;
    }

    var x0 = r.left + window.pageXOffset / z, y0 = r.top + window.pageYOffset / z;   // item's position on the page
    var scrollTo;
    if (besideStep && side) {                                      // asked for: bubble beside the item, its top in view
      x = side === "right" ? x0 + r.width + GAP : x0 - w - GAP;
      y = y0;
      scrollTo = y0 - 70;
    } else if (besideStep) {                                       // no room beside (phones): just above it
      x = clampX(x0);
      y = Math.max(EDGE, y0 - h - GAP);
      scrollTo = y - EDGE;
    } else if (r.height + GAP + h + 2 * EDGE <= vh) {             // fits below: center the pair on screen
      x = clampX(x0);
      y = y0 + r.height + GAP;
      scrollTo = y0 - (vh - (r.height + GAP + h)) / 2;
    } else if (side) {                                             // tall item: beside it
      x = side === "right" ? x0 + r.width + GAP : x0 - w - GAP;
      y = y0;
      scrollTo = y0 - 70;
    } else {                                                       // tall and full width: just above it
      x = clampX(x0);
      y = Math.max(EDGE, y0 - h - GAP);
      scrollTo = y - EDGE;
    }
    bubble.style.left = x + "px";
    bubble.style.top = y + "px";
    window.scrollTo({ top: Math.max(0, scrollTo * z), behavior: "smooth" });
  }

  // A one-off tip outside the numbered tour, e.g. after Cipher's attack finishes. Button goes to href.
  function tip(text, label, href) {
    unspot();
    current = -1;
    note = href;
    tipEl.hidden = true;
    guide("tucker");
    textEl.textContent = text;
    countEl.textContent = "";
    backBtn.hidden = true;
    nextBtn.textContent = label;
    bubble.hidden = false;
    place(null);
  }

  // The file name for a tour page ('home' is the site root).
  function pageFile(page) { return page === "home" ? "./" : page + ".html"; }

  // Next button: go to the next step, to the next page, or follow a tip's link.
  function next() {
    var s = STEPS[current];
    if (note) { location.href = note; return; }
    if (s && s.last) { end(); return; }
    if (s && s.go) { location.href = s.go + "?tour=" + (current + 1); return; }
    show(current + 1);
  }

  // Back button: the previous step, on this page or the previous one.
  function back() {
    if (current <= 0) { return; }
    var prev = STEPS[current - 1];
    if (prev.page !== PAGE) { location.href = pageFile(prev.page) + "?tour=" + (current - 1); return; }
    show(current - 1);
  }

  // Close the bubble (the X, Escape or Done).
  function end() {
    note = null;
    unspot();
    bubble.hidden = true;
    current = -1;
    markOffered();
  }

  // The step number arriving in the address (?tour=5), if any; then tidy the address bar.
  function stepFromAddress() {
    var m = /[?&]tour=(\d{1,2})\b/.exec(location.search);
    if (!m) { return -1; }
    try { history.replaceState(null, "", location.pathname + location.hash); } catch (e) { /* keep the address */ }
    var i = parseInt(m[1], 10);
    return STEPS[i] && STEPS[i].page === PAGE ? i : -1;
  }

  // Build the bubble, resume a step passed in the address, or offer the tour on a first home-page visit.
  function start() {
    build();
    if (!PAGE) { return; }        // e.g. checkout and the policy pages: just the "Restart the Tour" button
    // After Cipher's attack finishes (cipher.js fires "cipher-done"), Tucker recommends the About Us page.
    if (PAGE === "cipher") {
      document.addEventListener("cipher-done", function () {
        if (!toured) { return; }      // only for visitors taking the tour, not everyone who runs Cipher
        setTimeout(function () {
          tip("Nice work, you survived Cipher! Want to see how all of this is built? The About Us page covers the " +
              "architecture, the AI policies behind me, and the code on GitHub if you really want to dig in.",
              "Show me", "about.html?tour=" + firstOn("about"));
        }, 4000);
      });
    }
    var i = stepFromAddress();
    if (i >= 0) { show(i); return; }
    // First visit to the home page this session: Tucker offers the tour (once). Otherwise just the corner button.
    if (PAGE === "home" && !offeredAlready()) { show(0); }
  }

  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
