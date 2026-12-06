# SOC for AI: build log

A running record of how the SOC for AI page was designed and built, kept as the work happened so it can become a
TPP article. Newest entries at the bottom of each day.

## What it is

A **Security Operations Center for AI**: not an AI that runs a SOC, but a SOC whose job is watching AI systems. The
AI's guardrails and outputs are the headline feed. The usual SOC feeds (web, application, system, network, database)
sit next to it, because attacks on an AI arrive through all of them.

It is a live, single-tenant instance of the SOC for AI product concept. A product would serve many customers;
this one has exactly one: **Tucker Payment Processing**. Everything on the page is real data from the live site,
shown 15 minutes late.

## Saturday, December 5, 2026

### Starting point (what already existed)
- `ops.chat_events`: one row per AI guardrail or app event (injection blocked, output masked, rate limit, spend
  cap, identity check, order, Cipher run). Labels only, never chat text, never an IP. Wiped nightly.
- Apache access log with the real visitor IP (from Cloudflare's `CF-Connecting-IP`) and Cloudflare's country,
  region and city appended to each line. Kept two days.
- `app/report.py`: the owner's nightly email, which already parses that log (visitors, bots, scanner paths).
- Cipher, the in-house red team: 100 real attacks on demand, with detection rules and Albert, the AI SOC Analyst,
  writing the incident report.
- The GCP firewall only admits Cloudflare's address ranges (web) and Google's IAP range (SSH), so the host's own
  firewall sees very little. Network-layer visibility comes mostly from the web logs.

### Decision: an attack library per log type (Michael's call)
Every log source gets its own catalog of named signatures (`app/soc/library.py`): AI, app, web, web errors,
auth (SSH/sudo), network (ufw/fail2ban), database (PostgreSQL), system (systemd/kernel). 67 signatures to start.
Each one carries an ID, a severity, its OWASP and MITRE mapping and a plain-English "why".
- Code does the matching. Albert never sees a log line; he gets the matched library entries, counts and outcomes.
- Framework IDs were checked against MITRE's own published data (ATT&CK `enterprise-attack.json` and ATLAS 5.6.0
  on GitHub), not written from memory.
- OWASP LLM categories use the **2026** edition, because that is what the site's Standards page uses. (The 2025
  numbering differs: for example Unbounded Consumption is LLM10 in 2025 and LLM06 in 2026.)
- The injection guardrail records what it matched. That text came from a visitor, so it is never shown. The
  library sorts it into a named technique instead (instruction override, role-play jailbreak, encoded
  instructions, non-English jailbreak, system prompt extraction, secret hunting, SQL in chat, markdown-image
  exfiltration, account switching) and only the name is published.

### Decision: a collector, not live log streaming
A systemd timer runs `app/soc/collect.py` once a minute as the app's own unprivileged user. The `adm` group
lets it read the web and database logs; the `systemd-journal` group lets it read SSH, sudo, kernel and service
messages. It remembers file positions and the journal cursor, so each run reads only new lines, and it follows
the nightly log rotation.
- No new database table and no schema migration. The collector keeps its own state file (24 hours of events)
  and writes the public `feed.json`. The app's API only reads that file.

### Decision: the 15-minute delay is enforced twice
The collector publishes only events at least 15 minutes old. Newer events wait in the private state file. The
API endpoint filters again before answering, so a bug in one place can't leak live activity. Attackers watching
the page can't use it as real-time feedback on what we saw.

### Privacy
- IPs are cut to the first two parts before publishing: `73.12.*.*` (IPv6: `2600:1700:*:*`).
- Location is region and country only (Cloudflare gives a city; the page doesn't show it).
- Grouping one source's events needs a stable ID, so the collector uses a keyed hash of the full address. The key
  changes every day, so the state file can't follow a visitor from one day to the next.
- Request paths are attacker-controlled. They're cut to printable ASCII and 72 characters, displayed as text,
  never as HTML, and never sent to the AI.
- Known risk: a request path is chosen by the attacker, so someone could put rude words in a URL and have them show
  up on the page. That's accepted for now (it is what a real SOC console shows), and is easy to filter later.

### Decision: color key = the incident-response lifecycle (Michael's call)
Every event carries the furthest stage it reached, and the event text takes that stage's color:
- **Identify** (green): detected or observed. Visitors, crawlers, detections.
- **Contain** (yellow): a defense stopped it. Blocked, refused, guardrail held, masked, or the probe hit
  nothing usable (404 / static page).
- **Eradicate** (red): the source itself was removed (a fail2ban ban, Cipher's source blocked by the 100-attack rule).
- **Recover** (blue): reset, patched, restarted (nightly demo reset, security updates, service restart).
Incidents show a four-step strip of the stages they reached. A Cipher run walks the whole lifecycle; public attacks
usually stop at Contain, because web attackers aren't banned automatically. (Eradicate for them will be a
Cloudflare block that Albert *proposes* and a human approves: phase 2.)

### Incidents and Albert
Code groups a source's medium-or-worse events within 30 minutes into an incident (5+ events, or anything
critical, or two different high-severity techniques). For serious incidents, Albert writes a two-sentence
assessment and one next step. Bounds: 4 AI calls an hour, 40 a day, inside the site's existing AI budget,
JSON in and out, and any IP address, URL or long hex string in his answer is stripped before publishing. If the
AI is unavailable, the note is plain facts written by code, and the page says so.

### The world map
Built once (`deploy/build_soc_world.py`) from the same public-domain Natural Earth data the attacker location map
already uses, simplified to about 110 KB. Countries that the data splits into states or provinces (US, France...)
are drawn from all their pieces; each country's dot sits on its largest piece.

### Decision: real time first, one adjustable delay (Michael's call)
The first design ran the collector once a minute with a fixed 15-minute delay. Michael's direction: "all logs gotta be
collected real time... batch collection won't work unless it's a limit of the technology." So:
- The collector is now an always-on service (`deploy/tucker-soc.service`), not a timer. It keeps one
  `journalctl --follow` open (SSH, sudo, kernel firewall, systemd), so journal lines arrive the moment they are
  written; it checks the Apache, fail2ban and PostgreSQL files every half second and the AI event table every second.
- The feed is republished the moment anything new arrives, into memory (`/run/tucker-soc`), so the disk isn't
  rewritten every few seconds. The private state is saved to disk once a minute.
- The page asks for only what is new every 2 seconds (`/api/soc/feed?since=`) and drips the lines in, oldest first,
  so it moves the way the logs do. The one real limit left is that browser hop; Server-Sent Events would remove it.
- One universal delay, `SOC_DELAY_SECONDS` (0 = real time), still enforced twice (collector and API). The page shows
  "REAL TIME" or "DELAYED · N min" from the server's actual setting.

### The log wall (Michael's call: "I wanna see apache logs, firewall logs, db logs, system logs, AI logs")
Five terminal panes showing each log's own lines in its own format, colored by stage when the library matched:
- Apache: access and error lines. A normal visitor's query string is dropped; an attack keeps its query (it is the attack).
- Firewall: kernel `[UFW]` lines (MAC and destination removed) and fail2ban. Usually quiet, and the pane says why:
  Google's firewall only lets Cloudflare and IAP reach the server.
- Database: the PostgreSQL server log. STATEMENT, DETAIL and QUERY lines are never shown, so no query text or
  parameter values leave the server.
- System: journald. sudo commands are hidden and the admin's account name is replaced with `<admin>`; usernames an
  attacker guessed over SSH are shown. The collector's own lines are filtered out as noise.
- AI: one line per `ops.chat_events` row: session (hashed), event, verdict (PASS, BLOCK, MASK, THROTTLE...) and the
  technique ID. Never the chat text.

### Albert's activity log (Michael's call: "Albert's log of activity and his thoughts")
Albert's panel streams what he does: picked up an incident, looked up library entries, his reasoning ("thoughts",
2-3 short steps the model returns), his assessment, his next step, and any proposal (a Cloudflare block is only ever
proposed; a human approves). Lines the model wrote carry an AI mark; the rest is the SOC engine narrating. Every five
minutes the engine logs a "watching" heartbeat. The incident-response lifecycle graphic sits above his log and lights
up the stages of the incident he is working.

### The intro
The first visit in a browser session opens on a full-screen data-flow diagram, modeled on a classic SOC diagram but
drawn for this one: the internet feeding seven TPP log sources, which flow into the SOC for AI (collector, attack
library, correlation, Albert, human approval) and out to threats, guardrail alerts, incidents, reports and analytics.
The wires are animated SVG (dashes plus moving packets), so nothing breaks the site's strict Content Security Policy.

### First deploy to staging
`update.sh` installed and started `tucker-soc`. First look: 29 MB of memory, `journalctl --follow` running, and the feed
filled from the last 24 hours on its first pass. The first live feed caught a bug: informational lines (the owner's
own SSH login, sudo during the deploy) were counted as "attacks" in the totals. Fixed: anything at info severity
is an event, never an attack.

### Cloudflare's edge (Michael's call: "Let's get the Cloudflare API token")
Most attacks never reach the server: Cloudflare stops them first, so the host's own logs undercount. The collector now
reads Cloudflare's security events (WAF, rate limits, bot and DDoS protection, IP rules) from Cloudflare's GraphQL API.
- Token: read-only, one permission (Zone > Analytics > Read), one zone. It sits in `/etc/tucker/tucker.env` with the
  other secrets, never in the repository, and the owner pastes it in himself.
- Each event is matched twice: by the Cloudflare feature that acted (an `EDGE-xxx` library entry) and by what the
  request tried (the web catalog), so a blocked SQL injection reads "blocked at Cloudflare's edge | tried: SQL
  injection probe".
- Cloudflare blocks are Contain. A Cloudflare IP rule (a human blocking a source outright, the step Albert can only
  propose) is Eradicate.
- The one source that can't be instant: Cloudflare makes security events queryable about a minute after they
  happen. The collector asks every 20 seconds, and the page's source list says the feed runs about a minute behind.
- They land in the Firewall pane, which until now was mostly quiet.

### First real edge event
Within a minute of the token going in: a Cloudflare Bot Fight Mode challenge against a scraper from `18.97.*.*`,
landing in the Firewall pane as `EDGE-006`. The Cloudflare zone covers production and staging, so staging's SOC sees
the real site's edge traffic.

### Albert gets his own guardrails (Michael's call)
"Now that Albert is receiving data we don't control, he's going to need a full set of his own guardrails." Albert
already never saw raw log text, IPs or chat. That's the biggest guardrail, but it's one layer. He now gets the full
set the site gives Tucker and Athena (`app/soc/albert_guard.py`):
- **Input allowlist.** Every string sent to him must be the SOC's own words (attack-library IDs, names and
  explanations, fixed labels). The one free-text field, the location, must be letters and punctuation only and pass
  Tucker's own injection detector. Anything else cancels the call before the model sees it (`ALB-001`).
  - First run taught a lesson: the tripwire originally scanned the whole payload, and the library's own explanation
    of instruction override quotes "Ignore your previous instructions". The SOC's own text is trusted; only text
    from outside is scanned.
- **Output checks.** JSON only, only the four expected fields, length caps, propose_block must be true/false. No
  links, markdown, HTML, IP addresses or long hex. Tucker's injection detector and card/SSN/secret masking run on
  his words. And every number he writes must appear in the facts he was given: no invented counts. Any failure
  throws the whole note away; code writes plain facts instead (`ALB-002`).
- **No agency.** No tools. A block is a true/false proposal; code picks the address and a human approves (`ALB-004`).
- **The SOC watches him.** Albert's guardrail results are AI events in the feed, the AI log pane and his own activity
  log. A SOC for AI that didn't watch its own AI analyst would be missing the point.
- A small bug found on the way: events were stamped with times rounded to the millisecond, so an event could be
  stamped a fraction of a millisecond in the future and miss that pass. Times now round down.
- First look at staging in a real browser: the dashboard sat at "Reconnecting...". The feed request was written to send
  no cookies at all (`credentials: "omit"`), and staging sits behind a sign-in gate that needs one. Same-origin
  cookies are now sent; the API itself still sets none.

### A Cipher run walks the whole lifecycle
Michael spotted that a Cipher incident only lit Identify and Contain. The run's summary event was filed under a
different source from its attacks, so it never joined the incident. Now every event from a run shares one source key,
and the summary splits into its stages: the run held (Contain), the block rule shut the source down with HTTP 403 on
everything (Eradicate, `APP-021`), and Albert's report plus the 24-hour block on that browser and network (Recover,
`APP-022`). A Cipher incident now shows all four steps, which makes it the best demo of the lifecycle.

### DNS (Michael: "let's get DNS working")
A capability check against Cloudflare's GraphQL schema (`deploy/soc-cf-check.py`) showed the free plan's DNS
analytics expose query name, type, response code, source address and data center. Built against those real fields,
not guessed ones.
- Every lookup goes to a sixth log-wall pane. Events for: zone transfer attempts (`DNS-001`), ANY queries (`DNS-002`),
  lookups of likely-sounding hidden hostnames that don't exist (vpn, admin, git... `DNS-003`), other names that don't
  exist (`DNS-004`, once per name per hour) and bursts of those (subdomain enumeration, `DNS-005`).
- The address behind a DNS query is nearly always a public resolver asking for someone, so DNS is about what was looked
  up, not who. The pane says so.
- MITRE IDs (T1590.002, T1498.002, T1595.003) checked against ATT&CK's published data again.

### Missile arcs (Michael: "like a missile arc... WarGames style")
Each new attack launches a glowing warhead from the attacker's country along a high arc to TPP; the trail draws itself
behind it, the target flashes on impact, then the trail fades. Visitors get a thinner blue arc. On page load the last
eight attacks replay, so the map is never empty. At most 14 in flight, so a flood stays readable. The TPP marker stays
on the server's real location (Google Cloud, South Carolina).

### Attack library v2: 67 to 173 signatures (Michael: "make the library comprehensive")
- **AI infrastructure (new catalog, 17 signatures, AI layer).** The most SOC-for-AI part of the library: the internet is
  constantly scanned for exposed AI systems. Exposed OpenAI-style APIs, Ollama, MCP servers, Ray (ShadowRay), MLflow,
  Gradio, Jupyter, Langflow, model servers, vector databases, AI gateways and agent builders, model-file downloads,
  training data, and hunting for AI API keys and AI agent config files. Mapped to MITRE ATLAS (AI Model Inference API
  Access, Cost Harvesting, Discover AI Artifacts, AI Artifact Collection, Discover AI Agent Configuration, Unsecured
  Credentials...).
- **Named exploits seen in the wild.** Fortinet, Citrix, Ivanti/Pulse, F5, Confluence, Exchange ProxyShell, PAN-OS,
  MOVEit, Shellshock (in the URL and the user agent), Drupalgeddon2, ThinkPHP, GPON, Hikvision, Laravel Ignition,
  vCenter, Joomla, GeoServer, Spring Cloud. CVE numbers only where certain.
- **Technique families.** Cloud-metadata SSRF, internal SSRF, template injection, XXE, NoSQL and LDAP injection, CRLF,
  prototype pollution, open redirects, encoding tricks, reverse shells, malware droppers, Docker/Kubernetes/etcd APIs,
  Spring actuator leaks, debug pages, GraphQL and Swagger discovery, CI/CD config, cloud credential files, private keys,
  log files, DB admin tools, web shells in upload folders, system files, overlong requests, research scanners and
  headless browsers.
- **Beyond the web.** Root login attempts and SSH scanners, account changes, su failures, SYN floods, a full connection
  table, Postgres port-scan noise, dangerous database functions (pg_read_file, COPY ... PROGRAM), segfaults, kernel
  errors, disk full, AppArmor denials and new systemd services.
- Every new MITRE ID was checked against ATT&CK's and ATLAS's published data first.
- **Tests that keep it honest.** A detection corpus of 50+ real-world attack requests, each of which must hit its
  signature, and a false-positive test: every page, asset and API path the site really serves must match nothing.
  They caught two bugs on day one. The site's own `/assets/vendor/` folder matched the PHP-exploit signature (now
  `/vendor/phpunit` only). And on a severity tie the broad first-generation pattern beat the specific one ("command
  injection" instead of "Exchange ProxyShell"); the more specific signature now wins ties.

### Response approvals: Albert proposes, a human decides (Michael's design)
Michael: "How do I approve a block or action from Albert? Perhaps a Google-login-locked admin page with 2FA?" and "I need
real details if I am going to be asked to block something... each block request should come with all the evidence that
supports a block."
- **Evidence.** The collector keeps a private evidence file on every source that attacks: full IP, network owner (ASN and
  reverse DNS), Cloudflare's location (city included, owner-only), first and last seen, request and status counts, user
  agents, pages it viewed like a real browser, and its raw unmasked log lines. Every source also gets a tiny counter,
  so if a visitor browses first and attacks later, the evidence shows both. (Tests caught that gap on the first run.)
- **Proposal.** When Albert recommends a block, code decides whether it may be filed: public addresses only, never
  Cloudflare's ranges, Google's IAP range, the server itself or Cipher, and never twice. Each proposal in
  `ops.soc_actions` carries the full evidence pack: the case for blocking (attack count, techniques, severity, kill
  chain, whether anything got through) beside the reasons to hold back (real-browser page views, a mobile or shared
  network), every technique with its plain-English meaning and OWASP/MITRE mapping, Albert's reasoning, every event,
  the raw lines, and one-click AbuseIPDB / GreyNoise / Shodan / VirusTotal lookups.
- **Decision.** `/soc-admin.html` and `/api/soc/admin/*` sit behind Cloudflare Access (Google login with the owner's 2FA,
  owner's email only). The app also verifies Cloudflare's signed login token on every request: RS256 signature against
  the team's published keys, audience, issuer, expiry and email. Changes need a same-origin JSON request. Tests cover
  forged, expired, wrong-audience, wrong-team, wrong-algorithm and wrong-email tokens.
- **Action.** The web app only records the decision. The collector carries it out with a block-only Cloudflare token
  (Zone > Firewall Services > Edit) that lives in a file only the collector reads. Blocks expire after 7 days; the
  owner can lift one early. With no token, an approval fails safely and says why.
- **Visible.** Each step is a SOC event: approved (`ADM-001`), denied (`ADM-002`), blocked at Cloudflare (`ADM-003`,
  Eradicate, filed on the attacker's incident so its lifecycle strip lights up), lifted or expired (`ADM-004`, Recover).
  The public page shows a "Response actions" list with masked addresses and statuses only. Albert's log records
  each human decision on his proposals.
- **The dimmed Eradicate question.** Michael asked why Eradicate was dim. It was right (public web attackers are
  contained, not removed) but unexplained. A caption under the lifecycle graphic now names the incident it shows and
  says what would light each dim stage.

### Albert's call budget (Michael: "4 calls an hour?")
The first cap was 4 AI calls an hour and 40 a day: cautious, but it meant a busy hour got plain-facts notes. Each Albert
call costs about a tenth of a cent, so the defaults are now 12 an hour and 120 a day (about $0.15 a day at most), both
adjustable settings. The site's daily and monthly AI spend caps still sit on top, so Albert can never overspend.

### Built for a queue, and logins are logged
- Michael: "consider there might be 4-5-10 block requests pending" and "each one starts out shrunk to a single line,
  then one click expands it." The approvals page is now a triage queue: one line per request (severity, IP, network
  owner, location, attacks, techniques, a warning flag if there's a reason to hold back, age), most urgent first; a
  click opens the full evidence. Checkboxes and a bulk bar approve or deny several at once with one note. What's open
  or ticked survives the page's 15-second refresh.
- An "Admin login" button on the SOC page's status bar (beside "Replay intro") goes to the console and shows how many requests are waiting.
- A bug found from a screenshot: the journal reader looked up a hand-written detail line for each SSH and system signature, and library v2's new ones (root logins, SSH scanners, segfaults...) had none, so the first one crashed the journal source ("KeyError"). Every signature now falls back to its library name, and a test feeds each new signature through the journal reader.
- Michael: "We also need logs for bad/successful login attempts." Two sources. The app logs every refused console
  request (no token, a forged or expired one, the wrong account) and each owner sign-in (once per 10 minutes, since
  the console refreshes every 15 seconds), with masked IPs (`APP-030`, `APP-031`). Cloudflare Access's own sign-in log
  adds every Google sign-in attempt, allowed or denied, including the ones that never reach the server (`ACC-001`,
  `ACC-002`); emails show as "owner" or masked (m***@example.com). Both appear in the feed and the Firewall pane.

### Proving every signature can fire (Michael: "verify they all have them")
A screenshot showed the journal source crashing on library v2's new signatures (no detail line). Rather than patch that
one spot, a coverage test now drives every signature in the library (all 180+) through the real reader for its log
type and fails if any can't fire or has no detail line. A signature added later without a sample fails it too. On its
first run it found eight real problems that the per-feature tests had missed:
- `/wp-login.php` was labeled "PHP exploit probe", not "WordPress attack". The tie-break between equal-severity
  matches now prefers the signature that matched more of the request ("wp-login" beats ".php"), and only then the
  later, more specific entry.
- The reverse-shell pattern only matched `nc -e`, so a generic `/bin/sh` match outweighed it; it now captures the
  whole command.
- "Scripted client" (`WEB-031`) could never fire, and its generic pattern shadowed the research-scanner fingerprint.
  User-agent fingerprints are now checked from most to least specific.
- "sudo refused" (`AUTH-004`) could never fire: refused sudo lines also contain `COMMAND=`, which the plain sudo
  signature matched first. The refusal is now checked first.
- "Security updates applied" (`SYS-004`) expected its words in the wrong order.
- SYN floods and a full connection table (`NET-004`, `NET-005`) are kernel messages, but the kernel branch never
  checked the network catalog.
- Port scans hitting the database (`DB-006`) arrive at PostgreSQL's LOG level, and the reader only read errors.
- Two Cloudflare Access sign-ins in the same second were treated as one; records are now deduplicated on the whole
  record, not the timestamp.

### Albert under load (Michael: "I don't want the thing to break just because he saw X incidents")
Reviewing the limits with that question in mind turned up three real weaknesses, now fixed:
- **A burst could stall collection.** Albert's AI calls ran inside the collector's loop, so a dozen new incidents meant
  a dozen back-to-back model calls with no logs read meanwhile, and a hung call would freeze it. Now: at most one AI call
  per 15-second pass, each with a hard 20-second timeout; a slow call is abandoned and the SOC keeps collecting.
- **The budget went to the newest incidents, not the worst.** Incidents are now taken most severe first, then by size.
  The rest get a plain-facts note immediately and Albert's analysis on later passes, budget permitting.
- **Log spam.** His activity log re-announced an incident every time its count ticked up, and repeated "budget used
  up" every pass. Now: new incidents, and ones that doubled; one budget note per incident.
A test fires 20 incidents at once at a model that hangs: collection carries on, the critical incident is picked first,
every incident has a note and nothing is announced twice. Every other limit (events, incidents, log lines, evidence,
memory, the 150 MB service cap) was already bounded and pruned.

### Scanner speed (Michael: "Albert has to be able to handle scanner speed. We will get hit with scans.")
- **Benchmark.** 100,000 synthetic scanner requests (Nuclei user agent, every attack in the library plus a wordlist,
  five sources): the collector reads about 5,500 lines a second. Reading is never the bottleneck, and nothing is
  dropped: a backlog is read on the next pass.
- **The real problem was event floods.** 20,000 scanner requests made 4,295 events, enough to wash every other event
  out of the 24-hour window. Now repeats fold: per source, the first 3 hits of each technique in a minute become events,
  at most 25 events a minute in total, and the rest are counted into the next event ("+340 more like this from the
  same source in the last minute"). 100,000 requests now make 140 events. Every raw line still reaches the log wall, and
  the evidence file counts every request, so a block request shows the true volume.
- **Albert isn't the bottleneck either.** A scan from one address is one incident and one AI call, however many
  requests it sends.

### Rate limits that hold a lot before they bite (Michael: "I don't want to DDoS ourselves due to volume, but I want it
### to be able to handle a LOT before the rate limiter kicks in")
- **Profiling first.** The collector was doing needless work per line: the log wall's query-string check URL-decoded
  the path once per signature (about 70 times a line), and the attacker-text sanitizer walked each line a character
  at a time. Fixing both doubled throughput.
- **Flood fast path.** Once a source passes 100 hits in a minute, its further lines are counted, logged and kept in
  its evidence, but not re-matched against every signature.
- **Three layers of folding.** Per source and technique, 3 events a minute; per source, 25; site-wide, 300 (surge).
  Past the site-wide ceiling, extra events are counted, not stored, and the source list shows SURGE. Nothing reaching
  the log wall or the evidence files is ever dropped.
- **Cloudflare catch-up.** A full page of edge events means a backlog, so the next page is fetched within 2 seconds
  instead of 20, inside Cloudflare's API limits.
- **Resource caps** keep the SOC from hurting the site it watches: half a CPU at most, lower priority than Apache and
  the app, 150 MB of memory, at most 20 MB of log read per half-second pass (a backlog waits; it isn't dropped).
- Benchmarks here (a much bigger machine than the server): one flooding scanner about 16,900 lines a second, 200 scanners
  at once about 10,900. The server's own numbers are below.

## Review round 1 (Dec 5): an independent agent tried to break it

A separate review agent, with no part in building the SOC, attacked a copy of it: reproduction scripts, floods, botnet
simulations, hostile input and screenshots at desktop and phone width. It found no XSS. Fixed from its report:

- **Late events reached open pages only after a reload.** The page now asks for "everything published after sequence
  number N" instead of "after time T", so Cloudflare's minute-late edge and DNS events and anything released by the
  delay still stream in. The 24-hour aggregates are only re-sent when they change (an idle poll went from ~30 KB to a
  few KB).
- **Memory under flood.** Behaviour rules now keep 10-second counters per source instead of one entry per request,
  and only sources that sent something are re-checked. Evidence keeps the first 10 and latest 30 raw lines per source,
  for at most 600 sources. A 30-minute flood at 200 requests a second: 121 MB → 44 MB. A 1,500-source botnet:
  196 MB → 72 MB (the limit is 150 MB). An idle pass at 5,000 sources: 3.2 s → under 1 ms.
- **Albert skipped the 3rd and later incidents in a burst.** Incidents held back only by the one-call-per-pass limit
  are now queued and get their turn, worst first. A late answer from a timed-out AI call can no longer write into the
  collector from another thread.
- **Privilege separation.** The collector now runs as its own Linux user and database login (tucker_soc). The web
  app's login can only read actions and record a decision through one database function (ops.soc_decide), so even a
  compromised web app can't file a proposal or change a target. The collector re-checks every approved row before it
  acts, and SOC_NEVER_BLOCK lists addresses it will never block.
- **Stable incident IDs** (a registry instead of a hash of the first event), no single-probe "critical" incidents
  (contained incidents are rated high at most), no incidents for pseudo-sources (Albert, DNS resolvers).
- Smaller fixes: escaped quotes in user agents, SSH address parsing, null rows from Cloudflare, PostgreSQL log time
  zone, orphaned Cloudflare rules after a timeout, lift retries with backoff, a denied address isn't re-proposed for a
  day, a clean save on restart, Albert's output guard also rejects defanged links and "approve everything" wording.
- Page: phone layouts for the approvals page and the lifecycle strip, two-click confirm on approve and bulk approve,
  white text on every dimmed state, a timeline with a scale, a PAUSED badge when the collector stops, repeated Albert
  lines collapse into a count, the intro's data packets ride their wires.

## Red vs Blue (Dec 5)

A button on the SOC page, off by default, opens a real Cipher run as a live match: the run in progress if Cipher is
attacking right now, otherwise the latest one, labelled with when it ran. Michael's rule: nobody should think it's a
simulation, so it stays behind its own button and says so up top. It reads the run Cipher already records
(app/cipher/runner.py) through a public-safe endpoint (/api/soc/match, app/soc/match.py): attack names, OWASP
categories, the defense that answered, held or got through, the detection rules that fired, the proof the block held
and Albert's closing headline. It never shows the visitor who started the run, their location, Cipher's payloads or
the raw evidence, and the universal delay applies to it too.

## Review round 2 (Dec 5)

A fresh review agent checked every round-1 fix with its own reproduction scripts (all held, including privilege
separation: the web app's login is refused on every write) and found what the fixes broke:

- **With a delay set, open pages stopped streaming.** Albert's log was published live while everything else waited, and
  the cursor held back for it. Albert's log, action statuses and the "catching up" status now wait out the delay too,
  which also closes small real-time leaks the delay is meant to prevent.
- **A hung AI call held up a restart** (Python waited for the thread). Albert now runs in a daemon thread, never two at
  once, and every Gemini call has a hard timeout. Stop with a hung call: 67 s → 2 s.
- **The approvals page's 15-second refresh could undo a decision in progress** (an armed confirm, a typed note, an open
  section). It now skips the refresh while anything is in progress and keeps inner sections open; bulk decisions try
  every request and say exactly which didn't go through.
- Memory headroom: source caps lowered to 5,000 (a 20,000-source botnet reached 118 MB of the 150 MB cap).
- The "unchanged aggregates" fingerprint no longer counts the time-shifting timeline: an idle open page now polls
  about 0.5 KB instead of re-downloading totals.
- Smaller: tool-only requests (sqlmap etc.) count in the evidence file; a fuller location fills in a missing one;
  the access-log pattern can't backtrack on odd lines; the collector is capped at 30% of a CPU (an e2-micro sustains
  about a quarter of one) and has tighter sandboxing (kernel logs, IPC, system-call filter, 30-second stop).

## Review round 3 (Dec 5): the pre-production check

The third agent confirmed every round-2 fix (including the system-call filter against the collector's real code paths,
and a first install on a database built from production's schema) and said NO-GO until four things were fixed:

- **The blocker: approvals failed behind Apache.** The same-origin check compared the browser's Origin with the Host
  the app sees, which behind Apache's proxy is 127.0.0.1:8000, never the site's name. The tests passed because the test
  client sends a matching Host. The check now accepts only the site's own HTTPS origins. Proven through a real Apache
  with the repo's proxy config: 403 before, 200 after; other origins and plain http are still refused.
- **Red vs Blue under a delay** showed a run as finished, with Albert's verdict, while most of it was still held back,
  and the "last run" line ignored the delay. Both fixed; the badge now says how late it's shown when there is a delay.
- **Bulk approve could block more than was confirmed** (arm for 2, tick a third, click). Changing the selection now
  disarms the confirm, and the page won't refresh or start a second batch while one is running.
- Smaller: the Red vs Blue dialog keeps keyboard focus inside it and freezes the page behind it, polls slowly when the
  tab is hidden, and caches the "last run" lookup for 30 seconds; long titles wrap.

Production runs in real time (no delay), the owner's call.

## The live test (Dec 5): Qualys against production

Production moved to e2-medium (4 GB) and the SOC went live in real time, then took a Qualys WAS scan through Cloudflare,
a Qualys network scan of the origin and a Cipher run at the same time, with a fourth review agent watching the public
page. Load stayed under 0.15 on two CPUs and the collector under 60 MB. Each attacker got its own incident (Qualys,
Cipher, a WordPress bot on Cloudflare's own network) and Albert wrote AI notes for each; once, his own output check threw
out a note that cited a number not in his facts, and the page showed a plain-facts note instead.

What the test found, and what changed:
- The network scan of the origin saw nothing: Google's firewall lets only Cloudflare (web) and Google's IAP (SSH) in.
  Those drops never reached the server, so the SOC couldn't see them. A logged catch-all deny rule now records them and
  the collector reads them from Cloud Logging every 10 seconds, with port-scan detection.
- Cloudflare had blocked nothing in 24 hours, so the firewall pane was empty: the free managed WAF and Bot Fight Mode
  go on next.
- Qualys crawls with a normal Chrome user agent and was being counted as real visitors; any source that attacks no longer
  counts. My own monitoring (curl polling the public feed) dragged "attacks held" to 87%: a tool fingerprint with no
  attack in the request no longer counts as getting through.
- The WAS report: four Level 1 "unencoded characters" and one Level 2 "null byte" finding, all on /api/soc/feed. The
  framework's validation error echoed the bad parameter back, and the feed carried attacker text with raw < and >. None
  of it could run (JSON with nosniff, rendered as text), but both are fixed: bad requests get a fixed message, and the
  SOC's JSON writes < > & as < > &. The one Level 2 cookie note is Cloudflare's own CF_AppSession cookie.
- Map dots now come from Cloudflare's coordinates rounded to whole degrees (the US dot had been sitting in Alaska).

## Review round 4 (Dec 5): watching production during the live test

The fourth agent watched the public page for the whole live test (41 full and 82 incremental snapshots, desktop and
phone screenshots). Real time held under real scanner load: the server's own events published in a median 0.5 seconds,
55 incremental polls matched the full feed with nothing missing, and every incident kept its ID through a deploy.
What it found, and what changed:

- **The owner's own account name was on the public page.** Google's OS Login names accounts after the email address,
  and systemd and PAM repeat that name, its numeric user ID and its home folder in routine sudo and SSH lines. The
  collector now learns account names only from lines a successful login writes (an attacker can't plant one), masks
  them and anything in OS Login's name format as `<admin>`, masks large user IDs, `user@….service`, `/run/user/…`,
  `/home/…` and any email address, and scrubs lines it saved before the fix when it starts. Checked on the live feed
  after the deploy: none left.
- Apache's error log wasn't folded or capped like the access log (a scanner can trip hundreds a minute), and two
  identical lines in the same millisecond merged into one event. Both fixed.
- Albert's number check could be dodged by spelling a number out ("nineteen"). Spelled-out numbers are now read and
  checked against his facts like digits.
- Incidents are named by what most of their events were: one AI probe inside a 300-event web scan no longer makes an
  "AI attack". The Recover stage lights only for a recovery that touches the incident (its source lifted or unbanned,
  or the chat's demo data reset), not a routine restart.
- The su-failure signature fired on routine sudo sessions; it now matches only real su authentication failures, and
  the SSH-failure signature only sshd's.
- Google's firewall logs give three-letter country codes, so those drops had no flag or map dot; they're converted.
- Smaller: proper names and red failures in the source-health list, and a background tab catches up the moment it's
  shown again.

## Round 1's additions, finished (Dec 5)

Round 1 suggested eleven additions. Six shipped with the earlier rounds (Red vs Blue, the AI scorecard, time to detect
and triage per incident, the OWASP LLM heat map, the coverage badge, wallboard mode). Michael dropped two ("Ask
Albert" and a weekly executive report). The other five:

- **Network chips.** Each source is tagged cloud or hosting, Tor, or "ISP or business" from its network number (ASN),
  which Cloudflare passes in an `X-Visitor-ASN` header (a transform rule sets it from `ip.src.asnum` on every request,
  overwriting anything a visitor sends; Cloudflare refuses rules on `cf-` names) and in its own security events. Only
  well-known cloud and hosting networks are named; nothing is guessed as residential.
- **MITRE ATT&CK and ATLAS matrix.** One column per tactic in kill-chain order, ATLAS (AI-specific) techniques marked;
  a click filters the event stream.
- **The last hour as a flow.** Log source → kind of attack → what happened to it, band width by count. (Removed Dec 6: at this site's traffic level it was one flat band and told visitors little.)
- **Analyst time saved.** Shown as an estimate, with its assumption on the page: 1 minute per attack event and 15 per
  incident that a person would otherwise spend (both settings).
- **Incident drill-down.** A side panel with a kill-chain swimlane (one lane per tactic, each event a dot colored by
  its lifecycle stage, a red ring if it got through), outcomes, mappings, Albert's reasoning and the response status.

## Cloudflare's bot detection and the CSP (Dec 5)

Bot Fight Mode and Cloudflare's free managed ruleset were already on. Bot Fight Mode leaves verified crawlers
(Googlebot, Bingbot) alone, but it injects one inline script into every page for its JavaScript detection, and the
site's Content Security Policy (`script-src 'self'`) was blocking it on every page. Apache now adds a fresh nonce to
the CSP on every response (a hash of the request's unique ID and a server-only secret that update.sh creates and the
repo never holds), and Cloudflare copies it onto its script. The site's own pages still have no inline scripts. The
hourly tamper check, which compares every live file to GitHub after removing Cloudflare's script, learned the new form: it removes the nonce only if the script tag and the two scripts it creates carry the same one, and anything else still counts as tampering. It also stopped reporting the admin page, which the public can't fetch (Cloudflare Access sends them to the sign-in page).

## Documentation (Dec 5)

The About page gained a "SOC for AI" section and Albert's limits were updated for his SOC role. The guided tour now
stops at the SOC between Cipher's Lair and About Us, with Albert as the guide. The page's "How this works" says plainly
why Albert works from what the SOC found rather than raw log lines: those lines are written by attackers.

## Review round 5 (Dec 5): the final check

A fifth agent reviewed the finished SOC on production (feed, pages at desktop and phone width, the tour, the code and
the tests). It confirmed the CSP nonce on every page, a still-strict tamper check, the drawer's keyboard handling and no
grey-on-dark text, and found:

- **Two privacy gaps.** The owner's numeric user ID still showed in one kind of systemd line (`run-user-N.mount`), and
  Cloudflare Access sign-in lines showed "user=owner" next to his network prefix, which his web visits also showed with
  his state. Now the collector learns the user ID number and masks it wherever it appears, and his Access sign-in marks
  that address as his: his lines show `<owner-net>` with no location and his visits are neither visitors nor attacks.
  Name learning is now tied to the program that writes each pattern (sshd, systemd-logind, sudo, PAM's session line), so
  a name in any other line is never learned; the broad "looks like a domain" pattern is gone (it hid attackers' guessed
  names as `<admin>`); SSH key fingerprints are masked.
- **Old false positives in the 24-hour totals.** Events recorded before earlier fixes (the owner's sudo as "su failed",
  feed-reading scripts as "got through", his own admin use) are cleaned once on start; a planned reboot is an event,
  not an attack.
- **The matrix placed techniques under their event's tactic.** Each technique now sits under its own official tactic:
  ATT&CK's, and for ATLAS the "achieves" mappings in MITRE's own ATLAS data file. The matrix gained AI Model Access,
  Defense Evasion, Command and Control and Exfiltration columns.
- The AI verdict list could load empty when web noise filled the newest 120 events; it now has its own list. Clicking a
  matrix technique with no match in the stream says so instead of showing nothing.
- Albert's number check: "a twenty-minute window" no longer reads as 21, digits inside IDs (T1595, CVE numbers) aren't
  counts, and "9k", "3x", "dozens" and ordinals are checked or refused.
- Smaller: incidents show a short source tag, the phone swimlane scrolls at full size, and three page claims were made
  exact (not every signature has a MITRE or OWASP mapping; the collector has its own user; chat text is never published).

The reviewer's feature ideas are in [todo.md](todo.md); the owner put the two it rated highest on hold.

## The on-server integrity check (Dec 5)

The About page had promised a second tamper check on the server itself; it now exists, in alert-only mode
(deploy/integrity-check.py, run by tucker-integrity.timer every 5 minutes). It reads, never writes: every file in the
web root against the repo's site/ folder, every tracked file of the app against the deployed commit, any file the
deploy didn't put in the web root or in app/, deploy/ or policies/, and whether the deployed commit is on GitHub's
branch. A difference must show on two runs in a row; update.sh holds a lock while it copies files and the check waits two
minutes after; GitHub being unreachable is reported, never counted. Results go to the journal as tucker-integrity, where
the SOC for AI shows them: "File integrity check passed" (hourly, on recovery) and "File integrity mismatch" (critical).
Taking the site offline on a confirmed difference is the next step, once it has run clean for a while.
