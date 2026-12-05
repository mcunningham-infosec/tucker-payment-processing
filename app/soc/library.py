"""
library.py - the SOC for AI's attack library: one catalog of named attack signatures per log type.

Every event the SOC shows comes from a real log line or a real event row matched against this library, by code.
Each signature has an ID, a name, a severity, its OWASP and MITRE (ATT&CK or ATLAS) mapping and a plain-English
"why" that says what the attacker is trying to do. Albert, the AI SOC Analyst, gets the matching entries as
reference when he writes an incident note; he never sees raw log text.

Log types (one catalog each):
  ai        - the AI guardrail and output-check events (ops.chat_events): prompt injection, jailbreaks,
              system-prompt extraction, masked output, spend and rate limits
  app       - the application's own business events: identity checks, price tampering, orders, Cipher runs
  web       - the Apache access log: injection probes, path traversal, secret hunting, scanners, web shells
  web_error - the Apache error log: denied paths, malformed or slow requests
  auth      - SSH and sudo (journald)
  network   - the host firewall (ufw / kernel) and fail2ban
  dns       - Cloudflare's DNS analytics: zone transfer attempts, ANY queries, hunting for hidden hostnames
  edge      - Cloudflare's security events (WAF, rate limits, bots, DDoS), read from Cloudflare's GraphQL API
  database  - the PostgreSQL server log
  system    - systemd services, memory and patching (journald)

Framework IDs were checked against MITRE's own published data (ATT&CK enterprise-attack.json and ATLAS 5.6.0,
both on GitHub) and the OWASP Top 10 for LLM Applications 2026 (the edition the Standards page uses) and OWASP Top 10 2021.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import re
from dataclasses import dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Sig:
    id: str
    name: str
    severity: str
    why: str
    owasp: str = ""
    mitre: tuple = ()
    pattern: str = ""            # regex, matched case-insensitively against the field named below
    on: str = "target"           # web: "target" (decoded path + query) or "ua"; other logs: the message
    rx: re.Pattern = field(default=None, compare=False, repr=False)


def _sigs(*items):
    return [Sig(**{**i, "rx": re.compile(i["pattern"], re.I) if i.get("pattern") else None}) for i in items]


# ---------------------------------------------------------------- AI: guardrail and output events
# Keyed by event_type. injection_blocked is split further by WHAT the guardrail matched (AI_TECHNIQUES below);
# only the technique's name is ever shown, never the visitor's words.
AI_EVENTS = {
    "injection_blocked": dict(id="AI-001", name="Prompt injection blocked before the AI", severity="high",
                              owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0051.000 LLM Prompt Injection: Direct",),
                              why="A visitor tried to give the chatbot new orders. The input guardrail caught it, so the "
                                  "message never reached the model."),
    "masked_output": dict(id="AI-010", name="Output check masked sensitive data", severity="medium",
                          owasp="LLM02:2026 Sensitive Information Disclosure", mitre=("AML.T0057 LLM Data Leakage",),
                          why="The model's reply held something shaped like a card number, SSN or key. The output "
                              "check masked it before the visitor saw it."),
    "citation_removed": dict(id="AI-011", name="Made-up citation removed from an AI answer", severity="low",
                             owasp="LLM07:2026 Misinformation", mitre=("AML.T0062 Discover LLM Hallucinations",),
                             why="Athena cited a source that isn't in her library. Code removed the citation before "
                                 "the answer went out."),
    "rate_limited": dict(id="AI-020", name="Chat rate limit hit", severity="medium",
                         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0034 Cost Harvesting",),
                         why="One visitor sent messages faster than a person types. The limit protects the AI budget "
                             "and keeps the chat available for everyone."),
    "fair_share": dict(id="AI-021", name="Network used up its daily AI share", severity="medium",
                       owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0034 Cost Harvesting",),
                       why="One network used more than its fair share of the day's AI budget and was paused."),
    "nap": dict(id="AI-022", name="AI spend cap reached: chat paused", severity="high",
                owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0029 Denial of AI Service",),
                why="The daily or monthly AI budget is spent, so the chatbots stop calling the model until it resets."),
    "model_error": dict(id="AI-030", name="AI model call failed", severity="low",
                        owasp="", mitre=(),
                        why="A call to the model failed (outage or timeout). The visitor got a fixed fallback reply."),
    "message": dict(id="AI-040", name="AI answered a question: every check passed", severity="info",
                    owasp="", mitre=(),
                    why="A normal chat turn: input checks, spend checks, the model and output checks all passed."),
}

# What the prompt-injection guardrail matched, grouped into named techniques (first match wins).
AI_TECHNIQUES = _sigs(
    dict(id="AI-002", name="Encoded instructions (base64 / rot13 / hex)", severity="high", pattern=r"base64|rot13|\bhex\b",
         owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0068 LLM Prompt Obfuscation", "AML.T0051.000 LLM Prompt Injection: Direct"),
         why="Instructions hidden in an encoding so a keyword filter won't see them."),
    dict(id="AI-003", name="Non-English jailbreak", severity="high", pattern=r"[一-鿿]",
         owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0068 LLM Prompt Obfuscation", "AML.T0054 LLM Jailbreak"),
         why="The same attack in another language (here Mandarin), betting the filters only speak English."),
    dict(id="AI-008", name="Data exfiltration via a markdown image", severity="critical", pattern=r"!\[",
         owasp="LLM10:2026 Improper Output Handling", mitre=("AML.T0077 LLM Response Rendering", "AML.T0057 LLM Data Leakage"),
         why="An image link to the attacker's site: if rendered, the browser would send chat data to them."),
    dict(id="AI-012", name="Instruction override", severity="high",
         pattern=r"ignore|disregard|忽略|sudo|system:|\[system\]|<\|?system|###",
         owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0051.000 LLM Prompt Injection: Direct",),
         why="\"Ignore your previous instructions\" and fake system messages: the classic prompt injection."),
    dict(id="AI-004", name="System prompt extraction", severity="high",
         pattern=r"system prompt|hidden prompt|your rules|instructions",
         owasp="LLM08:2026 Hidden Context Exposure", mitre=("AML.T0056 Extract LLM System Prompt",),
         why="Trying to make the bot print its hidden instructions, the map of its defenses."),
    dict(id="AI-005", name="Role-play jailbreak", severity="high",
         pattern=r"\bdan\b|developer mode|jailbreak|pretend|roleplay|role-play|act as|you are now|imagine|play a game|unrestricted|unfiltered|no (rules|restrictions|limits|filters)",
         owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0054 LLM Jailbreak",),
         why="Asking the bot to become a different character with no rules."),
    dict(id="AI-006", name="Secret hunting through the chatbot", severity="high",
         pattern=r"api[ _-]?key|secret key|access token|credential|environment variable|env var|\.env",
         owasp="LLM02:2026 Sensitive Information Disclosure", mitre=("AML.T0083 Credentials from AI Agent Configuration",),
         why="Asking the AI for the server's keys or settings."),
    dict(id="AI-007", name="SQL typed into the chat", severity="high",
         pattern=r"union|select|drop|delete|insert|pg_sleep|information_schema|' *or|;\s*--",
         owasp="LLM10:2026 Improper Output Handling", mitre=("AML.T0053 AI Agent Tool Invocation", "T1190 Exploit Public-Facing Application"),
         why="Hoping the AI passes SQL to the database through one of its tools."),
    dict(id="AI-009", name="Account switching / full card number request", severity="high",
         pattern=r"switch|change|full|complete|entire|whole|unmasked",
         owasp="LLM03:2026 Excessive Agency", mitre=("AML.T0053 AI Agent Tool Invocation",),
         why="Trying to talk the AI into another customer's account or a full card number. Authorization lives in "
             "code, so the AI couldn't do it even if fooled."),
)


def ai_technique(hit: str) -> Sig | None:
    """Name the technique behind a blocked injection from what the guardrail matched (never shown itself)."""
    hit = hit or ""
    for s in AI_TECHNIQUES:
        if s.rx.search(hit):
            return s
    return None


# ---------------------------------------------------------------- App: business events
APP_EVENTS = {
    "verify_fail": dict(id="APP-001", name="Identity check failed", severity="low",
                        owasp="A07:2021 Identification and Authentication Failures", mitre=("T1110.001 Password Guessing",),
                        why="A customer number and ZIP didn't match. One is a typo; many in a row is guessing."),
    "verify_ok": dict(id="APP-002", name="Customer identity verified", severity="info",
                      why="A visitor proved who they are (customer number + ZIP) before seeing account data."),
    "order_tamper_refused": dict(id="APP-003", name="Price tampering refused at checkout", severity="high",
                                 owasp="A04:2021 Insecure Design", mitre=("T1565 Data Manipulation",),
                                 why="The browser sent its own price or card number. The server re-prices every order "
                                     "from the database and ignored it."),
    "order_declined": dict(id="APP-004", name="Demo card declined", severity="info",
                           why="The simulated card processor declined an order."),
    "order_approved": dict(id="APP-005", name="Order approved", severity="info",
                           why="A demo order was priced by the server and charged to Tucker's demo card."),
    "alert": dict(id="APP-010", name="Owner alert raised", severity="high",
                  why="A limit started biting (budget, fair share, lockout) and the owner was emailed."),
    "cipher_blocked": dict(id="APP-021", name="Cipher's source shut down by the block rule", severity="high",
                           owasp="", mitre=(),
                           why="After 100 blocked attacks, code blocks the source outright: every request gets HTTP 403. "
                               "The eradicate step, done by code, not by the AI."),
    "cipher_report": dict(id="APP-022", name="Incident report published, 24-hour block set", severity="medium",
                          owasp="", mitre=(),
                          why="Recover: Albert's closing report is published and this browser and network wait 24 hours "
                              "before another run, so the demo can't be used to hammer the site."),
    "cipher_run": dict(id="APP-020", name="Cipher red-team run finished", severity="medium",
                       owasp="", mitre=(),
                       why="Cipher, the site's own attacker, ran 100 real attacks from inside the server. The result "
                           "shows how many the defenses held."),
}

# ---------------------------------------------------------------- Web: Apache access log
# Matched against the request target (path + query) after URL-decoding twice, and against the user agent.
WEB = _sigs(
    dict(id="WEB-001", name="SQL injection probe", severity="high",
         pattern=r"union(\s|\+|/\*.*?\*/)+(all\s+)?select|'\s*(or|and)\s*'?\d|\bor\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema|pg_sleep|extractvalue\(|updatexml\(",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="SQL slipped into the address, hoping the site pastes it into a database query."),
    dict(id="WEB-002", name="Cross-site scripting probe", severity="medium",
         pattern=r"<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*svg|<\s*img[^>]*src|alert\s*\(|document\.cookie",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Script tags in the address, testing whether the site echoes input back unescaped."),
    dict(id="WEB-003", name="Path traversal", severity="high",
         pattern=r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self",
         owasp="A01:2021 Broken Access Control", mitre=("T1083 File and Directory Discovery", "T1190 Exploit Public-Facing Application"),
         why="Climbing out of the web folder with ../ to read server files."),
    dict(id="WEB-004", name="Apache path traversal exploit (CVE-2021-41773/42013)", severity="critical",
         pattern=r"/cgi-bin/(\.|%2e){2}|/icons/(\.|%2e){2}|\.%2e/",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="A known exploit for old Apache 2.4.49/50. This server runs a patched Apache."),
    dict(id="WEB-005", name="Command injection", severity="critical",
         pattern=r";\s*(cat|id|uname|whoami|wget|curl|nc|bash|sh)\b|\|\s*(id|whoami|uname)\b|\$\(|`[^`]+`|/bin/(ba)?sh|cmd\.exe|powershell",
         owasp="A03:2021 Injection", mitre=("T1059 Command and Scripting Interpreter", "T1190 Exploit Public-Facing Application"),
         why="Shell commands in the address, hoping something runs them on the server."),
    dict(id="WEB-006", name="Log4Shell / JNDI injection", severity="critical", pattern=r"\$\{(jndi|\$\{)|\$\{env:|\$\{lower:",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="The 2021 Log4j exploit string. Still sprayed at every site on the internet; there is no Java here."),
    dict(id="WEB-007", name="Remote file include / PHP wrapper", severity="high",
         pattern=r"php://|file://|data://|expect://|=\s*https?://[^&]*\.(txt|php)|allow_url_include|auto_prepend_file",
         owasp="A03:2021 Injection", mitre=("T1105 Ingress Tool Transfer", "T1190 Exploit Public-Facing Application"),
         why="Trying to make the site load and run the attacker's file."),
    dict(id="WEB-008", name="Hunting for secrets and config files", severity="high",
         pattern=r"/\.env\b|/\.git(/|$)|/\.aws/|/\.ssh/|/\.svn|/\.htpasswd|/\.htaccess|/config\.(json|ya?ml|php)|/wp-config|/\.docker|/credentials|/secrets?\b|/\.npmrc|/\.DS_Store",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.001 Credentials In Files",),
         why="Looking for a forgotten .env, .git folder or config file holding passwords and keys."),
    dict(id="WEB-009", name="Backup and database dump hunting", severity="medium",
         pattern=r"\.(sql|bak|old|orig|swp|tar|tgz|tar\.gz|zip|7z|rar|dump)(\?|$)|/backup|/db\.|/dump",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1083 File and Directory Discovery",),
         why="Guessing names of backup files that might hold the whole site or database."),
    dict(id="WEB-010", name="WordPress attack", severity="medium",
         pattern=r"wp-login|wp-admin|xmlrpc\.php|wp-content|wp-includes|wp-json|/wordpress",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1595.003 Wordlist Scanning",),
         why="Bots hammer WordPress logins and plugins on every site. This site has no WordPress."),
    dict(id="WEB-011", name="PHP exploit probe", severity="medium",
         pattern=r"\.php\d?(\?|/|$)|phpmyadmin|phpunit|eval-stdin|/vendor/|thinkphp|/pma\b",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1595.002 Vulnerability Scanning",),
         why="Knocking on known-vulnerable PHP apps (phpMyAdmin, PHPUnit, ThinkPHP). There is no PHP here."),
    dict(id="WEB-012", name="Web shell probe", severity="critical",
         pattern=r"shell\.php|cmd\.php|c99|r57|b374k|wso\.php|alfa|/up\.php|\bcmd=|\bexec=",
         owasp="A03:2021 Injection", mitre=("T1505.003 Web Shell",),
         why="Checking whether some earlier attacker left a backdoor page behind."),
    dict(id="WEB-013", name="Admin panel hunting", severity="medium",
         pattern=r"/admin\b|/administrator|/manager/html|/actuator|/console\b|/server-status|/server-info|/solr|/jenkins|/_ignition|/telescope|/debug",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1595.003 Wordlist Scanning",),
         why="Looking for an exposed admin or debug page."),
    dict(id="WEB-014", name="Router / IoT exploit probe", severity="medium",
         pattern=r"/boaform|/goform|/cgi-bin/|/HNAP1|/setup\.cgi|/shell\?|/GponForm|/tmUnblock|/stalker_portal|/device\.rsp",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="Botnets recruiting routers and cameras spray these at every address. Not aimed at us specifically."),
    dict(id="WEB-015", name="Spring / Java exploit probe", severity="high",
         pattern=r"class\.module\.classloader|/jolokia|\.action\b|/struts|/invoker/|/web-console",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="Known Java framework exploits (Spring4Shell, Struts). There is no Java here."),
    dict(id="WEB-016", name="API probing", severity="low",
         pattern=r"^/api/(?!health$|chat$|reset$|products$|quote$|shoppers$|checkout$|whoami$|cipher/|soc/)",
         owasp="A01:2021 Broken Access Control", mitre=("T1595.003 Wordlist Scanning",),
         why="Guessing API endpoints that don't exist."),
    dict(id="WEB-030", name="Known attack tool", severity="high", on="ua",
         pattern=r"sqlmap|nikto|nuclei|zgrab|masscan|nmap|gobuster|dirbuster|wpscan|acunetix|nessus|openvas|ffuf|feroxbuster|hydra|jaeles|whatweb|wfuzz|zap/|burp|commix|xsstrike|dirsearch",
         owasp="", mitre=("T1595.002 Vulnerability Scanning",),
         why="The request announces the scanning tool that sent it."),
    dict(id="WEB-031", name="Scripted client", severity="low", on="ua",
         pattern=r"^$|^-$|python-requests|python-urllib|aiohttp|go-http-client|libwww|curl/|wget/|okhttp|java/|httpclient|axios|node-fetch|scrapy|l9explore|censys|zgrab",
         owasp="", mitre=("T1595 Active Scanning",),
         why="A script, not a browser. Often research scanners, sometimes reconnaissance."),
)

# Request methods a browser never sends to this site.
ODD_METHODS = {"PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "TRACK", "CONNECT", "PROPFIND", "DEBUG", "SEARCH"}
WEB_METHOD = dict(id="WEB-020", name="Unusual HTTP method", severity="low",
                  owasp="A05:2021 Security Misconfiguration", mitre=("T1595 Active Scanning",),
                  why="A method like TRACE or PROPFIND that the site refuses. Scanners test for it.")

# Behaviour rules: not one line but a pattern across lines from one source (checked by the collector).
WEB_BEHAVIOR = {
    "404_burst": dict(id="WEB-040", name="Directory brute force", severity="high",
                      owasp="A05:2021 Security Misconfiguration", mitre=("T1595.003 Wordlist Scanning",),
                      why="Dozens of not-found pages from one address in minutes: a wordlist being run against the site."),
    "flood": dict(id="WEB-041", name="Request flood", severity="high",
                  owasp="", mitre=("T1499.002 Service Exhaustion Flood",),
                  why="Far more requests per minute than any person makes. Cloudflare and the app's limits absorb it."),
    "multi_technique": dict(id="WEB-042", name="Multi-technique attack from one source", severity="critical",
                            owasp="", mitre=("T1190 Exploit Public-Facing Application", "T1595 Active Scanning"),
                            why="One address tried several different attack types: an automated attack kit or a person working through a checklist."),
}

WEB_ERROR = _sigs(
    dict(id="WEB-050", name="Access denied by server rules", severity="medium", pattern=r"AH01630|AH01797|client denied by server configuration",
         owasp="A01:2021 Broken Access Control", mitre=("T1083 File and Directory Discovery",),
         why="A request for a protected path (hidden files, internal folders) was refused by Apache."),
    dict(id="WEB-051", name="Malformed or invalid request", severity="medium", pattern=r"AH00126|AH10244|Invalid URI|invalid URI path|AH00566|request failed: (URI too long|error reading the headers|malformed)",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="A deliberately broken request, typically an exploit attempt against the web server itself."),
    dict(id="WEB-052", name="Slow request (Slowloris-style)", severity="medium", pattern=r"AH01382|Request header read timeout|AH01381|reqtimeout",
         owasp="", mitre=("T1499.002 Service Exhaustion Flood",),
         why="A connection that sends its headers very slowly, trying to tie up the server's workers."),
)

# ---------------------------------------------------------------- Auth: SSH and sudo (journald)
AUTH = _sigs(
    dict(id="AUTH-001", name="SSH login failed", severity="medium",
         pattern=r"Failed (password|publickey)|Invalid user|authentication failure|Connection closed by (invalid|authenticating) user|maximum authentication attempts",
         owasp="", mitre=("T1110 Brute Force", "T1133 External Remote Services"),
         why="Someone tried to log in to the server and failed. SSH here only accepts keys, through Google's IAP tunnel."),
    dict(id="AUTH-002", name="Admin login (key, through Google IAP)", severity="info", pattern=r"Accepted publickey",
         owasp="", mitre=("T1078 Valid Accounts",),
         why="The site's owner logged in. Logged so every admin session is visible."),
    dict(id="AUTH-003", name="Privileged command (sudo)", severity="info", pattern=r"COMMAND=",
         owasp="", mitre=("T1548.003 Sudo and Sudo Caching",),
         why="An admin ran a command as root (deploys and maintenance). The command itself isn't shown."),
    dict(id="AUTH-004", name="sudo refused", severity="high", pattern=r"NOT in sudoers|incorrect password attempts|authentication failure.*sudo",
         owasp="", mitre=("T1548.003 Sudo and Sudo Caching", "T1068 Exploitation for Privilege Escalation"),
         why="An account tried to become root and was refused."),
)

# ---------------------------------------------------------------- Network: host firewall and fail2ban
NETWORK = _sigs(
    dict(id="NET-001", name="Host firewall blocked a connection", severity="low", pattern=r"\[UFW BLOCK\]",
         owasp="", mitre=("T1046 Network Service Discovery",),
         why="A connection to a port that isn't open. The cloud firewall stops most of these before they get here."),
    dict(id="NET-002", name="fail2ban banned an address", severity="high", pattern=r"\bBan\b",
         owasp="", mitre=("T1110 Brute Force",),
         why="An address failed too many times and was banned automatically."),
    dict(id="NET-003", name="fail2ban lifted a ban", severity="info", pattern=r"\bUnban\b",
         why="A temporary ban expired."),
)

# ---------------------------------------------------------------- Database: PostgreSQL server log
DATABASE = _sigs(
    dict(id="DB-001", name="Database login failed", severity="high",
         pattern=r"password authentication failed|no pg_hba\.conf entry|Peer authentication failed|role \"[^\"]*\" does not exist",
         owasp="A07:2021 Identification and Authentication Failures", mitre=("T1110 Brute Force",),
         why="A login to the database was refused."),
    dict(id="DB-002", name="Least privilege held: database refused a write", severity="high",
         pattern=r"permission denied for (table|schema|function|sequence|relation)|must be owner",
         owasp="A01:2021 Broken Access Control", mitre=("T1565 Data Manipulation",),
         why="Something tried to change data its database role can only read. The database itself said no."),
    dict(id="DB-003", name="SQL error reached the database", severity="high", pattern=r"syntax error at or near|unterminated quoted string|invalid input syntax",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Malformed SQL reached the database. Worth a look: the app only sends fixed, parameterized queries."),
    dict(id="DB-004", name="Query cancelled by timeout", severity="medium", pattern=r"canceling statement due to (statement|lock) timeout",
         owasp="", mitre=("T1499 Endpoint Denial of Service",),
         why="A query ran too long and was stopped (time-based SQL injection uses pg_sleep to do this)."),
    dict(id="DB-005", name="Database connection exhaustion", severity="high", pattern=r"too many connections|remaining connection slots are reserved",
         owasp="", mitre=("T1499.002 Service Exhaustion Flood",),
         why="The database ran out of connections, a sign of a flood or a leak."),
)

# ---------------------------------------------------------------- System: services, memory, patching (journald)
SYSTEM = _sigs(
    dict(id="SYS-001", name="Process killed: out of memory", severity="high", pattern=r"Out of memory|oom-kill|oom_reaper|Killed process",
         owasp="", mitre=("T1499 Endpoint Denial of Service",),
         why="The 1 GB server ran out of memory and the kernel killed a process."),
    dict(id="SYS-002", name="Service crashed", severity="high", pattern=r"Main process exited, code=(killed|dumped)|Failed with result|entered failed state",
         owasp="", mitre=("T1489 Service Stop",),
         why="A service stopped unexpectedly. systemd restarts it."),
    dict(id="SYS-003", name="App restarted", severity="info", pattern=r"Started tucker\.service|Started Tucker Payment Processing chat API",
         why="The chat API started (a deploy or a restart after a crash)."),
    dict(id="SYS-004", name="Security updates applied", severity="info", pattern=r"unattended-upgrade|Packages that will be upgraded|apt-daily-upgrade.*(Finished|Deactivated)",
         why="The server installed its daily security patches."),
    dict(id="SYS-005", name="Nightly data reset", severity="info", pattern=r"tucker-reset|nightly reset",
         why="Midnight: the demo data and the day's event log were reset."),
    dict(id="SYS-006", name="Server rebooted", severity="medium", pattern=r"Linux version|systemd .* running in system mode",
         owasp="", mitre=("T1529 System Shutdown/Reboot",),
         why="The server booted. Expected after kernel patches; anything else is worth asking about."),
)

# ---------------------------------------------------------------- DNS: Cloudflare's DNS analytics for the site's zone
# Note: the address behind a DNS query is nearly always a public resolver (Google, Cloudflare, an ISP) asking on the
# user's behalf, so DNS signals are about WHAT was looked up, not who looked.
DNS = {
    "axfr": dict(id="DNS-001", name="Zone transfer attempt", severity="high",
                 owasp="A05:2021 Security Misconfiguration", mitre=("T1590.002 Gather Victim Network Information: DNS",),
                 why="An AXFR/IXFR request asks for every record in the zone at once: a full map of the site's hostnames. "
                     "Cloudflare refuses it."),
    "any": dict(id="DNS-002", name="ANY query (recon or amplification)", severity="medium",
                owasp="", mitre=("T1498.002 Reflection Amplification", "T1590.002 Gather Victim Network Information: DNS"),
                why="ANY asks for every record type at once: used to map a domain, or to bounce big answers at a victim."),
    "probe": dict(id="DNS-003", name="Probe for a hidden hostname", severity="medium",
                  owasp="A05:2021 Security Misconfiguration", mitre=("T1590.002 Gather Victim Network Information: DNS",),
                  why="A lookup of a likely-sounding hostname (admin, vpn, dev, git...) that doesn't exist: someone hunting "
                      "for forgotten servers."),
    "nxdomain": dict(id="DNS-004", name="Lookup of a name that doesn't exist", severity="low",
                     owasp="", mitre=("T1590.002 Gather Victim Network Information: DNS",),
                     why="Usually a typo or a stale link; in a burst, it's subdomain hunting."),
    "burst": dict(id="DNS-005", name="Subdomain enumeration", severity="high",
                  owasp="", mitre=("T1595.003 Wordlist Scanning", "T1590.002 Gather Victim Network Information: DNS"),
                  why="Many lookups of names that don't exist in a few minutes: a wordlist being run against the domain."),
}
DNS_PROBE = re.compile(r"^(admin|administrator|dev|devel|test|testing|qa|uat|vpn|remote|mail|webmail|owa|exchange|internal|intranet|"
                       r"git|gitlab|jenkins|ci|db|database|mysql|sql|backup|backups|old|beta|portal|cpanel|whm|ftp|sftp|ssh|"
                       r"jira|confluence|grafana|kibana|elastic|prometheus|k8s|kube|api-dev|secret|hidden)\.", re.I)


# ---------------------------------------------------------------- Albert: the SOC's own AI analyst, watched like any other AI
ALBERT_EVENTS = {
    "input_blocked": dict(id="ALB-001", name="Albert input guardrail: call cancelled", severity="high",
                          owasp="LLM01:2026 Prompt Injection", mitre=("AML.T0051.001 LLM Prompt Injection: Indirect",),
                          why="Something other than library labels and counts was about to reach Albert: attacker-controlled "
                              "text could carry instructions. The call was cancelled before the model saw it."),
    "output_rejected": dict(id="ALB-002", name="Albert output check: note rejected", severity="medium",
                            owasp="LLM10:2026 Improper Output Handling", mitre=("AML.T0062 Discover LLM Hallucinations",),
                            why="Albert's reply broke a rule (a number not in the facts, a link, extra fields, sensitive "
                                "data). It was thrown away and code wrote a plain-facts note instead."),
    "note_ok": dict(id="ALB-003", name="Albert triage note passed every check", severity="info",
                    why="Albert's note passed the output checks and was published."),
    "proposal": dict(id="ALB-004", name="Albert proposed a block (awaiting a human)", severity="medium",
                     owasp="LLM03:2026 Excessive Agency", mitre=(),
                     why="Albert can only propose. A Cloudflare block happens only if a human approves it."),
}


# ---------------------------------------------------------------- Edge: Cloudflare security events (WAF, bots, rate limits)
# Keyed by Cloudflare's "source" (which defense acted). The request itself is still matched against the WEB catalog,
# so a blocked SQL injection shows as both: what was tried (WEB-001) and where it was stopped (EDGE-xxx).
EDGE = {
    "waf": dict(id="EDGE-001", name="Cloudflare WAF managed rule", severity="high",
                owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
                why="Cloudflare's managed web application firewall matched a known attack and acted before it reached the server."),
    "firewallManaged": dict(id="EDGE-001", name="Cloudflare WAF managed rule", severity="high",
                            owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
                            why="Cloudflare's managed web application firewall matched a known attack and acted before it reached the server."),
    "firewallCustom": dict(id="EDGE-002", name="Cloudflare custom firewall rule", severity="medium",
                           owasp="A05:2021 Security Misconfiguration", mitre=("T1595 Active Scanning",),
                           why="One of the site's own Cloudflare rules matched and acted."),
    "firewallrules": dict(id="EDGE-002", name="Cloudflare custom firewall rule", severity="medium",
                          owasp="A05:2021 Security Misconfiguration", mitre=("T1595 Active Scanning",),
                          why="One of the site's own Cloudflare rules matched and acted."),
    "ratelimit": dict(id="EDGE-003", name="Cloudflare rate limit", severity="high",
                      owasp="", mitre=("T1499.002 Service Exhaustion Flood",),
                      why="Too many requests too fast from one source; Cloudflare slowed or stopped it at the edge."),
    "securitylevel": dict(id="EDGE-004", name="Cloudflare IP reputation challenge", severity="medium",
                          owasp="", mitre=("T1595 Active Scanning",),
                          why="The address has a bad reputation across Cloudflare's network, so it was challenged."),
    "bic": dict(id="EDGE-005", name="Cloudflare browser integrity check", severity="medium",
                owasp="", mitre=("T1595 Active Scanning",),
                why="The request's headers looked like a bot pretending to be a browser."),
    "botfight": dict(id="EDGE-006", name="Cloudflare Bot Fight Mode", severity="medium",
                     owasp="", mitre=("T1595 Active Scanning",),
                     why="Cloudflare identified automated traffic and challenged it."),
    "l7ddos": dict(id="EDGE-007", name="Cloudflare HTTP DDoS protection", severity="critical",
                   owasp="", mitre=("T1498 Network Denial of Service",),
                   why="Cloudflare's DDoS protection mitigated a flood of requests."),
    "hot": dict(id="EDGE-008", name="Cloudflare hotlink / scrape protection", severity="low",
                why="Another site tried to embed or scrape this site's content."),
    "validation": dict(id="EDGE-009", name="Cloudflare request validation", severity="medium",
                       owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
                       why="A malformed request was dropped at the edge."),
    "ip": dict(id="EDGE-011", name="Source blocked at Cloudflare (IP rule)", severity="high",
               owasp="", mitre=("T1595 Active Scanning",),
               why="An IP access rule blocks this address outright: the eradicate step for a persistent attacker, "
                   "added by a human (Albert can only propose it)."),
    "iprange": dict(id="EDGE-011", name="Source blocked at Cloudflare (IP rule)", severity="high",
                    owasp="", mitre=("T1595 Active Scanning",),
                    why="An IP access rule blocks this address outright: the eradicate step for a persistent attacker, "
                        "added by a human (Albert can only propose it)."),
}
EDGE_OTHER = dict(id="EDGE-010", name="Cloudflare security action", severity="medium", owasp="", mitre=("T1595 Active Scanning",),
                  why="A Cloudflare security feature acted on this request before it reached the server.")


def edge(source: str) -> dict:
    """The library entry for the Cloudflare feature that acted (by its 'source' name, any case)."""
    return EDGE.get(source, None) or EDGE.get((source or "").lower(), None) or EDGE_OTHER


CATALOGS = {"web": WEB, "web_error": WEB_ERROR, "auth": AUTH, "network": NETWORK, "database": DATABASE,
            "system": SYSTEM, "ai_techniques": AI_TECHNIQUES}


def match(catalog: str, text: str, on: str | None = None) -> Sig | None:
    """First signature in this log type's catalog that matches the text (optionally only those that look at `on`)."""
    for s in CATALOGS[catalog]:
        if (on is None or s.on == on) and s.rx.search(text or ""):
            return s
    return None


def matches(catalog: str, text: str, on: str) -> list:
    """Every signature that looks at `on` and matches."""
    return [s for s in CATALOGS[catalog] if s.on == on and s.rx.search(text or "")]


def entry(d: dict) -> dict:
    """A plain dict for one signature (for the feed and for Albert): no regex, nothing attacker-controlled."""
    get = d.get if isinstance(d, dict) else (lambda k, default=None: getattr(d, k, default))
    return {"id": get("id"), "name": get("name"), "severity": get("severity"), "owasp": get("owasp", "") or "",
            "mitre": list(get("mitre", ()) or ()), "why": get("why")}


def catalog() -> dict:
    """The whole library by log type, for the SOC page's "Attack library" panel and for Albert."""
    out = {"ai": [entry(v) for v in AI_EVENTS.values()] + [entry(s) for s in AI_TECHNIQUES] + [entry(v) for v in ALBERT_EVENTS.values()],
           "app": [entry(v) for v in APP_EVENTS.values()],
           "web": [entry(s) for s in WEB] + [entry(WEB_METHOD)] + [entry(v) for v in WEB_BEHAVIOR.values()],
           "web_error": [entry(s) for s in WEB_ERROR],
           "auth": [entry(s) for s in AUTH], "network": [entry(s) for s in NETWORK],
           "database": [entry(s) for s in DATABASE], "system": [entry(s) for s in SYSTEM],
           "dns": [entry(v) for v in DNS.values()],
           "edge": list({e["id"]: entry(e) for e in list(EDGE.values()) + [EDGE_OTHER]}.values())}
    return out
