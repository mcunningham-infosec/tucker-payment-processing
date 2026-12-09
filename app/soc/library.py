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
    "admin_ok": dict(id="APP-030", name="Owner signed in to the SOC console", severity="info",
                     owasp="", mitre=("T1078 Valid Accounts",),
                     why="The owner passed Cloudflare Access (Google login with 2FA) and the app's own token check."),
    "admin_refused": dict(id="APP-031", name="SOC console request refused", severity="high",
                          owasp="A07:2021 Identification and Authentication Failures", mitre=("T1078 Valid Accounts", "T1110 Brute Force"),
                          why="A request reached the owner's console without a valid Cloudflare Access sign-in: no token, a forged "
                              "or expired one, or the wrong account. It was refused."),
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
         pattern=r"\.php\d?(\?|/|$)|phpmyadmin|phpunit|eval-stdin|/vendor/(phpunit|autoload|composer)|thinkphp|/pma\b",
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
         pattern=r"^/api/(?!health$|chat$|reset$|products$|quote$|shoppers$|checkout$|whoami$|cipher/|soc/|grc/(?:home|audit/[\w-]+)(?:$|\?)|grc/admin/)",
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
         pattern=r"Failed (password|publickey)|Invalid user|pam_unix\(sshd:auth\): authentication failure|Connection closed by (invalid|authenticating) user|maximum authentication attempts",
         owasp="", mitre=("T1110 Brute Force", "T1133 External Remote Services"),
         why="Someone tried to log in to the server and failed. SSH here only accepts keys, through Google's IAP tunnel."),
    dict(id="AUTH-002", name="Admin login (key, through Google IAP)", severity="info", pattern=r"Accepted publickey",
         owasp="", mitre=("T1078 Valid Accounts",),
         why="The site's owner logged in. Logged so every admin session is visible."),
    dict(id="AUTH-004", name="sudo refused", severity="high", pattern=r"NOT in sudoers|incorrect password attempts|authentication failure.*sudo",
         owasp="", mitre=("T1548.003 Sudo and Sudo Caching", "T1068 Exploitation for Privilege Escalation"),
         why="An account tried to become root and was refused."),
    # After AUTH-004 on purpose: a refused sudo line also contains COMMAND=, and the refusal is what matters.
    dict(id="AUTH-003", name="Privileged command (sudo)", severity="info", pattern=r"COMMAND=",
         owasp="", mitre=("T1548.003 Sudo and Sudo Caching",),
         why="An admin ran a command as root (deploys and maintenance). The command itself isn't shown."),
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
    dict(id="NET-006", name="Cloud firewall dropped a connection", severity="low", pattern=r"gcp-firewall DENIED",
         owasp="", mitre=("T1046 Network Service Discovery",),
         why="Someone went straight for the server's own address instead of the website, and Google's network firewall "
             "dropped it before it reached the server. Only Cloudflare (web) and Google's admin tunnel (SSH) get through."),
    dict(id="NET-007", name="Port scan at the cloud firewall", severity="medium", pattern=r"gcp-firewall PORTSCAN",
         owasp="", mitre=("T1046 Network Service Discovery", "T1595.001 Scanning IP Blocks"),
         why="One address tried many different ports on the server's own address within minutes: a port scan. Every one "
             "was dropped at Google's network firewall."),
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
    dict(id="SYS-004", name="Security updates applied", severity="info", pattern=r"unattended-upgrade|Packages that will be upgraded|Finished apt-daily-upgrade|apt-daily-upgrade\.service: Deactivated",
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


# ================================================================ Library v2 (Dec 5, 2026): more coverage
# ---------------------------------------------------------------- AI infrastructure: attackers hunting for exposed AI
# The SOC-for-AI catalog: requests that look for AI systems to steal, abuse or run up a bill on. Matched against every
# web request like the WEB catalog, but these land in the AI layer.
AI_INFRA = _sigs(
    dict(id="AIX-001", name="Exposed LLM API hunting (OpenAI-compatible)", severity="high",
         pattern=r"^/(v1/)?(chat/completions|completions|embeddings|responses|assistants|threads)\b|^/v1/models\b|^/openai/",
         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0040 AI Model Inference API Access", "AML.T0034 Cost Harvesting"),
         why="Looking for an unprotected OpenAI-style API to use for free on someone else's bill."),
    dict(id="AIX-002", name="Ollama API probe", severity="high",
         pattern=r"^/api/(tags|generate|pull|push|show|ps|embeddings|embed|create|copy|delete|version)\b",
         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0040 AI Model Inference API Access", "AML.T0006 Active Scanning"),
         why="Scanning for self-hosted Ollama model servers, which often run with no login at all."),
    dict(id="AIX-003", name="MCP server probe", severity="high",
         pattern=r"^/(mcp|sse|messages)(/|$|\?)|/\.well-known/mcp|/mcp\.json|/mcp/(tools|resources)",
         owasp="LLM03:2026 Excessive Agency", mitre=("AML.T0084 Discover AI Agent Configuration",),
         why="Looking for a Model Context Protocol server: the doorway through which AI agents reach tools and data."),
    dict(id="AIX-004", name="Ray cluster exploit probe (ShadowRay, CVE-2023-48022)", severity="critical",
         pattern=r"^/api/(jobs|cluster_status|actors|snapshot|serve/applications)\b|^/nodes\?view=",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0049 Exploit Public-Facing Application", "T1190 Exploit Public-Facing Application"),
         why="Ray's jobs API runs code with no login by default; attackers used it to take over AI training clusters."),
    dict(id="AIX-005", name="MLflow probe (CVE-2023-1177 path traversal)", severity="high",
         pattern=r"/(ajax-)?api/2\.0/mlflow/|/mlflow/",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0007 Discover AI Artifacts", "AML.T0035 AI Artifact Collection"),
         why="Hunting for MLflow model registries to read models, experiments and the files around them."),
    dict(id="AIX-006", name="Gradio / AI demo app probe", severity="medium",
         pattern=r"^/(run/predict|gradio_api/|queue/join|api/predict)\b",
         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0040 AI Model Inference API Access",),
         why="Looking for Gradio-style AI demo apps to call directly, skipping the page in front of them."),
    dict(id="AIX-007", name="Jupyter notebook probe", severity="high",
         pattern=r"^/(api/kernels|api/sessions|api/contents|tree\?|lab(/|$)|notebooks/|hub/login)",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0050 Command and Scripting Interpreter", "T1059 Command and Scripting Interpreter"),
         why="An open Jupyter server is a remote shell with the data scientist's keys and data attached."),
    dict(id="AIX-008", name="Langflow code-execution probe (CVE-2025-3248)", severity="critical",
         pattern=r"/api/v1/validate/code",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0049 Exploit Public-Facing Application", "T1190 Exploit Public-Facing Application"),
         why="Langflow's code-validation endpoint ran attacker code without a login in vulnerable versions."),
    dict(id="AIX-009", name="Model server probe (TorchServe / Triton / KServe)", severity="high",
         pattern=r"^/(v2/models|v2/repository|v2/health|predictions/|v1/models/[^/]+:predict|management/models)",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0007 Discover AI Artifacts", "AML.T0040 AI Model Inference API Access"),
         why="Looking for model-serving APIs that list, load or run models (TorchServe's management API was exploited as ShellTorch)."),
    dict(id="AIX-010", name="AI key and agent-config hunting", severity="high",
         pattern=r"/\.huggingface/|/huggingface/token|/\.openai\b|openai_api_key|anthropic_api_key|/\.anthropic\b|/\.claude(/|\.json)|"
                 r"claude_desktop_config|/\.cursor/|/\.continue/|/\.codeium|/mcp_config|/\.config/gcloud|/\.env\.(local|production|dev)",
         owasp="LLM02:2026 Sensitive Information Disclosure", mitre=("AML.T0055 Unsecured Credentials", "AML.T0083 Credentials from AI Agent Configuration"),
         why="Hunting for AI API keys and AI agent config files that hold tokens for other services."),
    dict(id="AIX-011", name="LangServe / LangChain endpoint probe", severity="medium",
         pattern=r"/(invoke|batch|stream|stream_log|stream_events)$|/playground/",
         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0040 AI Model Inference API Access",),
         why="Looking for LangChain apps served with LangServe, which expose the chain as an API."),
    dict(id="AIX-012", name="Image-generation server probe (ComfyUI / Stable Diffusion)", severity="medium",
         pattern=r"^/(prompt|object_info|system_stats|queue|history)$|^/sdapi/v1/",
         owasp="LLM06:2026 Unbounded Consumption", mitre=("AML.T0040 AI Model Inference API Access", "AML.T0034 Cost Harvesting"),
         why="Hunting for open image-generation servers to borrow their GPUs."),
    dict(id="AIX-013", name="Vector database probe", severity="medium",
         pattern=r"^/(collections|api/v1/collections|api/v2/collections|v1/schema|v1/objects|v1/graphql|indexes|describe_index_stats)\b",
         owasp="LLM09:2026 Vector and Embedding Weaknesses", mitre=("AML.T0007 Discover AI Artifacts", "AML.T0035 AI Artifact Collection"),
         why="Looking for vector databases (Qdrant, Weaviate, Chroma...) that hold the documents an AI retrieves from."),
    dict(id="AIX-014", name="AI gateway / agent-builder probe", severity="high",
         pattern=r"/api/v1/(chatflows|prediction|workspaces|auths|configs)\b|/ollama/api|/litellm|/key/generate|/model/info|/api/v1/prompts|/webhook/[0-9a-f-]{20,}",
         owasp="LLM03:2026 Excessive Agency", mitre=("AML.T0040 AI Model Inference API Access", "AML.T0084 Discover AI Agent Configuration"),
         why="Probing AI gateways and agent builders (LiteLLM, Open WebUI, Flowise, n8n) that hold model keys and run workflows."),
    dict(id="AIX-015", name="Chatbot API guessing", severity="low",
         pattern=r"^/api/(assistant|bot|chatbot|ai|llm|gpt|copilot|agent|completion)s?(/|$)",
         owasp="", mitre=("AML.T0006 Active Scanning",),
         why="Guessing where a site's chatbot API lives so it can be called directly."),
    dict(id="AIX-016", name="Model file download attempt", severity="high",
         pattern=r"\.(gguf|safetensors|pt|pth|onnx|ckpt|pkl|h5|tflite|mlmodel)(\?|$)",
         owasp="LLM04:2026 Supply Chain", mitre=("AML.T0035 AI Artifact Collection",),
         why="Trying to download model weight files: stealing a model, or finding one to tamper with."),
    dict(id="AIX-017", name="Training data / RAG corpus hunting", severity="medium",
         pattern=r"/(datasets?|training[-_]?data|corpus|embeddings|vectorstore|faiss_index|chroma)(/|\.|$)|\.(jsonl|parquet)(\?|$)",
         owasp="LLM05:2026 Data and Model Poisoning", mitre=("AML.T0035 AI Artifact Collection",),
         why="Looking for training data or the document store behind an AI: to steal it, or to learn what to poison."),
)

WEB += _sigs(
    # ---- named exploits seen in the wild (CVE where it is certain)
    dict(id="WEB-101", name="Fortinet VPN exploit probe (CVE-2018-13379)", severity="critical", pattern=r"/remote/fgt_lang|/remote/logincheck|/remote/login\b",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1133 External Remote Services"),
         why="A path-traversal exploit that read Fortinet VPN session files, including passwords."),
    dict(id="WEB-102", name="Citrix ADC exploit probe (CVE-2019-19781)", severity="critical", pattern=r"/vpns?/\.\./|/vpns/cfg/|/vpn/index\.html|/logon/LogonPoint",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1133 External Remote Services"),
         why="Citrix's 'Shitrix' path traversal: code execution on the VPN appliance."),
    dict(id="WEB-103", name="Ivanti / Pulse Secure exploit probe (CVE-2019-11510, CVE-2023-46805, CVE-2024-21887)", severity="critical",
         pattern=r"/dana-na/|/dana-ws/|/api/v1/totp/user-backup-code|/api/v1/license/keys-status",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1133 External Remote Services"),
         why="Exploits against Ivanti Connect Secure / Pulse Secure VPNs: file reads and chained code execution."),
    dict(id="WEB-104", name="F5 BIG-IP exploit probe (CVE-2020-5902, CVE-2022-1388)", severity="critical", pattern=r"/tmui/|/mgmt/tm/util/bash|/mgmt/shared/authn",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="Exploits for F5 load balancers' management interfaces: remote code execution as root."),
    dict(id="WEB-105", name="Confluence exploit probe (CVE-2021-26084, CVE-2022-26134, CVE-2023-22515)", severity="critical",
         pattern=r"createpage-entervariables|/server-info\.action|/setup/setupadministrator|bootstrapstatusprovider|@java\.lang|java\.lang\.runtime|ognl",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application", "T1059 Command and Scripting Interpreter"),
         why="OGNL injection and setup-reset exploits against Atlassian Confluence."),
    dict(id="WEB-106", name="Exchange ProxyShell probe (CVE-2021-34473)", severity="critical", pattern=r"/autodiscover/autodiscover\.json.*@|/mapi/nspi|/owa/auth/|/ecp/",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="The ProxyShell chain against Microsoft Exchange: from an anonymous request to a web shell."),
    dict(id="WEB-107", name="PAN-OS GlobalProtect exploit probe (CVE-2024-3400)", severity="critical", pattern=r"/ssl-vpn/hipreport\.esp|/global-protect/",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1133 External Remote Services"),
         why="Command injection in Palo Alto firewalls' GlobalProtect VPN."),
    dict(id="WEB-108", name="MOVEit Transfer exploit probe (CVE-2023-34362)", severity="critical", pattern=r"/moveitisapi/|/human\.aspx|/guestaccess\.aspx",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="The SQL injection behind the 2023 MOVEit mass data theft."),
    dict(id="WEB-109", name="Shellshock (CVE-2014-6271)", severity="critical", pattern=r"\(\)\s*\{\s*:\s*;\s*\}",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1059.004 Unix Shell"),
         why="The 2014 Bash bug: a function definition in a header or URL that runs commands on CGI servers."),
    dict(id="WEB-110", name="Shellshock in the user agent (CVE-2014-6271)", severity="critical", on="ua", pattern=r"\(\)\s*\{\s*:\s*;\s*\}",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application", "T1059.004 Unix Shell"),
         why="The 2014 Bash bug, delivered in the User-Agent header."),
    dict(id="WEB-111", name="Drupalgeddon2 probe (CVE-2018-7600)", severity="critical", pattern=r"element_parents=|_triggering_element_name|#markup",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Remote code execution in Drupal's form API."),
    dict(id="WEB-112", name="ThinkPHP exploit probe (CVE-2018-20062)", severity="critical", pattern=r"invokefunction|\\think\\app|call_user_func_array",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Remote code execution in the ThinkPHP framework, still sprayed by botnets."),
    dict(id="WEB-113", name="GPON router exploit (CVE-2018-10561)", severity="high", pattern=r"/GponForm/|diag_Form\?images",
         owasp="A07:2021 Identification and Authentication Failures", mitre=("T1190 Exploit Public-Facing Application",),
         why="An authentication bypass in fiber routers, used to recruit them into botnets."),
    dict(id="WEB-114", name="Hikvision camera exploit (CVE-2021-36260)", severity="high", pattern=r"/SDK/webLanguage",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Command injection in Hikvision cameras, used to build botnets."),
    dict(id="WEB-115", name="Laravel Ignition exploit (CVE-2021-3129)", severity="critical", pattern=r"/_ignition/execute-solution",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1190 Exploit Public-Facing Application",),
         why="Remote code execution through Laravel's debug page when left on in production."),
    dict(id="WEB-116", name="vCenter exploit probe (CVE-2021-21972)", severity="critical", pattern=r"/ui/vropspluginui/|/ui/h5-vsan/",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1190 Exploit Public-Facing Application",),
         why="An unauthenticated file upload in VMware vCenter leading to code execution."),
    dict(id="WEB-117", name="Joomla information leak (CVE-2023-23752)", severity="high", pattern=r"/api/index\.php/v1/config/application",
         owasp="A01:2021 Broken Access Control", mitre=("T1552.001 Credentials In Files", "T1190 Exploit Public-Facing Application"),
         why="An access-control bug that hands out Joomla's database password."),
    dict(id="WEB-118", name="GeoServer exploit probe (CVE-2024-36401)", severity="critical", pattern=r"/geoserver/.*(valuereference|exec\(|runtime)",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Code injection through GeoServer's map query parameters."),
    dict(id="WEB-119", name="Spring Cloud exploit probe", severity="critical", pattern=r"/functionRouter|/actuator/gateway/routes",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Expression-injection exploits against Spring Cloud Function and Gateway."),
    # ---- technique families
    dict(id="WEB-120", name="Cloud metadata SSRF", severity="critical",
         pattern=r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254|/latest/meta-data|/computemetadata/",
         owasp="A10:2021 Server-Side Request Forgery", mitre=("T1552.005 Cloud Instance Metadata API",),
         why="Trying to make the server fetch its own cloud metadata, where cloud credentials live."),
    dict(id="WEB-121", name="Server-side request forgery (internal address)", severity="high",
         pattern=r"(url|uri|dest|redirect|next|target|path|file|feed|host|site|proxy|fetch|load)=(https?|gopher|dict|file|ftp)://(127\.|localhost|0\.0\.0\.0|\[::1?\]|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)",
         owasp="A10:2021 Server-Side Request Forgery", mitre=("T1190 Exploit Public-Facing Application",),
         why="Asking the server to fetch an internal address, to reach systems that aren't on the internet."),
    dict(id="WEB-122", name="Template injection probe", severity="high", pattern=r"\{\{.{0,40}\}\}|\$\{\{|<%=|\{%.{0,40}%\}|#\{.{0,40}\}",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Template code like {{7*7}}: if the page shows 49, the server runs whatever comes next."),
    dict(id="WEB-123", name="XML external entity (XXE)", severity="high", pattern=r"<!entity|<!doctype[^>]*system|xmlns:xi=",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1190 Exploit Public-Facing Application", "T1005 Data from Local System"),
         why="An XML trick that makes a parser read server files or fetch internal URLs."),
    dict(id="WEB-124", name="NoSQL injection", severity="medium", pattern=r"\[\$(ne|gt|lt|gte|lte|regex|where|exists|in|nin)\]|\$where|\{\s*\"\$(ne|gt|regex)\"",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="MongoDB-style operators in parameters, hoping to bypass a login or dump records."),
    dict(id="WEB-125", name="LDAP injection", severity="medium", pattern=r"\*\)\(|\)\(\||\(\|\(|objectclass=\*",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Directory-query syntax in parameters, aimed at login forms backed by LDAP."),
    dict(id="WEB-126", name="CRLF injection / response splitting", severity="medium", pattern=r"[\r\n]\s*(set-cookie|location|content-type|x-)",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="Line breaks smuggled into a request to forge headers in the response."),
    dict(id="WEB-127", name="Prototype pollution", severity="medium", pattern=r"__proto__|constructor\[prototype\]|constructor\.prototype",
         owasp="A03:2021 Injection", mitre=("T1190 Exploit Public-Facing Application",),
         why="A JavaScript trick that changes how every object in an app behaves."),
    dict(id="WEB-128", name="Open redirect probe", severity="low",
         pattern=r"(redirect|return|returnurl|return_to|next|url|goto|dest|continue)=(https?:)?//(?!(www\.|staging\.)?tuckerpaymentprocessing\.com)",
         owasp="A01:2021 Broken Access Control", mitre=("T1189 Drive-by Compromise",),
         why="Testing whether the site will bounce visitors to another site: handy for phishing links that look legitimate."),
    dict(id="WEB-129", name="Path-parameter / encoding trick", severity="high", pattern=r"\.\.;/|;/\.\.|%c0%ae|%c0%af|%e0%80%ae|\x00",
         owasp="A01:2021 Broken Access Control", mitre=("T1083 File and Directory Discovery",),
         why="Unusual encodings and Tomcat-style ';' tricks used to sneak past path checks."),
    dict(id="WEB-130", name="Reverse shell attempt", severity="critical", pattern=r"/dev/tcp/\S*|\bn(c|cat)\s+(-e|-c)\s*\S*|bash\s+-i\b.*|sh\s+-i\b.*|socket\.socket|mkfifo\s*\S*|0<&\d+",
         owasp="A03:2021 Injection", mitre=("T1059.004 Unix Shell",),
         why="A one-liner that would connect the server back to the attacker's machine for remote control."),
    dict(id="WEB-131", name="Malware dropper / botnet loader", severity="critical",
         pattern=r"(wget|curl)(\s|\+|%20)+https?://|chmod(\s|\+)+(\+x|777)|/tmp/[\w.]+|busybox|\bmozi\b|\bmirai\b|\.(sh|arm7?|mips|x86)(\?|$)",
         owasp="A03:2021 Injection", mitre=("T1105 Ingress Tool Transfer", "T1496 Resource Hijacking"),
         why="A command to download and run malware: usually a botnet or crypto miner looking for a new home."),
    dict(id="WEB-132", name="Docker API probe", severity="high", pattern=r"^/(v1\.\d+/)?(containers/json|images/json|containers/create|_ping|info|exec/)",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1613 Container and Resource Discovery", "T1611 Escape to Host"),
         why="An open Docker API lets anyone start containers on the host: instant root."),
    dict(id="WEB-133", name="Kubernetes / kubelet / etcd probe", severity="high",
         pattern=r"^/api/v1/(namespaces|pods|secrets|nodes)|^/apis/|^/(pods|runningpods|exec/|containerlogs)|^/v2/keys|^/v3/kv",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1613 Container and Resource Discovery", "T1552.001 Credentials In Files"),
         why="Looking for an exposed Kubernetes API, kubelet or etcd: the keys to a whole cluster."),
    dict(id="WEB-134", name="Spring actuator / heap dump leak", severity="high", pattern=r"/actuator/(env|heapdump|configprops|threaddump|mappings|beans|jolokia)|/heapdump\b",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.001 Credentials In Files",),
         why="Debug endpoints that dump environment variables and memory, passwords included."),
    dict(id="WEB-135", name="Debug and source exposure", severity="medium",
         pattern=r"\.js\.map(\?|$)|/\.vscode/|/\.idea/|/__debug__|/trace\.axd|/elmah\.axd|phpinfo|/debug/(pprof|vars|default)|/\.well-known/security\.txt\.bak",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1592.002 Gather Victim Host Information: Software",),
         why="Looking for debug pages and source files that reveal how the site is built."),
    dict(id="WEB-136", name="GraphQL discovery", severity="low", pattern=r"/graphql|/graphiql|/altair|__schema|introspectionquery",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1592.002 Gather Victim Host Information: Software",),
         why="Looking for a GraphQL API and asking it to describe itself."),
    dict(id="WEB-137", name="API documentation discovery", severity="low", pattern=r"/swagger|/openapi\.(json|ya?ml)|/api-docs|/v[23]/api-docs|/redoc\b|/docs/?$",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1592.002 Gather Victim Host Information: Software",),
         why="Looking for API docs that list every endpoint, which turns guessing into a map."),
    dict(id="WEB-138", name="ASP.NET / IIS probe", severity="low", pattern=r"\.aspx?(\?|$)|/aspnet_client|/_vti_bin|/web\.config|\.axd(\?|$)",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1595.002 Vulnerability Scanning",),
         why="Windows web server paths. This site runs Linux, so these are blind scans."),
    dict(id="WEB-139", name="Monitoring / metrics exposure", severity="medium", pattern=r"^/(metrics|prometheus|grafana|kibana|_cat/|_cluster/|_nodes|solr/admin|nagios|zabbix)",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1592.002 Gather Victim Host Information: Software",),
         why="Looking for monitoring dashboards and search clusters left open to the internet."),
    dict(id="WEB-140", name="Mail / remote-access login hunting", severity="medium", pattern=r"/(owa|ecp|rdweb|remote|citrix|webmail|roundcube|zimbra|sslvpn|vpn)(/|$)",
         owasp="A07:2021 Identification and Authentication Failures", mitre=("T1133 External Remote Services",),
         why="Looking for webmail and remote-access login pages to spray passwords at."),
    # ---- more scanner fingerprints
    dict(id="WEB-032", name="Internet-wide research scanner", severity="low", on="ua",
         pattern=r"censys|shodan|expanse|internet-measurement|binaryedge|onyphe|netcraft|leakix|stretchoid|criminalip|modat|recyber|odin\.io|internetcensus",
         owasp="", mitre=("T1595.001 Scanning IP Blocks",),
         why="A research or attack-surface company scanning the whole internet. Usually harmless, always noted."),
    dict(id="WEB-033", name="Headless browser automation", severity="low", on="ua", pattern=r"headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver",
         owasp="", mitre=("T1595 Active Scanning",),
         why="A scripted browser. Testing tools use these; so do scrapers and credential-stuffing kits."),
)

WEB += _sigs(
    dict(id="WEB-141", name="CI/CD and container config hunting", severity="high",
         pattern=r"/\.gitlab-ci\.yml|/\.github/workflows|/\.circleci/|/jenkinsfile|/docker-compose\.ya?ml|/dockerfile\b|/\.travis\.yml|/\.drone\.yml|/bitbucket-pipelines",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.001 Credentials In Files", "T1213.003 Code Repositories"),
         why="Build and deploy files often hold secrets and show exactly how a site is put together."),
    dict(id="WEB-142", name="Dependency manifest recon", severity="low",
         pattern=r"/(package\.json|package-lock\.json|composer\.(json|lock)|requirements\.txt|gemfile(\.lock)?|yarn\.lock|go\.mod|pom\.xml|pipfile(\.lock)?|poetry\.lock)(\?|$)",
         owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1592.002 Gather Victim Host Information: Software",),
         why="A list of the libraries a site uses tells an attacker which known bugs to try."),
    dict(id="WEB-143", name="Cloud credential file hunting", severity="high",
         pattern=r"/\.azure/|/\.kube/config|/\.docker/config\.json|/\.boto\b|/\.s3cfg|service[-_]?account[^/]*\.json|/firebase[^/]*\.json|/\.netrc|/\.pgpass|/\.git-credentials",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.001 Credentials In Files",),
         why="Looking for files that hold cloud, container or database credentials."),
    dict(id="WEB-144", name="Private key hunting", severity="high",
         pattern=r"/id_(rsa|dsa|ecdsa|ed25519)(\.pub)?(\?|$)|/\.ssh/|\.(pem|key|ppk|p12|pfx|jks|keystore)(\?|$)",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.004 Private Keys",),
         why="Looking for SSH keys and TLS private keys left in the web folder."),
    dict(id="WEB-145", name="Log file hunting", severity="medium",
         pattern=r"/(logs?|storage/logs)/|/(error|access|debug|laravel|application|npm-debug)[._-]?log(\.txt)?(\?|$)|\.log(\?|$)",
         owasp="A09:2021 Security Logging and Monitoring Failures", mitre=("T1005 Data from Local System",),
         why="Log files can leak sessions, emails, paths and errors that point at the next attack."),
    dict(id="WEB-146", name="Database admin tool hunting", severity="medium", pattern=r"/(adminer|pgadmin|myadmin|dbadmin|sqlbuddy|mysqladmin|phppgadmin|sql)(\.php)?(/|$|\?)",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1595.003 Wordlist Scanning",),
         why="Looking for a web page that manages the database directly."),
    dict(id="WEB-147", name="Web shell in an upload folder", severity="critical",
         pattern=r"/(uploads?|files|images|img|media|static|assets|tmp|cache)/[^?]*\.(php\d?|phtml|phar|jsp|jspx|aspx?|ashx|cgi)(\?|$)",
         owasp="A04:2021 Insecure Design", mitre=("T1505.003 Web Shell",),
         why="Calling a script inside an upload folder: checking whether a backdoor got uploaded there."),
    dict(id="WEB-148", name="System file read attempt", severity="high",
         pattern=r"/etc/(hosts|crontab|issue|group|hostname|os-release|ssh/)|/proc/(version|cmdline|environ|self/environ)|/var/log/|/root/",
         owasp="A01:2021 Broken Access Control", mitre=("T1083 File and Directory Discovery", "T1005 Data from Local System"),
         why="Asking for well-known Linux system files, to confirm a file-read bug works."),
    dict(id="WEB-149", name="Container API probe (kubelet / Docker port paths)", severity="high", pattern=r"^/(v1\.\d+/)?(services|tasks|swarm|secrets|configs)(/|$|\?)",
         owasp="A05:2021 Security Misconfiguration", mitre=("T1552.007 Container API", "T1613 Container and Resource Discovery"),
         why="Docker Swarm and container APIs can hand out secrets and run containers."),
)
WEB_LONG = dict(id="WEB-150", name="Overlong request (overflow probe)", severity="medium",
                owasp="A06:2021 Vulnerable and Outdated Components", mitre=("T1499.004 Application or System Exploitation",),
                why="An address thousands of characters long, testing for buffer overflows or crashing a parser.")

AUTH[:0] = _sigs(
    dict(id="AUTH-006", name="Root login attempt", severity="high",
         pattern=r"(Failed (password|publickey) for|Invalid user|authenticating user) root\b|ROOT LOGIN REFUSED",
         owasp="", mitre=("T1110.001 Password Guessing", "T1078 Valid Accounts"),
         why="Someone tried to log in straight to the root account. Root login over SSH is disabled here."),
    dict(id="AUTH-005", name="SSH scanner (no login attempt)", severity="low",
         pattern=r"Did not receive identification string|kex_exchange_identification|Bad protocol version|banner exchange|Unable to negotiate|invalid format|ssh_dispatch_run_fatal",
         owasp="", mitre=("T1046 Network Service Discovery",),
         why="A connection that knocked on SSH to see what's there, without trying to log in."),
)
AUTH += _sigs(
    dict(id="AUTH-007", name="Account created or changed", severity="high", pattern=r"new user:|new group:|useradd|usermod|groupadd|password changed for|chpasswd",
         owasp="", mitre=("T1136.001 Create Account: Local Account", "T1098 Account Manipulation"),
         why="A local account was created or changed. Expected during setup; otherwise a classic way to keep access."),
    dict(id="AUTH-008", name="su to another user failed", severity="medium", pattern=r"FAILED SU|pam_unix\(su(?:-l)?:auth\): authentication failure|\bsu: .*authentication failure",
         owasp="", mitre=("T1548 Abuse Elevation Control Mechanism",),
         why="Someone on the server tried to switch to another account and failed."),
)

NETWORK += _sigs(
    dict(id="NET-004", name="SYN flood", severity="high", pattern=r"possible SYN flooding",
         owasp="", mitre=("T1499.001 OS Exhaustion Flood",),
         why="The kernel saw a flood of half-open connections and switched on SYN cookies to cope."),
    dict(id="NET-005", name="Connection table full", severity="high", pattern=r"nf_conntrack: table full|dropping packet",
         owasp="", mitre=("T1498.001 Direct Network Flood",),
         why="So many connections that the firewall's tracking table filled up and packets were dropped."),
)

DATABASE[:0] = _sigs(
    dict(id="DB-009", name="Dangerous database function attempt", severity="critical",
         pattern=r"pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export|COPY .* PROGRAM|pg_execute_server_program|dblink",
         owasp="A03:2021 Injection", mitre=("T1059 Command and Scripting Interpreter", "T1005 Data from Local System"),
         why="Functions that read server files or run commands from inside PostgreSQL: the goal of a serious SQL injection."),
)
DATABASE += _sigs(
    dict(id="DB-006", name="Port scan hit the database", severity="low",
         pattern=r"invalid length of startup packet|unsupported frontend protocol|incomplete startup packet|received direct SSL connection request without ALPN",
         owasp="", mitre=("T1046 Network Service Discovery",),
         why="Something that isn't a database client touched the database port. PostgreSQL only listens inside the server."),
    dict(id="DB-007", name="Probe for a database that doesn't exist", severity="medium", pattern=r"database \"[^\"]*\" does not exist",
         owasp="", mitre=("T1046 Network Service Discovery",),
         why="A connection asked for a database by a guessed name."),
    dict(id="DB-008", name="Database out of memory", severity="high", pattern=r"out of memory|could not resize shared memory|could not fork",
         owasp="", mitre=("T1499 Endpoint Denial of Service",),
         why="The database ran out of memory: a heavy query, a flood or a leak."),
)

SYSTEM += _sigs(
    dict(id="SYS-007", name="Program crashed (segfault)", severity="high", pattern=r"segfault at|general protection fault|traps: .* trap",
         owasp="", mitre=("T1499.004 Application or System Exploitation", "T1203 Exploitation for Client Execution"),
         why="A program crashed on a bad memory access. Occasionally a bug; sometimes the visible edge of an exploit attempt."),
    dict(id="SYS-008", name="Kernel error", severity="high", pattern=r"\bBUG:|Oops:|kernel panic|Call Trace:",
         owasp="", mitre=("T1499.004 Application or System Exploitation",),
         why="The Linux kernel hit an internal error."),
    dict(id="SYS-009", name="Disk full", severity="high", pattern=r"No space left on device",
         owasp="", mitre=("T1499 Endpoint Denial of Service",),
         why="The disk filled up, which can stop logging and the database."),
    dict(id="SYS-010", name="AppArmor blocked an action", severity="high", pattern=r"apparmor=\"DENIED\"",
         owasp="", mitre=("T1068 Exploitation for Privilege Escalation",),
         why="The kernel's AppArmor sandbox stopped a program doing something outside its profile."),
    dict(id="SYS-011", name="New systemd service installed", severity="medium", pattern=r"Created symlink /etc/systemd/system/.*\.(service|timer)",
         owasp="", mitre=("T1543.002 Create or Modify System Process: Systemd Service",),
         why="A service was added to start at boot: normal during a deploy, and a common way for malware to stay."),
    dict(id="SYS-012", name="File integrity check passed", severity="info", pattern=r"^INTEGRITY OK:",
         owasp="", mitre=(),
         why="The server's own check found every site file and the app's code byte for byte identical to the deployed commit."),
    dict(id="SYS-013", name="File integrity mismatch", severity="critical", pattern=r"^INTEGRITY MISMATCH",
         owasp="A08:2021 Software and Data Integrity Failures", mitre=("T1565.001 Data Manipulation: Stored Data Manipulation",),
         why="A file on the server no longer matches the code published on GitHub, confirmed on two checks in a row: "
             "a defaced page, a planted script or a changed app file. Alert-only for now."),
)


# ---------------------------------------------------------------- Logins: Cloudflare Access (Google sign-in) audit log
ACCESS = {
    "ok": dict(id="ACC-001", name="Cloudflare Access sign-in allowed", severity="info",
               owasp="", mitre=("T1078 Valid Accounts",),
               why="Someone signed in with Google and Cloudflare Access let them through to a protected page."),
    "denied": dict(id="ACC-002", name="Cloudflare Access sign-in denied", severity="high",
                   owasp="A07:2021 Identification and Authentication Failures", mitre=("T1078 Valid Accounts", "T1110 Brute Force"),
                   why="A sign-in to a protected page (the owner's console or staging) was refused by Cloudflare Access."),
}


# ---------------------------------------------------------------- Response actions: Albert proposes, a human decides
ADMIN_EVENTS = {
    "approved": dict(id="ADM-001", name="Owner approved Albert's block proposal", severity="medium",
                     why="A human reviewed the evidence and approved the block. Albert can only propose."),
    "denied": dict(id="ADM-002", name="Owner denied Albert's block proposal", severity="info",
                   why="A human reviewed the evidence and decided not to block."),
    "blocked": dict(id="ADM-003", name="Source blocked at Cloudflare (approved by the owner)", severity="high",
                    owasp="", mitre=("T1595 Active Scanning",),
                    why="Eradicate: the attacker's address is blocked at Cloudflare's edge for 7 days, so nothing from it "
                        "reaches the site."),
    "lifted": dict(id="ADM-004", name="Block lifted", severity="info",
                   why="Recover: the block ended (it expired, or the owner lifted it early) and the source is watched again."),
    "failed": dict(id="ADM-005", name="Block could not be applied", severity="medium",
                   why="The approved block failed at Cloudflare; the admin page shows why."),
}


UA_ATTACKS = {"WEB-110"}
# When several signatures match at the same severity, the more specific one wins: named exploits and v2 families
# come later in WEB than the broad first-generation patterns, so later = more specific.
SPECIFICITY = {s.id: i for i, s in enumerate(WEB)}                 # user-agent signatures that are attacks, not just a tool's name


CATALOGS = {"web": WEB, "web_error": WEB_ERROR, "auth": AUTH, "network": NETWORK, "database": DATABASE,
            "system": SYSTEM, "ai_techniques": AI_TECHNIQUES, "ai_infra": AI_INFRA}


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
           "ai_infra": [entry(s) for s in AI_INFRA],
           "app": [entry(v) for k, v in APP_EVENTS.items() if not k.startswith("admin_")],
           "web": [entry(s) for s in WEB] + [entry(WEB_METHOD), entry(WEB_LONG)] + [entry(v) for v in WEB_BEHAVIOR.values()],
           "web_error": [entry(s) for s in WEB_ERROR],
           "auth": [entry(s) for s in AUTH], "network": [entry(s) for s in NETWORK],
           "database": [entry(s) for s in DATABASE], "system": [entry(s) for s in SYSTEM],
           "dns": [entry(v) for v in DNS.values()],
           "response": [entry(v) for v in ADMIN_EVENTS.values()],
           "logins": [entry(v) for v in ACCESS.values()] + [entry(APP_EVENTS["admin_ok"]), entry(APP_EVENTS["admin_refused"])],
           "edge": list({e["id"]: entry(e) for e in list(EDGE.values()) + [EDGE_OTHER]}.values())}
    return out
