# deploy/ - how the server is set up and updated

Everything that configures the live server is in this folder, so the whole setup can be read and repeated.
Secrets are never here: they live only on the server in `/etc/tucker/tucker.env` (root-only, mode 600).

## Updating the live site (every change)

    sudo git -C /opt/tucker pull -q && sudo bash /opt/tucker/deploy/update.sh

`update.sh` installs pinned Python packages, copies the website, installs the Apache and log settings, reloads
Apache only if its config test passes, refreshes the nightly timers and restarts the app. Safe to run any time.

## What each file is

| File | What it does | Installed |
|---|---|---|
| `update.sh` | One-step update from GitHub (above) | run on every deploy |
| `apache-hardening.conf` | Security headers (CSP, HSTS, framing, referrer, permissions), blocks hidden and backup files, cache rules | by `update.sh` |
| `apache-cloudflare.conf` | Trusts the visitor's real IP only from Cloudflare's ranges; adds Cloudflare's location to the access log | by `update.sh` |
| `tucker-api.conf` | Apache sends `/api/` to the app on 127.0.0.1:8000, with a small request-size limit | once, at setup |
| `tucker.service` | Runs the app as an unprivileged user, listening on 127.0.0.1 only, with systemd sandboxing | once, at setup |
| `tucker-reset.service` / `.timer` | Nightly reset of the demo store at midnight Eastern (`db/nightly_reset.sql`) | by `update.sh` |
| `tucker-report.service` / `.timer` | The owner's daily security and activity email at 11:50 PM Eastern (`app/report.py`) | by `update.sh` |
| `logrotate-apache2` | Web server logs kept at most two days | by `update.sh` |
| `sshd-hardening.conf` | SSH offers only modern cryptography (no SHA-1 or 64-bit MACs, no 2048-bit DH fallback); keys only. Reloaded only if `sshd -t` passes | by `update.sh` |
| `ops-agent-config.yaml` | Google Cloud Ops Agent: ships ONLY the app's owner-alert lines to Cloud Logging | once, at setup |
| `alert-policy.json` | Cloud Monitoring policy that emails the owner when an alert line arrives | once, at setup |
| `postgres-store-login.md` | How the app's two database logins work with no passwords (peer authentication) | once, at setup |
| `dns.md` | Every DNS record (Cloudflare), the email lockdown and the Cloudflare settings that matter | reference |
| `gcp-firewall.md` | The Google Cloud firewall: web traffic only from Cloudflare, admin only through Identity-Aware Proxy, no ping | once, at setup |
| `auto-maintenance.sh` | Automatic security updates, reboot-if-needed at 4:30 AM, services on boot, log and disk caps | once, at setup |
| `status.sh` | One-screen health check of every service, updates, disk, certificate and the site | any time |
| `build_policy_pages.py` | Builds the AI Policies pages from `policies/*.md` (a test keeps them in sync) | after editing a policy |
| `build_scan_reports.py` | Builds the security scan PDFs from `docs/scans/<date>/results.json` | after a new scan |
| `staging.md` | The staging environment: what's separate, the Google login in front, how to build and update it | reference |
| `staging-setup.sh` | Builds the staging server from this repository on a fresh VM | once, on staging |
| `apache-staging.conf` / `staging-robots.txt` | Staging-only Apache site: STAGING banner, search engines kept out | staging only |
| `tucker-soc.service` | The SOC for AI collector (`app/soc/collect.py`): its own user and database login, sandboxed, CPU and memory capped (a larger cap on 4 GB servers, set by `update.sh`) | by `update.sh` |
| `integrity-check.py` + `tucker-integrity.service` / `.timer` | On-server tamper check every 5 minutes (alert-only): web root and app code vs the deployed commit; results to the SOC | by `update.sh` |
| `soc-status.sh` | One-screen health check of the SOC: services, memory, every log source, the feed | any time |
| `soc-watch.sh` | Logs load, memory and the collector's use every 15 seconds during load tests | load tests |
| `soc-bench.py` | How fast the collector reads scanner traffic (synthetic lines, nothing written) | any time |
| `soc-cf-check.py` | What the SOC's Cloudflare API token can read (never prints the token) | at setup |
| `set-soc-admin.sh` | Points the SOC approvals page at the Cloudflare Access application (owner email, team, AUD tag, account) | once, at setup |
| `build_soc_world.py` | Builds the SOC page's world map from Natural Earth data (output committed) | rarely |

## SOC for AI: one-time setup outside the repo

Things the SOC depends on that live in Google Cloud or Cloudflare, not in these files:

- **Google Cloud firewall drops:** a logged catch-all deny rule (`deny-all-ingress-logged`, priority 65535, logging on,
  metadata excluded; see `gcp-firewall.md`). The collector reads those drops from Cloud Logging, so the production VM's
  service account has the Logs Viewer role and the VM has the `logging.read` scope (plus `logging.write`). Staging has
  no service account by design, so it shows that source as not connected.
- **Cloudflare API token** (read-only) in `/etc/tucker/tucker.env` as
  `CF_API_TOKEN` and `CF_ZONE_ID`, for edge security events, DNS analytics and Access sign-ins. Check with `soc-cf-check.py`.
- **Cloudflare transform rule** "Pass visitor network number (X-Visitor-ASN) to origin": on all requests, set the
  request header `X-Visitor-ASN` to `to_string(ip.src.asnum)`. Apache logs it for the network chips (cloud, Tor, ISP).
  Cloudflare won't let rules set `cf-` headers.
- **Cloudflare Access** application in front of `soc-admin.html` and `/api/soc/admin/` (Google sign-in, owner only);
  the app also verifies Access's signed token (`set-soc-admin.sh`). `SOC_ADMIN_EMAILS` names the owner, which is also
  how the collector recognizes his sign-ins and keeps his network off the public page.
- **AI GRC Platform admin:** add `grc-admin.html` and `/api/grc/admin/` to the same Cloudflare Access application as the
  SOC approvals page. The app checks Access's signed token with the same settings (`set-soc-admin.sh`), so nothing else
  changes on the server. `GRC_ASSESSOR_NAME` in `tucker.env` sets the assessor's name on sign-offs (default: Michael
  Cunningham). `update.sh` applies `db/grc.sql` (schema `grc`; the app's login can add to the audit trail but never
  change it) and seeds the six audits on first start.
- **CSP nonce secret:** `update.sh` creates `/etc/apache2/conf-available/tucker-csp-salt.conf` once (root-only, never
  in the repo). The nonce lets Cloudflare's bot-detection script run under the site's Content Security Policy.
- Collector settings (all optional, in `tucker.env`): `SOC_DELAY_SECONDS` (production: 0, real time), `SOC_NEVER_BLOCK`,
  `SOC_PRIVATE_USERS`, `SOC_ALBERT`, `SOC_ALBERT_PER_HOUR` / `_PER_DAY`, `SOC_MANUAL_MIN_EVENT` / `_INCIDENT`.
- Staging's IP is reserved (`tucker-staging-ip`, 35.231.14.47) so a restart can't change it; production's is `tucker-ip`.
