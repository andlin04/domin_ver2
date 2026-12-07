# Changes

All notable changes, newest first, one dated entry per change with a Rollback line. `deploy/install.sh` applies an
update in place; the database, `/etc/domin.env` and certificates stay.

## 2026-12-07: Dependency updates

- `deploy/requirements.txt`: cryptography 50.0.2 -> 51.0.1, fastapi 0.162.7 -> 0.165.2, uvicorn 0.54.0 -> 0.55.0,
  httpx 0.28.1 -> 0.29.0, pydantic 2.14.3 -> 2.14.4, pydantic_core 2.50.4 -> 2.50.5, certifi 2026.10.23 ->
  2026.11.20, idna 3.20 -> 3.21, fonttools 4.68.0 -> 4.69.1, opentelemetry-api 1.45.2 -> 1.46.1, annotated-doc 0.0.6
  -> 0.0.7. Same package set; hashes regenerated from PyPI. pip-audit: no known vulnerabilities before or after.
- Rollback: `git revert` this commit, then `deploy/install.sh` again.

## 2026-11-18: WHOIS route

- Settings > Routes > Shared settings: "WHOIS route" for the domain info card's WHOIS look-ups (port 43): Direct
  (default) or any enabled route (Tor, Mullvad, a SOCKS5 or HTTP CONNECT proxy). Through a route the proxy resolves
  the WHOIS server's name. A disabled, deleted or unresolvable route shows "WHOIS route <name> not available" on the
  card, never a direct look-up. RDAP and security.txt stay on the inventory route. Change: WHOIS used to follow the
  inventory route; it is now Direct until a WHOIS route is picked.
- Rollback: `git revert` this commit.

## 2026-11-17: Domain info card: WHOIS fallback and split domains

- TLDs the IANA RDAP bootstrap doesn't list (.se, .nu, ...): registration data from WHOIS (port 43) at the TLD's
  IANA-listed server, over the inventory route (its HTTP CONNECT or SOCKS5 hop, else the environment's HTTPS proxy,
  else direct; public addresses only). 10 s and 64 KB per query; registration stage within 20 s, the whole card
  within 30 s. Registrar, created, expires, modified, status, name servers, DNSSEC, holder (redacted hidden). A
  blocked port 43 shows "registration data unavailable (no RDAP; WHOIS blocked)". The card adds Modified and Source
  (RDAP or WHOIS and the server).
- Internal zones get the public registration look-up too (special-use names such as home.arpa, .local, .internal
  excepted): a zone that is also registered publicly shows "Split domain: also registered publicly" with its
  registration and owner. security.txt is not fetched for internal zones ("not checked (internal zone)"). Stored as
  `domaininfo:<domain>#internal`.
- Rollback: `git revert` this commit.

## 2026-11-17: Update check

- Daily (worker), `python -m domin check-update` or Settings > Update check > "Check for updates": asks GitHub's
  latest-release API whether a newer domin release exists; downloads nothing. Admins and maintainers get a one-line
  banner (version, release notes link, upgrade command; security pill; major-upgrade note). Settings shows the
  installed version, "Running latest" / "Could not check for updates", the last check and an on/off switch
  (default from `DOMIN_UPDATE_CHECK`, on).
- The version lives in `domin/__init__.py` (`__version__`); `pyproject.toml` and `deploy/package.sh` read it.
- Rollback: `git revert` this commit.

## 2026-11-17: Domain info card on Posture · Analysis

- With one domain in the filter (picked, or the Filter box names exactly one), the Analysis tab shows a card above
  the domain and host tables: registration (registrar, created, expires with a warning under 30 days, status, name
  servers, DNSSEC), hosts and open CVEs, the owner (registrant or "redacted", country, registrar abuse e-mail and
  phone) and the domain's security.txt (RFC 9116: Contact, Expires with an expired warning, Policy, Encryption,
  Acknowledgments, Preferred-Languages, Canonical, Hiring; PGP-signed yes/no, the signature is not verified).
- New endpoint `GET /admin/security/domain-card?domain=` (posture read right, as the Analysis page). RDAP and
  security.txt go out on the inventory route through the inventory client (public addresses only, https only, its
  redirect limit); security.txt: `/.well-known/` then the top level, 10 s, 64 KB, text/plain only. One result per
  domain is kept in the kv table (`domaininfo:<domain>`) for 24 hours; Refresh fetches again (at most once a
  minute). Internal zones get no look-ups. Third-party text is escaped; only http(s) URLs are links.
- `tools.rdap` also returns each entity's org, country, e-mail, phone, the registrar's abuse contact and the RFC 9537
  redaction list.
- Rollback: `git revert` this commit (the stored `domaininfo:*` kv rows are unused afterwards).

## 2026-11-14: update.sh restarts the services after a dependency change

- `deploy/update.sh`: a changed `deploy/requirements.txt` restarts the web app and the worker, so they load the new
  versions (before, both kept running on the old ones until the next code change).
- Rollback: `git revert` this commit.

## 2026-11-14: Dependency updates (dnspython security fix)

- `deploy/requirements.txt`: dnspython 2.9.1 -> 2.9.2 (high-severity advisory, GitHub Dependabot alert 1), fastapi
  0.162.0 -> 0.162.7, pydantic 2.14.2 -> 2.14.3, pydantic_core 2.50.2 -> 2.50.4, anyio 4.15.1 -> 4.16.0, click
  8.5.0 -> 8.5.1, annotated-doc 0.0.5 -> 0.0.6, typing-inspection 0.4.4 -> 0.4.5. Hashes regenerated from PyPI;
  pip-audit: no known vulnerabilities.
- Rollback: `git revert` this commit, then `deploy/install.sh` again.

## 2026-11-13: Posture report charts: labels inside the frame

- PDF charts: the first and last day of a trend line sit flush with the plot (the last was cut), and the fix chart
  leaves room above the tallest bar for its label (it overlapped the legend).
- Rollback: `git revert` this commit.

## 2026-11-13: Posture report per host, with charts

- The posture report (PDF and Markdown) has a section per host name instead of the per-address technical findings:
  facts (rating, addresses, open ports, CVEs by severity, fixable, last scan, scan profile, tags), status notes
  (never scanned, failed, potentially blocked, stale), services, vulnerabilities (score, exploit data when on, fixed
  in, product and port), references per CVE and what to do on that host. A host without CVEs gets a short section.
  Sections follow the host table's order; the host table links to them; PDF bookmarks per section and host.
- New Statistics section with the posture page's charts for the report's hosts and CVE filter: CVEs over time per
  severity, fix available per severity, attack surface over time, exposed services (drawn in the PDF, tables in
  Markdown). `posture.trend()` takes the report's addresses and CVEs.
- A report on one host name (one ticked row, aliases included) is titled and named after it:
  `posture-report-<host>-<date>`; several host names of a domain: "<domain> (N hosts)".
- Rollback: `git revert` this commit.

## 2026-11-13: Screenshot gallery in the README

- README has a Screenshots section: a 2-column table of 33 views (inventory, posture, admin and settings, users,
  light theme, phone width); the second inline image moved into it. docs/FEATURES.md links to it instead of its own
  table.
- New shots in `docs/screenshots/`: csv-map, domain-viewers, posture-power, posture-discovery, posture-schedules,
  schedule-edit, discovery-profiles, settings-components, settings-logging, user-edit, posture-analysis-light,
  header-390. profiles-list removed (part of profiles). All shots regenerated from the current code.
- `scripts/screenshots.py` also shoots posture-analysis in the light theme.
- Rollback: `git revert` this commit.

## 2026-11-13: Screenshots and docs with exploit data

- `scripts/screenshots.py` seeds made-up exploit data for the demo CVEs (KEV with ransomware use, Exploit-DB,
  Metasploit, PoC repositories, EPSS) and every source's status, and adds the views `posture-cves` (Analysis, CVEs
  tab), `posture-cves-found` (Overview, CVEs found) and `lookup-exploits` (CVE look-up, exploit data sources);
  `posture-cve` opens at the top of the page.
- `docs/screenshots/` regenerated (current header and backdrop) with the three new views; README and FEATURES
  mention exploit data in the posture summary and the reports.
- Rollback: `git revert` this commit.

## 2026-11-13: Posture report follows the page's CVE filters

- A report from a domain's host table holds only the CVEs the page's filters leave: the CVEs tab (Filter box, column
  boxes, exploit chips), the page search, and the host table's Severity column box (applied to each CVE's severity).
  The dialog says how many CVEs that is; the report's Scope says it was filtered. No CVE filter set: all CVEs, as
  before.
- An address shared with host names that were not ticked lists only the ticked names in the report.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-12: Exploit data in shared CVE database mode

- Every instance downloads and keeps its own exploit data, also when it reads a shared CVE database
  (`DOMIN_CVE_DB_MODE=shared`): no dependency on another instance. The daily refresh and `refresh-exploits` run in
  both modes.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-12: Exploit data in the posture reports

- The Markdown and PDF posture reports carry the exploit facts the posture pages show: the executive summary counts
  CVEs known exploited (CISA KEV), with public exploit code and with only PoC repositories; Top risks and the
  technical findings get an Exploit column (KEV with date added and ransomware use, exploit, PoC, EPSS %) and per
  CVE the reference links (CISA KEV, Exploit-DB, Metasploit, NVD exploit references, PoC repositories labeled
  unverified third-party code); Scope and method names the sources and their last update. Links only, from the
  local table (`exploits.annotate_report`); nothing is fetched when a report is made.
- Feature off (Settings · CVE look-up) or no exploit data for the report's CVEs: the report is as before.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-12: Exploit facts left-aligned in findings by address

- The exploit facts under a CVE in the findings by address were centered (small-print); now left-aligned like the
  CVE details. The exploit chips on the Analysis CVEs tab no longer start with a separator.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-12: Exploit data for posture CVEs

- Posture CVEs show whether they are exploited in the wild (KEV pill, CISA catalog: date added, ransomware use),
  have public exploit code (exploit pill: Exploit-DB, Metasploit, NVD references tagged Exploit) or only
  proof-of-concept repositories (PoC pill: PoC-in-GitHub, labeled unverified third-party code), and their FIRST EPSS
  score. Overview and Analysis CVE tables: Exploit and EPSS columns (sortable) and KEV / Exploit / PoC chips; CVE
  details and findings by address: the sources with links (new tab, `rel="noopener noreferrer"`).
- New `domin/exploits.py`, table `cve_exploits` (created by `db.init`); downloaded with the daily CVE refresh (own CVE
  database mode) and by `python -m domin refresh-exploits`; a failed source keeps its old rows (status in kv
  `exploits:status`). Settings · CVE look-up: last update and error per source, on/off for admins (kv
  `exploits:off`). NVD findings keep their Exploit-tagged references (`xrefs`; filled in by the next daily refresh).
- THIRD-PARTY-NOTICES.md lists the five sources with their terms.
- Rollback: `git revert` this commit and run update.sh; the `cve_exploits` table and the two kv keys stay unused
  (drop with `DROP TABLE cve_exploits` if wanted).

## 2026-11-11: Documentation for publishing, MIT license

- README shortened to an overview; the details moved to docs/: FEATURES.md, INSTALL.md, CONFIGURATION.md (every
  `DOMIN_*` key), OPERATIONS.md (CLI), ARCHITECTURE.md; the security model moved from SECURITY.md to docs/HARDENING.md,
  SECURITY.md is now the security policy.
- MIT license (LICENSE, pyproject `license`), THIRD-PARTY-NOTICES.md (vendored Chart.js and Natural Earth, external
  programs, data sources), CONTRIBUTING.md, issue and pull request templates; pyproject description, URLs and
  classifiers.
- The page footer credits DB-IP (CC BY 4.0, attribution required); the CVE look-up page carries the NVD notice.
  Vendored Chart.js 4.4.1 carries its upstream MIT banner again.
- Comments and texts that named other internal projects are neutral; the `--admin-ip` comments say what
  `DOMIN_ADMIN_IPS` does (an optional allowlist; empty = sign-in alone).
- `deploy/package.sh` also packs LICENSE, THIRD-PARTY-NOTICES.md and docs/*.md.
- Rollback: `git revert` this commit and run update.sh (footer and CVE look-up texts; the rest is documentation).

## 2026-11-12: Backdrop visible

- The network-graph backdrop was drawn at 3.5 % opacity, too faint to notice; now 10 % (`--backdrop-alpha`).
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Optional hidden sign-in link

- `DOMIN_HIDE_SIGNIN_LINK=1` in /etc/domin.env drops the "Sign in" link from the menu (public sites); /admin still
  works by URL for the admin networks.
- Rollback: remove the key and `systemctl restart domin`; code: `git revert` this commit and run update.sh.

## 2026-11-11: Backdrop on every page

- The faint network-graph backdrop now shows on public pages too, not only after sign-in.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Posture tick tables: filters drop hidden ticks

- Posture host and domain tables: a filter (Filter box, column boxes, chips, the page search) unticks the rows it
  hides, so the report (PDF/Markdown) and Scan now cover only the visible ticked rows. The header box ticks only
  visible rows and shows their state: ticked when all are, a dash when some are. Chip clicks now update the count.
- The report endpoint already used only the posted names; a test now pins that.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Deleting a user drops their sign-in places

- Deleting a user also deletes their sign-in history and waiting sign-ins, so a new user who gets the same id
  starts without the old user's places.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Screenshots: sessions and Logging views

- `scripts/screenshots.py` also shoots `sessions` (My account, Sessions card) and `settings-logging`.
- Rollback: `git revert` this commit (documentation tooling only).

## 2026-11-11: Recovery codes stored as salted scrypt hashes

- New 2FA enrolments store each recovery code as its own salted scrypt hash (the password hashing helper); a code
  is verified by trying each unused hash and removed when it matches. Existing unsalted SHA-256 entries still verify
  once each (no lock-out); re-enrolling 2FA replaces them.
- Rollback: `git revert` this commit and run update.sh. Users who enrolled after this change then cannot use their
  recovery codes (the old code only knows SHA-256): an admin resets their 2FA, or they re-enrol.

## 2026-11-11: Posture default profile: version intensity 7, timeout 900

- A fresh install seeds the `default` posture profile with `--version-intensity 7` (nmap's own default, better hit
  rate) and a 900 s host timeout; the new-profile form and the code fallbacks (posture, fingerprint) default to 7
  too. Existing databases keep their profiles as they are (no migration).
- Rollback: `git revert` this commit and run update.sh (profiles already created keep their values).

## 2026-11-11: Syslog forwarding (Settings > Logging)

- New `domin/syslog.py` and Settings > Logging (admin): server, port, UDP / TCP / TLS, facility, app-name, and
  "Send a test message". The options follow wg-admin's Logging (server, port 514, UDP or TCP) plus TLS.
- Sends RFC 5424 events: sign-ins, failures, sign-outs, sign-in protection hits, every audit entry (admin
  changes); structured data `[domin@32473 ...]` with user, address, country, rule.
- Non-blocking: a bounded queue and a background thread per process; a failed send is dropped and counted, the last
  error shows in Settings. Off by default (empty server).
- Rollback: `git revert` this commit and run update.sh. The kv keys `syslog` and `syslog:status` stay unused.

## 2026-11-11: Sign-in protection and session list

- **Sign-in protection** (`domin/guard.py`; Settings > General, "Sign-in protection"; each rule on by default):
  one session per user; new place (country not seen in N days, default 90; the /24 when the country is unknown):
  two-factor users give the code, others wait for an admin (Users: approve or deny; flagged on the user row);
  impossible travel (over 900 km/h between country centroids from `static/world.json`): refused, sessions ended,
  must-renew plus two-factor required. Exempt: `DOMIN_ADMIN_IPS` and trusted ranges. The last enabled admin only
  gets the two-factor step-up. Every hit is audited with user, address, country and rule.
- **Sessions:** My account lists them (created, address, country, browser) with Sign out and Sign out all others;
  admins see and end a user's sessions on the user's page.
- **My account** moved out of the Admin menu: the signed-in name in the header opens it (the menu hides when a
  user has no admin pages).
- **TOTP key backup:** README and SECURITY now say the key is backed up with the host's backup (VM image or
  full-host backup), not separately; a database-only backup cannot decrypt the 2FA secrets without it.
- Database: new columns `admin_sessions.created/ip/country/agent` and tables `signin_history`, `signin_pending`
  (added at start). Signed-in users' addresses are now stored (sessions; sign-ins for the new-place days).
- Rollback: `git revert` this commit and run update.sh. The new columns and tables stay unused; to drop the stored
  addresses: `DELETE FROM signin_history; DELETE FROM signin_pending;` in the database.

## 2026-11-11: Header: signed-in user and Log out

- Every page shows "signed in as <name> (role)" top right of the menu bar (links to My account) and a Log out icon
  button (POST with the CSRF token, the existing logout route). On phones the label shortens to the name and role.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Two-factor secrets encrypted at rest

- `users.totp_secret` and pending enrolments (kv `enrol:*`, secret plus recovery codes) are Fernet-encrypted with
  the key in `/etc/domin/totp.key` (root:domin 0640; `DOMIN_TOTP_KEY` overrides). Stored values start with `f1:`.
  A leaked database copy no longer disables 2FA.
- `install.sh` and `update.sh` create the key when missing, never overwrite it; `update.sh` restarts web and
  worker when it creates one. At start the app encrypts plaintext values (idempotent; without a key they stay and
  a warning is logged).
- Missing or wrong key: the app starts; TOTP codes are refused (logged; sign-in shows "2FA unavailable, contact an
  admin"); recovery codes, the admin 2FA reset, `user-2fa-reset` and `admin-password` work.
- New CLI `totp-rekey --new-key FILE [--old-key FILE]` (README: two-factor key).
- New dependency `cryptography` (with `cffi`, `pycparser`), pinned with hashes; `update.sh` installs it.
- **Back up `/etc/domin/totp.key` separately** from the database.
- Rollback: `git revert` this commit and run update.sh, then `user-2fa-reset <name>` for each user with 2FA (the
  old code cannot read `f1:` values, so it accepts no TOTP code; recovery codes still work). The key file can stay.

## 2026-11-11: Components page and Import targets: layout

- The notes on Settings > Components and Posture > Import targets are left-aligned body text (they were centered
  small print). `scripts/screenshots.py` adds the views `settings-components` and `posture-import`.
- Rollback: `git revert` this commit and run update.sh.

## 2026-11-11: Components: inventory and posture, installed and turned on separately

- **`install.sh --components inventory,posture`** (default both; kept as `DOMIN_COMPONENTS` in `/etc/domin.env`).
  - Posture brings nmap, tor, wireguard-tools, the Tor/Mullvad helper units and (`--raw`) the raw-socket drop-in.
  - `--raw` needs posture.
  - Re-running with an added component installs it in place.
  - Re-running without posture stops and removes its units, scripts and raw sockets, and prints what went. The
    data and packages stay.
  - `update.sh` keeps the posture helper files off an install without posture.
- **Settings > Components** (admin): one switch per installed component (kv `components`). A component that is not
  installed is greyed out and shows its install command. Off means:
  - its routes (pages and API) answer 404;
  - its nav entries, feature rights (user edit) and sign-in setting are hidden, and their stored values are kept
    on save;
  - the worker skips its jobs: DNS jobs with nmap discovery and schedule jobs count as posture, all others as
    inventory;
  - posture's schedules and the daily CVE refresh wait, and inventory's refreshes and retries are not queued;
  - data is kept.

  At least one component stays on; changes are audited (`components`).
- **Posture without inventory:**
  - `/` redirects to Posture, and the brand link goes there too;
  - no "View DNS records" or `/d/` links render;
  - nmap discovery works;
  - **Posture > Import targets** (admin) is the CSV import, with the same upload and mapping dialog. It returns
    to Posture, and its rows become posture targets. With inventory on it also stays in Settings.
- Rollback: `git revert` this commit and run update.sh (or install.sh). The kv `components` row and
  `DOMIN_COMPONENTS` are ignored by the old code. On an inventory-only install, re-run the old install.sh to put the
  posture helpers back.

## 2026-11-11: Admins set passwords directly; set-password links removed

- Users > Add a user takes Password and Confirm (both required); Generate fills both with 20 random characters
  (`crypto.getRandomValues`, `static/password.js`), Show/Hide and Copy help hand it over. A user's edit page has a
  Set password form (same fields) in place of the "Set-pw link" button; it ends that user's sessions. Server side:
  the fields must match and meet the policy (12+ characters, one helper `users.password_problem` for the web and
  the CLI), the scrypt hash is stored, the password is never logged, echoed or put in a URL, and a refused form
  comes back without it. Handing the password over is now the admin's job.
- First sign-ins: a password an admin set (columns `users.pw_set_by_admin`, `users.pw_grace_left`, added by
  `db.init`) may be kept for 3 sign-ins; each one (after the 2FA code) opens "Your password was set by an admin.
  Change it now?" with the change form (no current password within 15 minutes of the sign-in) and "Keep it (N of 3
  left)". The 4th sign-in locks the user's sessions to that page (others redirect there; API and posts: 403) until
  a new password is set. A self-change (that page or My account) clears it; an admin reset gives 3 again. Users
  list: "preset password, N grace sign-ins left" / "must renew". 2FA: a user who must enrol goes to My account first
  (which offers the change); a locked user renews first.
- Audit: `set password (admin)`, `password changed (self)` (no secret).
- Removed: `/admin/set-password` (404 now), the 24 h tokens and the admin's once-shown copy (kv `setpw:*`,
  `setpw-link:*`, deleted by `db.init`; there was no table), `setpw.html`, the `reset-password` user action.
  CLI `user-add` asks for the password (twice, or `--password-stdin`); `--own` for your own account, used by
  `install.sh --admin-user`, which now asks on the terminal. `user-passwd` sets it as an admin (3 sign-ins).
- Rollback: `git revert` this commit and run update.sh. The two new columns stay (unused by the old code); old
  set-password links are gone either way: give users a password with `user-passwd`.

## 2026-11-11: Domain viewers move to the admin side; "domain admin" is now "maintainer"

- The per-domain levels are Maintainer and Viewer: "domain admin" (formerly; it reads as Active Directory Domain
  Admins in a DNS context) is renamed everywhere users see it: pages, error messages, the users page's Changes
  detail (new entries: `example.com=maintainer`), CLI (`user-grant ... maintainer`, `user-list`), README, SECURITY,
  docs and the older entries below. Unchanged: the stored level `admin` in `grants.level` (the CLI still accepts
  `admin`), routes, the audit actions; no migration.
- The inventory domain page no longer shows the Viewers box. Viewer granting is now Admin > Domain viewers
  (`/admin/viewers`): a maintainer picks a domain it maintains, sees the grants on it, adds or removes a viewer;
  admins on every domain. Same rules as before (viewer only, existing enabled power users, 403 without maintainer
  rights, 404 outside the grants); the menu entry and page exist only for users with a maintainer grant (and
  admins). The add/remove forms return to this page.
- Users page: a "Roles and rights" panel (admin, power user, maintainer, viewer, feature rights, sign-in scope,
  2FA required) and a link to Domain viewers.
- Rollback: `git revert` this commit and run update.sh; no database change.

## 2026-11-11: update.sh survives replacing itself

- update.sh copies a new update.sh over itself in place; bash reads a script piece by piece, so the rest of that
  run came from the new file at an old offset (seen: a syntax error after the files were copied, no restart). The
  script body is now one `{ }` group that bash reads whole before running. An update from an older update.sh can
  still stop that way once: run it a second time, or restart `domin` and `domin-worker` by hand.
- Rollback: `git revert` this commit; no database change.

## 2026-11-11: DNS inventory and posture are separate areas

- Inventory pages (`/`, `/all`, `/d/...`, compare, `/tools`) show DNS-scan data only and link only to inventory
  pages. Removed from the domain page: the security posture summary and its progress bar, "Open in Posture", the
  Scheduled rescans card, the nmap discovery card and the "Scan with nmap" form. Tag suggestions there come from
  the host names only, no longer from posture services. The Viewers panel and host tags stay.
- Posture is reached through its top-bar entry (users with the Posture or Scans right). Posture · Scans with one
  domain picked now holds the nmap discovery card: "Scan with nmap" (profile picker) and the latest scan with the
  stage; the form returns there.
- Posture pages link to the inventory only through "View DNS records" (one domain picked) and a schedule's last
  job; the schedules table's domain links stay in Posture; the schedule page's domain crumb is plain text. The
  "Public footprint over time" chart (inventory data) is gone from Posture.
- Inventory API (`/api/scan`, `/api/jobs/...`, `/api/domains/.../history`, `/api/scans/...`) and the domain page's
  chart data no longer carry `discovery`, `discovery_params` or `schedule_id`.
- Rollback: `git revert` this commit and run update.sh; no database change.

## 2026-11-11: security audit fixes (sign-in, scan targets, deploy scripts)

- Two-factor sign-in: the `__Host-domin_2fa` cookie between the password and the code was set with Path=/admin;
  browsers drop a `__Host-` cookie whose Path is not `/`, so the code step always started over. Now Path=/ (set and
  delete); the session cookie already was.
- Scan targets: a fingerprint (run in the web process) and posture scans (queued, and again in the worker) refuse
  non-global addresses on a public install: loopback, RFC 1918, link-local, CGNAT, unique-local and other
  special-use ranges, for a host name every address it resolves to. On-prem (`DOMIN_INSTALL_MODE=internal`) keeps
  its `DOMIN_SCAN_NETS` and Settings · Internal networks; loopback never. New module `domin/netscope.py`.
- My account: turning two-factor off needs the current password or a code; a wrong current password (password
  change) or proof counts as a failed sign-in and the 15-minute lockout applies.
- Users: a new set-password link (invite, reset) is no longer put in the redirect URL (`?link=`); it is kept
  server-side for the admin's session and shown once on the next page (expires after 10 minutes unseen). The link
  the user receives is unchanged.
- `DOMIN_ALLOW_NO_LOGIN`: refused at start-up (logged; sign-in stays on) when `DOMIN_ADMIN_IPS` is empty, or on a
  public install when it lists a non-private network; a warning at every start while it is active; the stand-in
  session counts only for requests from `DOMIN_ADMIN_IPS`. A lab with the flag needs `DOMIN_ADMIN_IPS` set to its
  admins' LAN range in /etc/domin.env.
- update.sh: refuses archives with links, devices or entries outside `domin/` and `deploy/` (checked with
  `tar -tv` before extracting); checks `FILE.sha256` next to a file argument or `--sha256 HEX`; parses the proxy
  lines of /etc/domin.env as KEY=VALUE instead of `eval`; removes bytecode caches; `chown -R root:root` and
  `chmod -R go-w` on the app after every run (install.sh too).
- deploy/requirements.txt carries PyPI's SHA-256 hashes for the same pinned versions; install.sh and update.sh
  install with `--require-hashes`. `scripts/hash_requirements.py` regenerates them (`--check` compares).
- CLI commands run as `domin` with `PYTHONDONTWRITEBYTECODE=1` (install.sh, mullvad-tunnel.sh, README).
- Rollback: `git revert` this commit and deploy with update.sh (the reverted update.sh runs from the next update
  on). The kv keys `setpw-link:*` can be removed with `DELETE FROM kv WHERE key LIKE 'setpw-link:%'`. A lab that
  got `DOMIN_ADMIN_IPS` for this keeps it (harmless) or drops the line and restarts domin.

## 2026-11-11: CSV import of any CSV, with a column mapping

- Settings > CSV import accepts any CSV with the inventory's data, not only domin's export. The upload (streamed,
  200 MB cap, CSRF, temp file in /var/lib/domin as before) is inspected: delimiter (comma, semicolon or tab;
  csv.Sniffer with a fallback), encoding (UTF-8, UTF-8 with BOM, else Latin-1), header row and the first 10 rows.
- New step, Settings > CSV import > Map CSV columns: the file's columns with sample values and one select per domin
  field (domain, host, ip, asn, prefix, netname, descr, country, last_seen, first_seen, eu), pre-filled from the
  header names and aliases (hostname, fqdn, name → host; address, ip_address → ip; date, seen, timestamp →
  last_seen; ...). "First row is a header" checkbox. Required: a domain or a host column (a host-only row gets the
  longest inventory domain it is under, else its registrable part) and at least one data field; otherwise the
  dialog shows what is missing. Only mapped fields are stored. domin's own export is pre-mapped: press Import.
- The upload waits under a random token bound to the user and session; it is deleted on Cancel, on use after an
  hour, or by the worker's sweep after an hour (which also removes orphaned upload files).
- The import itself is unchanged: worker thread, progress in Settings, per-field checks, idempotency, scope skip,
  formula-escape strip. The audit entry and Settings now show the mapping, delimiter and encoding.
- CLI: `import-csv <file> [--map field=column ...] [--delimiter ,|;|tab]`; without --map the guessed mapping, with a
  clear error naming the file's columns when it lacks the required fields.
- nginx: no change (the mapping form is a small POST); a host whose nginx predates the CSV import entry needs the
  `location = /admin/settings/csv-import` block from install.sh.
- Rollback: `git revert` this commit and deploy with update.sh. Held uploads (kv keys `csv_import:upload:*`) are
  then never swept; remove them with `DELETE FROM kv WHERE key LIKE 'csv_import:upload:%'` and the files
  /var/lib/domin/csv-import-*.csv. Imported scans stay (source `import`).

## 2026-11-11: CSV import replaces the public database sync

- Settings > CSV import (admins only), in place of Settings > Public database: upload a CSV download of this or
  another domin (All records or a search; the export's columns, with or without first_seen/seen) of up to 200 MB.
  The upload is streamed to a temp file in /var/lib/domin and queued; the worker imports it on its own thread and
  the page shows the progress and the counts (rows, bad rows with their first line numbers, domains imported, already
  there, out of scope). One imported scan per domain, timed by the newest last_seen of its rows (the import time
  when the file has none), so the overview, history and charts treat it like a scan. A domain that already has a
  scan at that time is skipped: re-importing a file, or this instance's own export, adds nothing. Existing scans are
  never changed or deleted; out-of-scope domains are skipped. Each import goes to the audit log.
- CLI: `python -m domin import-csv <file>` (same code; replaces `import-public`).
- nginx: `location = /admin/settings/csv-import` allows a 201 MB body, streamed (proxy_request_buffering off); every
  other path keeps the 4 kB limit. Needs install.sh (update.sh does not touch nginx).
- Removed: the public database sync (deploy/public-sync.sh, domin-public-sync.path/.service, domin/publicsync.py,
  `--public-sync`, DOMIN_PUBLIC_SYNC). install.sh and update.sh disable and delete the units, /var/lib/domin-sync,
  the request/status files and the DOMIN_PUBLIC_SYNC line where they exist; update.sh deletes the dropped files.
- Tests use corp.example names instead of lab names.
- Rollback: `git revert` this commit and re-run install.sh; a host that should get the sync back needs
  `install.sh --public-sync` and a new copy delivered (the inbox was deleted). Imported scans stay (source
  `import`); remove them per domain with the domain page's Delete if unwanted.

## 2026-11-11: README screenshots in Graphite, neutral test data

- README screenshots regenerated (mock data, Graphite colours).
- Discovery tests use documentation-style private addresses (172.20.x.y) instead of 192.168.x.y.
- Old pytest result files (tests/failures/*.xml, with a workstation name) removed from the tree and ignored.
- Rollback: `git revert` this commit (images, one test file, .gitignore; nothing on the hosts).

## 2026-11-11: Two-factor QR code, styled not-found page, public sync only on request

- My account > Two-factor setup: the otpauth link is also shown as a QR code, inline SVG made on the server
  (new dependency `segno` 1.6.6, pure Python; pip-audit: no known vulnerabilities). Black on a white quiet zone, so
  it scans in both themes; only while an enrolment is pending, on a `no-store` page; no inline style or script.
- Unknown pages: a browser (HTML accepted, not /api/) gets the styled 404 page with a link to the overview instead
  of `{"detail":"Not Found"}`; /api/ and non-HTML requests keep the JSON. The admin area hidden from addresses
  outside DOMIN_ADMIN_IPS gives the same bytes as an unknown path for the same request (tested with sign-in on and
  off, HTML and JSON).
- install.sh: the public database sync (domin-public-sync.path) is installed only with the new `--public-sync`
  flag, kept in /etc/domin.env as DOMIN_PUBLIC_SYNC=1; a host that already has the unit keeps it. Without it
  Settings > Public database says "Not installed" and the Sync request is refused (409). The package and the
  repository hold no database (tested); a new install starts empty. `deploy/update.sh` installs segno, as it does
  for every change to deploy/requirements.txt, and leaves the sync unit alone.
- Rollback: `git revert` this commit and re-run install.sh (or update.sh); segno can stay installed. A host that
  should keep the sync after the revert keeps its unit (the old install.sh installs it unconditionally).

## 2026-11-11: Network-graph backdrop back, Graphite colours on browser-drawn controls

- Signed-in pages: the faint network-graph backdrop is back (as before the Graphite scheme: the text colour at 3.5 %,
  moving at 15 % of the scroll speed; still with reduced motion).
- Checkboxes, radio buttons and progress bars take the accent colour, focus rings and text selection too (they were
  the browser's blue). Sweep for purple/indigo/violet (hue 225-330) in styles, scripts, SVGs, templates and the
  screenshot script: none left.
- Feature rights matrix: the description column wraps instead of scrolling sideways.
- Rollback: `git revert` this commit and re-run install.sh (static files and one template).

## 2026-11-11: Table columns sized to their content

- Every table: short columns (counts, dates, flags, severity, buttons) take only the width they need (`fit` class);
  long text (descriptions, products, fixes, notes) wraps in the rest (`long` class). No fixed pixel widths.
- Shorter headers, the full wording as a tooltip: Open ports -> Ports, Fixable -> Fix, Addresses with high+ ->
  High+, Reverse names -> rDNS, Version intensity -> Intensity, Timeout (s) -> Timeout, Kind and settings -> Kind,
  Preferred -> Default, Last sign-in -> Last login, Address or network (CIDR) -> Network.
- Posture host table: automatic widths until a column is dragged (then fixed widths, kept per browser under a new
  key, so old saved widths no longer apply); host names no longer cut off; the skip reason sits under the date.
- Rollback: `git revert` this commit and re-run install.sh (templates and static files only).

## 2026-11-11: Feature rights per power user, viewers granted by maintainers

- Users, edit page, "Feature rights": none / read / read-write per feature for a power user: Inventory, Posture &
  CVEs, Scans & schedules, Tags, Scan profiles, Discovery profiles (docs/delegation.md, Feature rights). Operations,
  Settings/Routes and Users stay admin-only. Admins have every right. Audit: `rights`.
- Checked once, centrally (`access.ROUTES`, before the handler): no right = 404 as an unknown page, read only on a
  change = 403. Navigation, tabs, buttons and columns (Tags) hide what the user can't use. Combines with the domain
  grants: an action on a domain needs read-write on the feature and maintainer of the domain.
- Profile and discovery profile edits follow the rights instead of the admin role.
- A power user's start page is the first feature it may use (Posture, Scans, Inventory, My account).
- Domain page, "Viewers" panel (maintainers of that domain, and admins): give an enabled power user a viewer grant
  on exactly that domain, or take one back. No users made, no maintainer grants, admins and higher grants
  untouched (409). Audit: `grant-viewer`, `revoke-viewer`.
- Migration on start (once): new column `users.rights`; every existing user gets what power users could do before:
  inventory, posture, profiles, discovery read; scans & schedules, tags read-write. New users get the same.
- Rollback: `git revert` this commit and re-run install.sh; older code ignores `users.rights` (every power user gets
  the old abilities back, profile edits admin-only again). Viewer grants made by maintainers stay as normal grants;
  remove them on the Users page if unwanted (audit `grant-viewer` lists them).

## 2026-11-11: Sign-in per area, two-factor per user

- Settings, "Sign-in required for": Inventory and/or Posture (docs/delegation.md, Sign-in). Inventory ticked: a
  visitor without a session goes to the sign-in page and back to the page after it; API, CSV and drill data answer
  401; private API clients (`DOMIN_INTERNAL_IPS`) keep `/api/`. Posture always needs a user; unticked lets the lab
  stand-in (sign-in turned off, `DOMIN_ALLOW_NO_LOGIN`) in, as the old switch did. The admin area needs a session or
  that stand-in. Audit: `sign-in`.
- Users, edit page: "Require two-factor for this user", the reset button and a line on enrolling under My account.
  Users who must have two-factor (role or own tick) and have none are sent to My account after each sign-in (also
  for the role rule, which before only showed a note there). The 2FA column marks "required" users not enrolled.
- Sign-in page: keeps `?next=` (same-site paths only) through the password and code steps.
- Migration on start (once, kv `auth:signin`): inventory open; posture required unless sign-in was turned off at
  that moment. Nothing changes until an admin saves the setting. `users.totp_required` existed (unused) and is used
  now.
- Rollback: `git revert` this commit and re-run install.sh; older code ignores `auth:signin` and
  `users.totp_required` (inventory public again, per-user 2FA no longer enforced). To undo the per-user ticks first:
  `UPDATE users SET totp_required = 0`.

## 2026-11-11: Scheduled rescans in Posture · Scans, route check, header and table fixes

- Scheduled rescans moved to a section of Posture · Scans: domain, name, recurrence, what runs, next and last run,
  status; edit, run now, enable/disable and delete where the user is maintainer, other rows read-only. Admins see
  every schedule, power users only those of domains they hold a grant on. "Add a schedule" picks the domain from the
  user's maintained domains (hidden when there are none). The domain page keeps a short list with a link; the
  Operations card is a count with a link.
- Route check: a posture profile whose route is a proxy, Tor or Mullvad, on an internal domain or with private host
  addresses, gets a note at the profile pick, a refusal on save (409, "Save anyway" to keep it) and a warning in the
  list. Discovery needs no check (internal domains always run direct, public sweeps only global addresses).
- Header: the account item shows "My account" with the user name below it (ellipsis), so they never overlap; below
  640 px the menu wraps to its own row.
- Discovery profiles list: the command line and note wrap, the Updated column shows in full.
- `scripts/screenshots.py`: header shots at 390 px (phone frame), schedules and route-warning shots.
- No migration. Rollback: `git revert` this commit and re-run install.sh (templates, CSS and web code only).

## 2026-11-11: Graphite colour scheme (look test)

- New palette: graphite/stone base, petrol accent (dark `#4cb5c0`, light `#0e6f7b`); severity colours set per theme
  (critical crimson-rose, high orange, medium amber, low blue); chart series from theme tokens (`--chart-3`,
  `--chart-4`) instead of fixed hex values; favicon recoloured. The network-graph background layer is gone.
- WCAG: body text 13.8-17.4:1, muted text >= 5.8:1, accent links and buttons >= 5.3:1, chart series >= 3.8:1.
- Rollback: `git revert` this commit (CSS, chart colours and favicon only; no data or config change).

## 2026-11-11: Scheduled rescans and nmap discovery profiles

- Discovery profiles (Settings · Discovery profiles, admins edit): an optional nmap stage of an inventory scan with
  an allowlisted host discovery method (-sn default probes, -Pn, -PS/-PA/-PU port lists, -PE/-PP), port check
  (none / top N / list), -T0..5, --max-rate, --max-retries, --host-timeout, -n/-R, route; the page shows each
  profile's command line. Public domains: only the scan's own addresses; internal domains: Settings · Internal
  networks (reverse names under the domain become records). Results per scan on the domain page.
- "Scan with nmap" on a domain page (maintainers) with a profile; a default profile preselects it. Refreshes,
  retries and the public scan API never get a discovery stage.
- Schedules per domain: inventory (with or without a discovery profile) and/or posture (profile; all hosts, chosen
  hosts from the latest inventory, or a tag); daily, weekly, monthly (29-31: last day of shorter months), every N
  hours or days, server local time. A worker thread checks every minute; a missed run runs once, a run whose
  previous one is open is skipped and logged, chosen hosts gone from the inventory are skipped and shown. Run now,
  enable/disable, edit, delete; maintainers on their domains, viewers read, others 404; all on the admin
  dashboard. Changes go to the audit table.
- Migration on start (idempotent): new tables `discovery_profiles` (with a `default` row), `discovery_results`,
  `schedules`; new columns `jobs.discovery`, `jobs.schedule_id`, `scans.discovery`, `scans.discovery_params`,
  `posture_scans.schedule_id`.
- Rollback: `UPDATE schedules SET enabled = 0` stops every schedule; then `git revert` and re-run install.sh (older
  code ignores the new tables and columns), or restore the pre-update database backup.

## 2026-11-11: Delegation: power users with per-domain grants, several admins

- Roles are now admin and power user (docs/delegation.md). Admins: every domain, users, grants, settings,
  operations, tuning, scan profiles, address fingerprints; several allowed, the last enabled one cannot be
  demoted, disabled or deleted (web and CLI).
- A power user sees only its granted domains, per domain as viewer (inventory, posture, CVEs, changes, reports) or
  maintainer (also posture scans, host tags, host-name fingerprints and CVE look-ups). A grant covers the domains
  under it; `*` = every domain.
- One scope filter in every list, search, CSV, drill data, chart, count, Changes panel, posture page and API; an
  out-of-scope domain, scan, job or host answers 404 like an unknown one. Visitors without a session still see the
  public inventory.
- Users page: grants per user, an edit page per user (`/admin/users/<id>`), and an audit of user, role and grant
  changes (new `audit` table). CLI: `user-grant <name> <domain|*> <viewer|admin|none>`.
- Migration on start (idempotent): viewer -> power user + `*` viewer, analyst -> power user + `*` maintainer;
  require-2FA for either old role carries over to power users. New tables `grants`, `audit`.
- Rollback: restore the pre-update database backup, or run `UPDATE users SET role = 'viewer' WHERE role = 'power'`
  first (older code lets every signed-in user read all posture), then `git revert` and re-run install.sh.

## 2026-11-11: Sandboxed root helpers, on-prem HSTS and firewall, dependency audit

- The Tor switch, Mullvad and public import services run sandboxed (`systemd-analyze security` 3.0 / 4.3 / 3.4,
  from 9.6): read-only system except the paths each writes, short capability lists, no new privileges; the Tor
  switch and the import have no network. Update: install.sh copies the units (an existing install: re-run install.sh).
- `tor-switch.sh`: a failed `systemctl disable` now fails the switch instead of reporting "off" with tor running.
- On-prem: HSTS once `/etc/domin/tls.crt` is CA-signed (re-run install.sh after installing it); `--firewall`
  opens HTTP/HTTPS only to `--admin-sources`. `--firewall` replaces its own 22/80/443 rules on each run (a changed
  list no longer leaves the old networks open) and keeps `--ssh-from` in `/etc/domin.env` (`DOMIN_SSH_FROM`), so an
  update with `--firewall` alone no longer opens SSH to everyone. Clean-VM tested on Debian 13.
- `pip-audit` of `deploy/requirements.txt`: no known vulnerabilities; the command is in SECURITY.md.
- Rollback: `git revert` this commit and re-run install.sh (units back to unsandboxed, ufw rules back to any).

## 2026-11-11: README and screenshots

- README: both parts (domain inventory, security posture) as lists, screenshots with made-up demo data
  (`docs/screenshots/`, made by `scripts/screenshots.py`), legal disclaimer (internal use).
- Settings help text examples: `corp.example` and `10.0.0.0/24`.
- Rollback: `git revert` this commit (docs, the screenshot script and two help-text examples only).

## 2026-11-11: Tor off by default, switch in Settings; root helpers write safely

- Tor is installed but off on new installs; Settings > Routes has Turn Tor on/off (admins), applied by a root path
  unit (`domin-tor.path` → `deploy/tor-switch.sh`); the choice is kept in `/var/lib/domin/tor.state` across
  updates. An existing install with tor running keeps it on.
- Security: `mullvad-tunnel.sh` and `public-sync.sh` (root) wrote fixed temporary names in the app user's directory
  (`*.status.tmp`, `.public-import.db`), which a compromised app could have pointed elsewhere with a symlink; they now
  use `mktemp` files, and the Mullvad status is read only if it isn't a symlink.
- Existing hosts: `update.sh` copies the code only; install the two units once with install.sh, or
  `install -m 644 deploy/domin-tor.* /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now
  domin-tor.path && bash deploy/tor-switch.sh on|off`.
- `package.sh` ships only what a host needs (domin, deploy, pyproject.toml, README/SECURITY/CHANGES): no tests or
  git files.
- Rollback: revert this change, re-run install.sh; `systemctl disable --now domin-tor.path`, remove the two units.

## 2026-11-11: On-prem install fixes from clean-VM tests

- Tested from scratch on Debian 13 and Ubuntu 24.04: install, re-run, uninstall + reinstall (data and users kept),
  `--purge`, scan sandbox (scan networks and DNS reachable; this host and other private networks refused).
- nginx: `http2 on` on 1.25.1+ (Debian 13), `listen ... http2` on older (Ubuntu 24.04); localhost may open the site
  (own checks); the closing HTTPS check bypasses the proxy and waits for the nginx reload.
- Rollback: revert this change and re-run install.sh.

## 2026-11-10: On-prem install package

- `deploy/install.sh --internal`: installs on a vanilla Debian 13 / Ubuntu 24.04 host with every dependency, HTTPS
  with its own certificate (self-signed + CSR), web UI only from `--admin-sources`, scan networks (`--scan-nets`,
  own addresses refused), internal zones and DNS, optional raw scans, first admin (`--admin-user`), HTTP proxy
  support; options kept in `/etc/domin.env`. nmap is installed in both modes. Python 3.12+ is checked.
- `deploy/package.sh` builds the tarball + sha256; `uninstall.sh` also removes the public-sync units and, with
  `--purge`, `/etc/domin`.
- Public mode writes the same units and nginx files as before. Rollback: revert this change and re-run install.sh.

## 2026-11-10: CVEs over time as stacked bars

- One bar per day, stacked by severity (critical on top); addresses scanned stays a dashed line. Rollback: revert
  this change.

## 2026-11-10: Overview charts above the CVE list

- "CVEs over time" and "Fix available?" share one row, same width and height, above the CVE table. Rollback:
  revert this change.

## 2026-11-10: Posture tab subtitles

- The Overview tab carries a dimmed "What" under its name, Analysis a dimmed "Where". Rollback: revert this change.

## 2026-11-10: Exposed services chart shows the vulnerable part

- Each service bar is split: open ports with at least one known CVE (high colour) and the rest. Rollback: revert
  this change.
- The CVE part sits at the right end of each bar. Rollback: revert this change.

## 2026-11-10: CVE details on the Analysis CVEs tab

- A CVE id opens its details under the row: description, CVSS score and vector, attack vector / complexity /
  privileges / user interaction in words, published date, weakness (CWE link), fixed in, every affected host name /
  address / port / product (an address opens its host), references. A "Public exploit" line is reserved for the
  exploit data.
- Findings now store the CVSS vector, published date, CWE ids and up to 8 https references (NVD and OSV). Stored
  findings gain them when the daily CVE refresh re-queries their product (cache 7 days).
- Rollback: revert this change.

## 2026-11-10: Posture views tuned for triage

- Overview: Changes (new and fixed since the previous scan) above the CVE list; KPIs are CVE counts only.
- Changes: "CVEs gone" split into "CVEs fixed" (the service's version changed or its port closed) and "CVEs dropped
  (data)" (same service: CVE data or matching changed, the port wasn't scanned, or the scan didn't detect the
  version).
- Trend charts show addresses scanned as a dashed line, so a rise from new coverage is not read as new risk.
- Analysis: own KPIs (addresses scanned, high+, open ports, potentially blocked, stale/failed); Exposed services
  moved here from Overview.
- Host table: one row per address (host names sharing it listed in the row; ticking or tagging it covers them all);
  scanned addresses with nothing open and nothing found hidden by default (chip "Open ports or findings"); a clean
  result shows "—" instead of "none".
- Rollback: revert this change.

## 2026-11-10: Posture Overview lists each CVE once

- Overview: "CVEs found" table under the KPIs, one row per CVE across the shown domains/host, worst first (CVE
  linked to NVD/OSV, severity, CVSS, product, fixed in, address count, where). Quick chips for severity and fix
  published / no fix yet, a filter per column and a Filter box; the heading counts the rows shown. Exploit flags,
  EPSS and the Act/Attend/Track tier follow with the exploit data. Rollback: revert this commit.
- Product and address names wrap instead of pushing the table wider than the page. Rollback: revert this change.

## 2026-11-10: Scans tab shows scan activity live

- Scans tab: "Scan activity" lists queued and running posture scans plus those finished in the last 24 hours, one
  collapsed row per domain (running/queued counts, finished of total, progress bar, what is scanning now); open a
  domain for one row per address (status, part x of y, result, finished). Refreshes every 3 s while anything is
  active, else every 30 s. Status endpoint: `recent=1`. Rollback: revert this commit.

## 2026-11-10: Sign-in can be turned off on development servers

- With `DOMIN_ALLOW_NO_LOGIN=1` in `/etc/domin.env`, Settings shows "Turn sign-in off": every visitor that reaches
  /admin (DOMIN_ADMIN_IPS still applies) then acts as the admin who turned it off; the header shows "sign-in off".
  Without the variable the switch is hidden, the endpoint refuses and a stored switch does nothing. Never set it on
  a public server. Rollback: untick the box, remove the variable, restart; or revert this commit.

## 2026-11-10: Posture sub-tabs Overview, Analysis, Scans

- Posture has three tabs. Overview (/admin/security): KPIs, Changes, CVEs over time, Fix available?, Exposed
  services. Analysis (/admin/security/analysis): KPIs, attack surface and footprint trends, the domain table or the
  host table with findings and the report/scan tick boxes. Scans (/admin/security/scans): the scan form, its route,
  progress and the authorised-use notice. Domain and host picks carry over between tabs; after a scan the page
  opens Scans, after a tag change Analysis. Rollback: revert this commit.

## 2026-11-10: World map moved to Inventory

- The country map left Posture and is on the Inventory overview (latest scan per domain; a click opens All records
  for the country) and on each domain page (a click filters the Records table). Countries are shaded by address
  count (log scale, legend), no severity colours. Country names spelled "Korea, Republic of" / Türkiye / Viet Nam
  match the map data; places too small for it (Singapore, Hong Kong, Malta, ...) show as dots. Rollback: revert the
  map commits.

## 2026-11-10: Posture scans no longer hold the database write lock

- A posture scan committed its first writes (raw-packet flag) only after nmap's first port chunk, holding the write
  lock for minutes: other scan slots and the web app's startup failed with "database is locked" (502). It now
  commits before nmap starts. Rollback: revert this commit.

## 2026-11-10: Last scan on shared addresses

- Posture host names: a name whose address was scanned under another name sharing it showed results with "Never";
  its last scan now also counts that address's newest finished scan. Rollback: revert this commit.

## 2026-11-10: Filter chips under the Filter box

- The chips sit inside the Filter field, right under the box and as wide as it; the pickers line up at the top
  ("Filter" and its count on one line) so the box stays level with Domain and Host. Rollback: revert this commit.

## 2026-11-10: Filter chips

- Posture Filter: one chip per filter word under the pickers, × removes that word, "Clear all" from two words up;
  KPIs, tables and map follow. Rollback: revert this commit.

## 2026-11-10: Host names sorted by severity

- Posture Host names table: rows start worst severity first (then name; never scanned last); headers Worst ->
  Severity, Addresses -> Addr. Rollback: revert this commit.

## 2026-11-10: Posture chart clicks add to the Filter

- Posture view: a click on a bar (CVEs by severity and fix, open services) or a map country adds that value to
  the Filter box instead of replacing it; KPIs, tables and map follow. Rollback: revert this commit.

## 2026-11-10: Edit scan profiles

- Settings > Scan profiles: an Edit button per profile (analyst, admin; also default) fills the form with its
  values; saving under the same name changes it. Page text names the SYN option. Rollback: revert this commit.

## 2026-11-09: Tags column in the posture Host names table

- Posture view, Host names: a Tags column with the network tags (Settings) and the host name's own tags; analysts
  and admins remove (×) and add tags there and land back on the table. The Filter matches own tags too.
  Rollback: revert this commit.

## 2026-11-09: nmap errors shown instead of ParseError

- nmap output cut short (no `</nmaprun>`) fails the scan with nmap's own last error line ("nmap stopped early:
  ..."), not "internal error (ParseError)". Rollback: revert this commit.
- deploy/worker-raw.conf adds `ProcSubset=all`: raw (SYN) scans failed with `can't find interface "eth0"` because
  the worker's ProcSubset=pid hides /proc/net. Reinstall the drop-in (daemon-reload, restart the worker). Rollback:
  remove the line, same steps.
- Scan confirm dialog: the controls card's `.field { margin: 0 }` no longer reaches into it (Profile box was flush
  against the buttons). Rollback: revert this commit.

## 2026-11-09: Network tags; raw scans; richer identification; account in the Admin menu

- Settings > Network tags: address or CIDR -> tag; every host name with an address inside carries it (domain page,
  tag filter, posture Filter).
- Settings > Raw network access: SYN scans (nmap -sS --privileged) on direct routes when the worker holds
  CAP_NET_RAW + CAP_NET_ADMIN (deploy/worker-raw.conf drop-in, not installed by default). Routes stay connect scans.
- Every scan runs safe NSE scripts (banner, http-server-header, http-generator, http-title, ssl-cert): when -sV
  finds no version, a server header or banner (Apache, nginx, IIS, OpenSSH, ...) supplies product, version and CPE,
  so the CVE look-up has something to match; the script lines are kept per service ("info").
- Nav: My account moved into the Admin menu.
- Rollback: revert this change; remove /etc/systemd/system/domin-worker.service.d/30-raw.conf if installed.

## 2026-11-09: Posture map; backdrop

- Posture: "Where the addresses are" map, country level and offline (static/world.json from Natural Earth 1:110m,
  public domain): a bubble per country (size = addresses, colour = worst severity, C/H counts), fitted to those
  countries; wheel zoom, drag, double-click resets, hover summary, click puts the country in the Filter. Addresses
  without a location are counted under it. The Filter also matches host names by country.
- Signed-in pages: a decorative backdrop (static/backdrop.svg, theme text colour at 3.5 %) that moves at 15 % of the
  scroll speed; no movement with reduced motion. Public pages unchanged.
- Rollback: revert this change.

## 2026-11-09: KPIs follow the Filter; footprint trend; Users under Admin

- Posture: while the Filter box holds text, the KPI tiles count only what it leaves (all domains: the domains it
  finds; one domain: the addresses of the host names it matches), with a Filter tile naming the text.
- Posture, all domains: "Public footprint over time" chart: host names, resolving host names and addresses across
  all inventoried domains, each domain's latest inventory scan as of the day, last 90 days.
- Nav: Users moved into the Admin menu.
- Rollback: revert this change.

## 2026-11-09: Posture report on ticked domains

- Posture, all domains: the domain table has tick boxes and a Report button. The report covers every host name of
  the ticked domains, adds a Domains section (rating, CVEs, fixable, addresses with high+, open ports per domain),
  and its technical findings keep only addresses with CVEs, errors or notes.
- Rollback: revert this change.

## 2026-11-09: Posture report (PDF or Markdown) on ticked hosts

- Posture, domain view: tick host names, then Report: download an executive and technical report as PDF or
  Markdown. Contents: overall risk rating, KPIs, executive summary, prioritised recommendations (update per product,
  mitigate without a fix, services that rarely belong on the internet, routine patching, coverage gaps), top
  critical/high risks, host table, per-address technical findings (ports, products, CVEs with fixes), scope and
  method. Any signed-in user; the ticks work for viewers too (Scan now stays analyst/admin).
- New dependency fpdf2 (with pillow, fonttools), pinned in deploy/requirements.txt. `deploy/update.sh` now installs
  deploy/requirements.txt when it changed (proxy settings from /etc/domin.env).
- Rollback: revert this change; the extra packages can stay installed.

## 2026-11-09: Scan dialog fits; progress shows only the started scan

- Confirm dialogs with a picker are wider (up to 40rem) and the picker never runs past the frame.
- The progress window after Scan follows only the scans just queued; nothing new queued: that domain's pending
  scans. Before, unfinished scans kept from earlier batches (other domains) were listed too.
- Rollback: revert this change.

## 2026-11-09: Posture Scan asks for the profile

- The scan button just says "Scan". It opens a confirm dialog naming the target, with the profile picker; Confirm
  starts the scan. Enter in the Ports box opens the dialog too.
- Rollback: revert this change.

## 2026-11-09: Every table sorts on its column headers

- Click a column header in any table (admin, settings, profiles, users, lookup, posture) to sort; click again to
  reverse. Columns without a set type are typed from their cells (address, number or text).
- Rollback: revert this change.

## 2026-11-09: Posture Filter on the Domain row

- The Filter box sits in the same row as the Domain picker, pushed to the right; the scan form starts the next row.
- Rollback: revert this change.

## 2026-11-09: Posture Filter narrows the page; expandables stand out

- The search box is now "Filter", last in the panel on the right. Besides the Domain list it narrows the page: all
  domains = the domain table rows; one domain = the host rows (name, addresses, service, product, version, port,
  CVE ids, severities, notes) and the CVE rows (CVE, severity, products, fixed versions, addresses). Every word must
  match, any case. KPIs and charts stay for the whole domain.
- Expandables: accent chevrons, larger; a hover tint on every expandable row; an accent edge on open sections.
- Rollback: revert this change.

## 2026-11-09: search the Posture domain picker

- A search box next to the Domain list narrows it to the domains whose data holds every typed word, any case: domain
  and host names, addresses, ASN (also "AS8075"), prefix, network name, description, country, host tags, and the
  latest posture results (service, product, version, port, CVE ids, severities). Enter opens the first match. The
  server answers (`GET /admin/security/domain-search?q=`, signed in), so the page stays small.
- Rollback: revert this change.

## 2026-11-09: Admin menu in the top bar

- Operations and Settings moved under one "Admin" entry that drops down (marked active on their pages; a click
  elsewhere or Escape closes it). Users and the account link stay where they were.
- Rollback: revert this change.

## 2026-11-09: posture views by depth, trend charts

- Posture, all domains: one row per domain (worst, CVEs per severity, fixable, addresses with high+, open ports,
  last scan, blocked/failed/queued); a name opens the domain. No per-address lists; Changes shows its counters only.
- Posture, one domain: the host table gets a CVEs tab (each CVE once, products, fixed versions, the addresses it
  hits; an address opens its host row). `?host=` lists that host only and opens its row. The per-address CVE
  findings table is gone (the CVEs tab and the host rows hold it).
- Charts: CVEs over time per severity (critical, high, medium, low), attack surface over time (open ports,
  addresses scanned), fix available, exposed services. Dropped: riskiest addresses (= the host table sorted by
  Worst) and scan age (= the Last scan column).
- Domain page (signed in): a posture summary (KPIs + CVE trend + Open in Posture) instead of the full report.
- Rollback: revert this change.

## 2026-11-09: resizable columns in the posture host table

- Drag a header's right edge to change a column's width; widths are kept per browser. The Addresses column starts
  one IPv4 address wide; more addresses end in "…" with the full list on hover. Generic: any table with
  `data-resizable` and a `<colgroup>`.
- Rollback: revert this change.

## 2026-11-09: host rows expand in place

- A host name in the posture host table expands a row under it with its addresses' findings (the same tree: address,
  services, CVEs, description), instead of a dialog; click again to fold it. Sorting keeps an expanded row's
  findings under it, filtering hides them with their row. Chart and CVE-table links expand the right row.
- Rollback: revert this change.

## 2026-11-09: host list and findings in one table

- With a domain picked, the host name table replaces "Findings by address": each row also shows the worst
  severity, CVEs (once per host name, with severity pills), fixable, open ports, "potentially blocked" and failed
  scans; Worst sorts critical first. A host name opens its addresses' findings (CVE groups, services, Renew) in a
  dialog; the riskiest-addresses chart and the CVE table's address links open the same dialog.
- "All domains" and the domain page keep the per-address list.
- Rollback: revert this change.

## 2026-11-09: posture host list with "Scan now"

- With a domain picked, the posture page lists its host names with an address (latest inventory scan): addresses,
  last finished scan ("Never" when none), queued, and "out of scope" / "on the Never scan list" when a scan would
  skip it. Sortable, with the filter box and per-column filters of the domain tables.
- Tick rows (the header box ticks every visible row); "Scan now" opens a dialog with the profile to use and queues
  the ticked rows that are still visible, with the usual progress dialog.
- Tables: sorting uses the clicked header's own column, so a table may start with a column that does not sort.
- Never scan: the owner text is now "AS<number> <netname> <description>", and the defaults match "as8075"
  (Microsoft's ASN) instead of "microsoft": one Microsoft address had no description and was still scanned.
- Rollback: revert this change.

## 2026-11-09: posture "Never scan" list

- Settings · Security posture scope has an editable "Never scan" list: a host is skipped by every posture scan
  when its name contains one text and its network owner (ASN, netname, description) contains the other; an empty
  box matches anything. An address is skipped when every name on it is. Defaults until the settings are saved:
  autodiscover., enterpriseenrollment., enterpriseregistration., lyncdiscover., msoid., sip. at "microsoft".
- Rollback: revert this change (the stored list is ignored by older versions).

## 2026-11-09: CVEs grouped per service

- An address's CVE list is grouped per service (product, version, port), worst group first, each collapsed with
  its CVE count, severity pills and fixable count. A CVE that hits several services is listed under each, with
  "also: ..." naming the others.
- Rollback: revert this change.

## 2026-11-09: "Potentially blocked" addresses

- A finished scan where no port answered (all filtered; through a proxy or relay, all refused) is flagged
  "potentially blocked" (pill, KPI, note) instead of "no open TCP ports". Read from the stored nmap output, so older
  scans are flagged too. A direct scan that got a reset reached a live host and is not flagged. The pill and the
  note are amber (`--flat`).
- Rollback: revert this change.

## 2026-11-09: posture scan form starts at the whole domain

- The scan form no longer takes the host picked in the view: it starts at "Whole domain", and the button says
  "Scan / renew whole domain" or "Scan / renew 1 host". A view narrowed to one host had silently narrowed scans.
- Rollback: revert this change.

## 2026-11-09: CVE findings table in the posture report

- One row per address and CVE (CVE, severity, score, fixed in, address, host names, product · port, domain,
  scanned), with a filter box per column ("!text" = without), an all-columns filter and sorting, as in the domain
  tables. Collapsed by default; typing in the filter opens it. An address link opens its section below.
- Rollback: revert this change.

## 2026-11-09: certificate-log retries, scan notes, host cap warning

- crt.sh gets 3 attempts (waits 10 s and 30 s, 120 s each); when all fail, certspotter's keyless API (up to 8 pages
  of 100 certificates) is used instead. A failed crt.sh used to drop every certificate name without notice.
- A scan stores what made it incomplete (crt.sh replaced or failed, amass missing or failing, names over the
  per-scan limit) in the scan's `error` column; the domain page shows it as "This scan may be incomplete: ...".
- Names found by a source go first under `DOMIN_MAX_HOSTS`; common-name guesses only fill what the cap leaves.
- Rollback: revert this change and run `deploy/install.sh` again.

## 2026-11-09: menu shows where you are

- The current section's menu entry is accent-coloured, bold, tinted and underlined, with `aria-current="page"`;
  a domain's page and its compare view mark Inventory.
- Rollback: revert this change.

## 2026-11-08: daily CVE refresh

- Once a day (the worker's hourly loop, not at startup) CVE entries older than a day are fetched again and the
  latest successful scan of every address is matched against them: newly published CVEs, fixed versions, scores.
  Older scans keep the CVEs of their day, so a CVE published since the previous scan shows as new in the Changes
  panel, whose header shows when the refresh last ran (kv `cve_refresh:last`).
- Rollback: revert this change.

## 2026-11-08: CVE match review (all 237 cached findings checked against NVD)

- A CVE with one range per release branch (nginx 1.26.x fixed in 1.26.3, 1.27.x in 1.27.4) showed every branch's
  fix; now only the range holding the scanned version counts (all when none does). Cache format 4: refetched once.
- Dropbear: nmap names it matt_johnston:dropbear_ssh_server, NVD dropbear_ssh_project:dropbear_ssh (2018.76: 0 vs 5
  CVEs). Both names are looked up now; found on the next scan of such a host.
- `refresh-fixes` now also corrects fixed versions that differ from a fresh look-up (still never adds or drops CVEs).
- Changes panel: a zero count shows "0", not "−0" / "+0".
- Rollback: revert this change.

## 2026-11-08: NVD ranges that end "including X"

- An NVD range closed with versionEndIncluding (affected "through 2.4.55") names the last affected version, not the
  fix: such findings now show "fixed in: after 2.4.55" instead of "no fixed version published yet". Cache format 3:
  older entries are refetched once; `python -m domin refresh-fixes` updates stored results.
- Rollback: revert this change.

## 2026-11-08: posture scans resume where they stopped; fixed versions on stored results

- A posture scan runs its ports in chunks of 10, one nmap run each, and stores each chunk's result (columns
  `chunks`, `chunks_done`; migrated in place). After a worker restart it resumes at the next chunk. A requeued scan
  that made no progress before the next restart fails ("worker restarted twice"). The progress dialog shows
  "part x of y done". The profile timeout is now the limit per 10-port run.
- `python -m domin refresh-fixes`: fills in fixed versions on stored findings that have none, from a fresh CVE
  look-up of the same CPEs; the CVE list of a scan stays as it was.
- Rollback: revert this change (the two columns stay, unused).

## 2026-11-08: updates that leave scans running

- `deploy/update.sh`: code-only update from a tar on stdin (`git archive HEAD domin deploy | ssh <host> 'sudo bash
  /opt/domin/app/deploy/update.sh'`). Copies the changed files and restarts only what they need: the web app for any
  change under domin/, the worker only when a file it runs changed (not templates/, static/, web.py).
- A worker restart puts the posture scans it interrupted back in the queue (same row, same place) instead of failing
  them; a scan interrupted a second time fails ("worker restarted twice"), so it cannot loop.
- Rollback: revert this change; updates go back to `tar -x` plus restarting both services.

## 2026-11-08: fixed versions for NVD matches

- CVEs matched through NVD (by CPE, e.g. Apache httpd) showed "no fixed version published yet" even when the
  advisory names one: only OSV findings carried fixed versions. NVD findings now take the `versionEndExcluding` of
  the product's vulnerable ranges (CVE "2.4.66 and earlier" -> fixed in 2.4.67). Cached CVE look-ups from before
  this change are refetched once; existing scan results update on their next scan.
- Rollback: revert this change (`cve.nvd_fixed`, `cve.FORMAT`); cache entries stay readable.

## 2026-11-08: posture Changes panel

- The posture report (Security, per domain or host) has a Changes panel under the KPIs: each successful scan of an
  address against its previous successful scan. Counts for the last 30 days (new CVEs, CVEs gone, ports opened,
  ports closed, version changes) and a table of the latest 100 changes. Only ports both scans covered count, so a
  scan with another profile is not a change; failed (timed-out) scans are not compared.
- Rollback: revert this change (`posture.changes`, the panel in `_posture_report.html`).

## 2026-11-08: parallel posture scans, Mullvad "random country"

- Tuning: "Posture scans at once" (1-4, default 1). The worker runs 4 posture threads; only as many as the setting
  take scans (claim is atomic). Each scan picks its own route hop, so parallel Mullvad scans use different relays.
- Mullvad routes: a "random country" mode draws a country for every scan (each country with an active relay
  equally likely), then a random relay in it; inventory jobs on such a route also get a random country.
- Rollback: set "Posture scans at once" to 1; switch random-country routes to another mode; revert this change.

## 2026-11-08: a posture scan that hits the per-host timeout says so

- nmap marks a host it gave up on (`--host-timeout`) with `timedout="true"`; such a scan was shown as "No open TCP
  ports found". It now fails with "Timed out: ... the result is incomplete" and keeps the ports found before the
  limit. Seen on a scan through Mullvad: about 7 s per connection, 33 ports did not fit in 120 s.
- Rollback: revert this change in `domin/fingerprint.py`.

## 2026-11-08: Settings > Public database (staging copy of the public data)

- Settings (admin) has a "Public database" section with a Sync button: it replaces this instance's inventory
  (domains, scans, records, address and country caches) with the newest copy of the public server's database and
  adds this instance's own scans back on top with new ids (their jobs follow). Users, settings, posture scans,
  profiles, tags and queued jobs are not touched; no job is created.
- The copy reaches the host by itself: `deploy/public-sync.sh receive` (the forced command of one SSH key) keeps a
  checked zstd copy in /var/lib/domin-sync. The button drops /var/lib/domin/public-sync.request; the new root path
  unit domin-public-sync.path runs `public-sync.sh import` (`python -m domin import-public <db>`, then restarts
  domin) and writes /var/lib/domin/public-sync.status for the page.
- install.sh installs and enables domin-public-sync.path.
- Rollback: `systemctl disable --now domin-public-sync.path`, remove the two unit files, revert this change; restore
  the database from a backup to undo an import.

## 2026-11-08: routes table Save button

- The button under the routes table reads "Save" (was "Make the ticked route the preferred one"); same form.
  It uses the primary style like every other Save button.
- Rollback: restore the old button text in `domin/templates/scan_settings.html`.

## 2026-11-08: ready-made Tor and Mullvad routes

- The Routes page creates a "Tor" route when the local tor client answers and a "Mullvad (automatic)" route
  (fallback se) when the Mullvad tunnel is up: once each, enabled, not tested, used by nothing. Not when a route of
  that kind exists; a deleted one is not created again.
- Shared settings: a default-route picker next to the inventory and CVE pickers; each lists Direct and every route
  with its state (enabled, not tested / verified / last test failed / disabled). With no routes: a pointer to Add a
  route.
- Routes table: an Enabled tick box per route (applies on click), and the table wraps so Enabled, Verified and Test
  fit without scrolling sideways.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: Mullvad relay names resolve inside the tunnel

- A host without public DNS resolves `*.relays.mullvad.net` through Mullvad's in-tunnel resolver (10.64.0.1), so
  Follow host / Fixed / Automatic can pick relays in any country.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: clearer routes page, Mullvad setup fixes

- Routes page, top: **This host**: proxychains4 and wireguard-tools installed, the tor client's SOCKS5 answering,
  the Mullvad tunnel (up / no handshake / not up, with the reason) and the relay list's age. Quick checks: a PATH
  look-up, a SOCKS5 greeting with a short timeout cached for 30 s, and the status file the root script writes; the
  web app runs nothing.
- Each route row: a **Preferred** radio (the default for posture scans; replaces the Default route pick-list in the
  shared settings), **Enabled** on/off, **Verified** (✓ with the time of the last successful Test, ✗ with the error,
  or not tested; changing a route clears it), and what uses it (Default for posture, Inventory, CVE look-ups,
  profiles). A disabled or failed route in use gets a warning at the top; pick-lists on the Routes and Scan profiles
  pages mark it "(disabled)" or "(last test failed)". Scans on a disabled route fail closed: "route: the scan route
  <name> is disabled".
- Add a route: the Kind list says what works on this host. Tor is prefilled with 127.0.0.1:9050 and marked "not
  reachable" when nothing answers there; Mullvad can't be picked (with the reason) until the tunnel is up and is
  prefilled with Automatic and fallback country se; Custom proxy always. Only the chosen kind's fields are shown
  (app.js); without the script all fields show and work.
- Mullvad tunnel: shows which credential is saved (never the value), the last apply's time and result in plain words
  with the next step (for example "Mullvad's API could not be reached from this host: the setup service has no
  internet or proxy").
- `domin-mullvad.service` reads `/etc/domin.env` (`EnvironmentFile=-`), so the script's calls to Mullvad's API go
  through the host's HTTPS proxy. `mullvad-tunnel.sh` waits up to 15 s for a WireGuard handshake after bringing the
  tunnel up; without one it takes the tunnel down again and reports that outbound UDP 51820 is likely blocked
  (proxy-only egress). The status file gets a result code and the tunnel facts (up, last handshake, relay,
  wireguard-tools); `mullvad-tunnel.sh status` refreshes them.
- The service unit changed: run `deploy/install.sh` (it re-installs `domin-mullvad.service` and reloads systemd).

No migration. Rollback: redeploy the previous build.

## 2026-11-08: named scan routes, chosen per scan profile

- Settings · **Routes** (was Scan settings; URL unchanged, admin only): a list of named routes, each a custom proxy
  (socks5 / socks4 / http, host, port, user, password), Tor (SOCKS address) or Mullvad (follow host / fixed /
  automatic, country, city, fallback). Direct is built in. Add, edit, delete; each route has its own **Test** button.
  A route in use (default, inventory or CVE look-up route, or a scan profile) can't be deleted; the page says which.
  Passwords are never shown again (blank keeps, a tick clears).
- Shared settings on the same page: **Default route** (posture scans whose profile says Default, ad-hoc fingerprints),
  **Route for inventory jobs**, **CVE look-ups through** (Direct or a route; socks4 refused for inventory and CVE
  look-ups), DoH server, Mullvad tunnel credentials and relay list as before.
- Scan profiles get a **Route**: Default, Direct or a named route; the profile list and the Posture profile picker
  show it. A queued scan keeps its profile's route (Default resolves when it runs); a route deleted meanwhile fails the
  scan ("route: the scan route no longer exists"). Scan parameters record "via <route name>: <details>", no secrets.
  CVE look-ups take the scan's own hop when the CVE route is the scan's route, else the CVE route on its own; a CVE
  route that can't be used gives the local CVE database only. Fail closed everywhere, as before.
- Database: column `route` on `posture_profiles` and `posture_scans` (added at start, default '' = Default).

Migration: the existing route becomes a named route automatically (named Custom proxy, Tor or Mullvad; its tick
boxes become the defaults: posture scans → default route, inventory jobs → inventory route, CVE look-ups → CVE route);
existing profiles get Default. The new settings are kv `scan_routes`; the old kv `scan_proxy` is only read, never
changed. Rollback: redeploy the previous build; it reads `scan_proxy` as it was before this update (route changes made
since are not carried back) and ignores the new columns. To redo the migration later, delete kv `scan_routes`
(`sqlite3 /var/lib/domin/domin.db "DELETE FROM kv WHERE key = 'scan_routes'"`).

## 2026-11-08: Scan profiles, CVE look-up and Scan settings under Settings

- The Settings menu has sections General · Scan profiles · CVE look-up · Scan settings; Posture shows the report
  only. URLs unchanged. Non-admins see Settings with Scan profiles and CVE look-up only.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: Tor and Mullvad routes for posture scans and inventory jobs

- Posture · **Scan settings**: a route (direct / custom proxy / Tor / Mullvad) and tick boxes for which jobs take it
  (posture scans, inventory jobs). A line at the top shows the state ("Posture scans: Mullvad, follow host (fallback
  se) · Inventory jobs: direct"). Settings saved before keep working (custom proxy for posture scans).
- **Tor**: the local tor client's SOCKS5 (default 127.0.0.1:9050). One exit for all scans, no per-host country.
- **Mullvad**: per target a relay's SOCKS5 (socks_name:1080, reachable only inside the Mullvad tunnel), picked at
  random among active relays. Breakout: **follow host** (the address's DB-IP country, else the fallback country, else
  the scan fails), **fixed** (country, optional city), **automatic** (the address's country, else the fallback, else
  any relay). Inventory jobs use the fixed or fallback country. The relay list (api.mullvad.net, public) is cached a
  day; **Refresh relay list** fetches it now. The page shows list age and count and whether the in-tunnel SOCKS5
  (10.64.0.1:1080) answers.
- Mullvad tunnel credentials on the page: account number, or a WireGuard private key with its tunnel address (from
  Mullvad's WireGuard configuration generator), optional entry country. Never shown again (blank keeps, a tick
  clears); stored in the database. Saving changed credentials writes `/var/lib/domin/mullvad.request` (a time stamp,
  no secrets); the root unit `domin-mullvad.path` runs `deploy/mullvad-tunnel.sh apply`, whose result the page shows.
- `deploy/mullvad-tunnel.sh up|down|status|apply|allow` (root): WireGuard interface `mullvad` with
  `AllowedIPs = 10.64.0.0/10` only (no DNS change, no default route). A private key is used as given; with an account
  number only, a key is generated once and registered with Mullvad. Credentials from the database, else
  `/etc/domin/mullvad-account` (root, 0600/0400). Writes the drop-ins
  `/etc/systemd/system/{domin-worker,domin}.service.d/20-routes.conf` (`IPAddressAllow=10.64.0.0/10 127.0.0.1/32`)
  and restarts those services when they change.
- Posture scans: nmap under proxychains4 through the chosen hop; the route is kept in the scan parameters ("via mullvad
  se-got-wg-socks5-001 (se, follow host)"), never credentials. A private address through Tor or Mullvad fails with
  "private address can't go through Tor/Mullvad". CVE look-ups can now go through socks5 too (not socks4).
- Inventory jobs (external zones): crt.sh and RDAP through the hop (httpx with SOCKS), DNS over DoH through the same
  client (server on the page, default https://dns.quad9.net/dns-query), amass skipped (its UDP DNS can't be proxied).
  Address owners come from rdap.org then (ASN often blank). Internal zones always stay direct. Fail closed: the hop
  must answer first, else the job fails with "route: ...".
- New dependency: `httpx[socks]` (socksio 1.0.0). `deploy/install.sh` installs wireguard-tools and tor (default
  config) and the `domin-mullvad` path unit.

Host steps:
1. `sudo bash deploy/install.sh ...` as usual (packages, socksio, path unit). A host whose egress goes through an http
   proxy only (e.g. Squid) needs `HTTPSProxy` in `/etc/tor/torrc` for Tor.
2. Mullvad: save the credentials on Scan settings (or put the account number in `/etc/domin/mullvad-account`, root,
   0600, and run `sudo bash /opt/domin/app/deploy/mullvad-tunnel.sh up`).
3. Tor without Mullvad: `sudo bash /opt/domin/app/deploy/mullvad-tunnel.sh allow` (the worker drop-in for
   127.0.0.1).

No migration. Rollback: redeploy the previous build; `mullvad-tunnel.sh down`.

## 2026-11-08: scan proxy for posture scans

- Posture · **Scan settings** (admin only): a proxy every posture scan goes through. Type socks5 / socks4 / http,
  host (IP or name), port, optional user name and password, on/off. The password is never shown again (blank on save
  keeps it, a tick clears it); it is stored in plain text in the database.
- nmap runs as `proxychains4 -q -f <per-run config> nmap -sT -sV ...`; the config (strict chain, proxy DNS, one
  proxy by numeric address) is written mode 0600 and deleted after the run. A host name is resolved at scan time.
- Fails closed: proxy on and proxychains4 missing, the proxy host not resolving or the proxy not answering its
  greeting makes that scan fail with the reason; never a direct scan. Proxy off: the command is as before.
- The route ("via socks5 192.0.2.10:1080", no credentials) is kept in the scan's parameters; the Posture and CVE
  look-up pages show "Scans go through ..." while the proxy is on. Ad-hoc host fingerprints use it too.
- **Test proxy** connects to the saved proxy from the web process and completes the greeting (SOCKS5 with user name
  and password; SOCKS4 and http: the TCP connect). No request to any target.
- "Also send CVE look-ups through the proxy": OSV and NVD queries go through an http proxy (socks support for
  look-ups is not installed; the form refuses that combination).
- `deploy/install.sh` installs proxychains4.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: inventory and admin pages back to their previous layout

- Inventory, domain page layout, Operations, Settings, Users and Account return to the layout before the entry below;
  the posture report and the Posture page keep their changes. Kept: the Users role pick-list fix.
- Posture expandables (address, CVE, scan details) show a chevron that turns down when open.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: views ordered by what needs attention, posture report charts

- Posture report (Posture page, domain page): KPIs (critical, high, addresses with high+, fix available, stale /
  failed), then three charts: **Riskiest addresses** (top 10, CVEs stacked by severity; a click opens that address),
  **Fix available?** (distinct CVEs per severity, fix published vs no fix yet) and **Critical & high over time**
  (distinct CVEs per day with a finished scan, from the posture scan history). Findings by address follow; **Scan age**
  and **Exposed services** (ranked bars, were pies) close the report. The severity and worst-finding pies are gone
  (covered by the KPIs, the new charts and the list). An empty chart shows a sentence instead.
- Posture page: the scan controls come before the authorised-use notice.
- Inventory (signed in): a security posture line (critical / high CVEs, fixable, stale / failed) leads the page; the
  domains table and recent jobs come before the charts.
- Domain page: "Changes since" sits right under the KPIs, before the charts.
- Operations: scan jobs first (failed before finished), a red line when the worker is paused, Tuning folded, traffic
  after, the recent-visits log and jobs-per-day table folded.
- Settings: a Save button at the top; posture scope and two-factor first; the Scan limits card turns amber when the
  limits are off; the posture scope text now says countries apply too.
- Users: the role pick-list applies itself again (the inline handler was blocked by the CSP); 2FA and disabled show as
  pills, with a count of active users without two-factor. Account: two-factor before the password form.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: posture findings per address, expandable CVEs with fix flags

- The posture report (Posture page and the domain page) lists findings per address, worst first, all collapsed.
  Each headline shows the worst severity, CVE counts per severity, "N of M fixable" or "no fix published yet",
  open ports, last scan / stale and **Renew**.
- Opening an address lists its CVEs (id, severity, CVSS, product and port, fix flag: "fix: N versions" or
  "no fix yet"). Opening a CVE shows its description, the fixed-in versions and NVD / OSV links.
- Services, scan parameters and raw nmap output sit in a collapsed "Services & scan details" under each address.
- The flat Vulnerabilities table is gone; a new KPI shows "Fix available: N of M" distinct CVEs.
- CVE descriptions are kept up to 1000 characters (was 200) for new look-ups; cached entries keep the short text
  until they are looked up again.

No migration. Rollback: redeploy the previous build.

## 2026-11-08: posture scans show a progress dialog

- **Scan / renew** and the per-address **Renew** (Posture page and the domain page) now queue the scans in the
  background and open a progress dialog: finished / running / queued / failed counts, a progress bar, the address
  being scanned, the elapsed time and each finished address with its worst severity and CVE count (or its error).
  It checks every 2 seconds while open. When all are done it offers **Show results** (reloads the report once).
- Closing the dialog does not stop the scans; a "N posture scan(s) queued or running · show progress" pill on the
  page opens it again. Nothing on the page reloads by itself.
- New `GET /admin/security/posture/status?ids=…[&pending=1&domain=…]` (any signed-in user) returns the progress as
  JSON; the scan form returns the batch (the queued row ids) as JSON when asked with `Accept: application/json`.
  Without JavaScript the forms post and redirect as before.
- No migration.
- Rollback: redeploy the previous build.

## 2026-11-08: internal scans find host names by DNS queries

- A scan of an internal domain now finds its host names with DNS queries to the internal DNS servers: a zone
  transfer (AXFR) when the server allows one, and a reverse look-up (PTR) of every address in the internal networks.
  Bare names from a hosts-style list (`pve`) are taken as names in the zone. Names outside the scanned domain are
  ignored. MX/NS records and common names are still tried; no query leaves the internal DNS servers.
- **Settings → Internal domains** gains **Internal networks** (private IPv4 CIDRs, at most 8192 addresses in all).
  Empty = the /24 of each internal DNS server and of the domain's own address. `DOMIN_INTERNAL_NETS` prefills it.
- Internal scans send at most 12 DNS queries per second: a LAN DNS server such as Pi-hole refuses a client that
  asks more than 1000 times a minute, and the refused look-ups left hosts without addresses. A sweep of four /24
  networks takes about two minutes.
- No migration. Rollback: redeploy the previous build (the stored networks are then ignored).

## 2026-11-08: "Today" look

- New colours and type: blue-violet accent, system font, 12 px cards and 8 px controls. Dark by default, light when
  the device asks for a light theme. Charts follow the theme. Primary, chip and danger buttons use dark text on the
  accent in dark mode.
- No migration. Rollback: redeploy the previous build (browsers may need a reload to drop the cached stylesheet).

## 2026-11-08: internal scans keep LAN addresses only

- A LAN resolver such as Pi-hole answers only the names in its local list and forwards everything else (AAAA
  questions, unknown names) to public DNS, so an internal scan also listed the zone's public addresses. A scan of an
  internal domain now keeps only private addresses (RFC 1918, ULA, CGNAT) and drops public, link-local (`fe80::`)
  and loopback answers; a name with only public addresses is left out. Names that do not resolve are kept as before.
- No migration. Rollback: redeploy the previous build.

## 2026-11-08: internal domains on the Settings page

- **Settings → Internal domains**: list your own domains (e.g. `corp.example`, `home.arpa`; subdomains included) and the
  internal DNS servers that answer for them. A scan of such a name asks only those servers (no public resolvers,
  crt.sh, amass or RDAP), so it returns your own addresses and leaks no internal names.
- Stored in the database; once saved it overrides `DOMIN_INTERNAL_ZONES` / `DOMIN_INTERNAL_DNS` (which still prefill
  the form). Applies to the next scan without a restart: web, worker, scheduled refresh and the CLI read it live.
- Zones without a DNS server are refused (they would fall back to public DNS); DNS servers must be IP addresses.
- No migration. Clearing both fields and saving turns internal mode off (it does not fall back to the environment).
  Rollback: redeploy the previous build (the stored setting is then ignored).

## 2026-11-08: posture report first; clearer navigation

- **Posture page** (was Security) is ordered for a security administrator: controls on top (domain, host, scan
  target, profile, *Scan / renew*), then the risk summary (critical and high CVEs, addresses with high+, distinct
  CVEs, open ports, stale > 30 days and failed scans), three pie charts (CVEs by severity, addresses by worst
  finding, exposed services), one **Vulnerabilities** table (each CVE once, worst first, with the affected product,
  where it is (host:port, linked) and the fixed-in version), then the addresses as expandable headlines, worst first,
  with *Renew* in the headline and the services, CVEs, parameters and raw output inside.
- A **Host** pick narrows the report to one host name.
- A domain's page shows signed-in users the same report at the top, above the inventory.
- Sub-tabs: Posture · Scan profiles · **CVE look-up** (the product/package look-up and ad-hoc host fingerprint moved
  to their own page). On Scan profiles the add/change form comes first.
- Menu renamed: Overview → **Inventory**, Drilldown (All) → **All records**, Tools → **Whois & e-mail**, Security →
  **Posture**, Dashboard → **Operations**. URLs are unchanged.
- The **Authorized use only** banner has a *Dismiss* link that hides it for that user for good (stored per user).
- No migration. Rollback: redeploy the previous build.

## 2026-11-08: host tags with suggested classification

- Signed-in users see a **Tags** column on a domain's records; analysts and admins add a tag (type it, Enter),
  remove one (×) or accept a **suggested** one (dashed `+ tag`). A host can carry any number of tags; they belong to
  the host name and persist across scans.
- Suggestions are rule-based: words in the host name (`www` → webserver, `cam`/`nvr` → iot-device, `nas` → storage,
  `mx`/`mail` → mailserver, `vpn` → remote-access, `dev`/`test` → non-production, …) and, once a posture scan has run,
  the open services at the host's addresses (80/443 → webserver, 1883/554 → iot-device, 9100/631 → printer,
  445 → file-share, database ports → database, …). Nothing is tagged without an analyst's click.
- **Group by tag**: tag chips with host counts above the records; a chip (or a tag) filters the table to those hosts.
- Dropping a domain drops its hosts' tags. Anonymous visitors see no tags.
- Migration: new `host_tags` table at start-up. Rollback: redeploy the previous build (the table is ignored).

## 2026-11-08: scan profiles, saved scan parameters, raw output pane

- **Security → Scan profiles**: named nmap parameter sets (ports, version intensity 0-9, timing T1-T4, per-address
  timeout, note). Analyst or admin adds, changes and deletes them; any signed-in user reads them. A `default` profile
  (the previous fixed settings: common ports, light version probes, T3, 120 s) is created at start-up and cannot be
  deleted.
- The Posture form picks a profile; its port field is now an optional override. **Renew** reuses the scan's profile
  and ports.
- Each posture scan stores its profile, knobs and the exact nmap command line next to the raw nmap XML.
- A domain's page shows signed-in users a **Security posture** section: the latest result per address, its
  parameters and the raw nmap output in a collapsed, expandable pane. Anonymous visitors do not see it.
- Migration: new `posture_profiles` table and five `posture_scans` columns, added at start-up. Rollback: redeploy the
  previous build (the extra table and columns are ignored by it).

## 2026-11-08: security posture (stage 2)

- **Security → Posture**: pick an inventoried domain, then scan the **whole domain** or **one host name**. The scan
  takes the addresses of the domain's latest inventory scan, keeps those inside the posture scope (Settings: IP and
  country rules) and fingerprints each (nmap `-sT -sV`), matching the services' CPEs against the CVE database.
- Analyst or admin starts it, only from this page; an inventory scan never starts one.
- The **worker** runs the posture queue (one address at a time; respects *Pause scans*); the web process never
  probes a target. The scope is checked again when a queued scan starts.
- Results persist in the new `posture_scans` table with their parameters (ports), requester and the raw nmap XML.
  The table shows the latest result per address with **Renew**; each address expands to its services and CVEs.
- Dropping a domain drops its posture scans. IPv6 addresses are scanned with `nmap -6`.
- Migration: the table is created at start-up; nothing else changes.

## 2026-11-08: admin can drop a domain from the inventory

- An **admin** (only) sees a **Drop from inventory** button on a domain's page. It removes that domain and all of its
  scans, records and queued/old jobs from the database (user accounts, settings and scope are untouched), then
  returns to the overview. CSRF-checked; analysts and viewers do not see or reach it.
- Destructive actions now confirm in a **styled modal popup** (naming the domain) instead of the plain browser
  prompt; the same popup covers the other destructive buttons (delete user, reset two-factor, …).
- Reversible only by re-scanning the domain (the removed history is gone); no migration.

## 2026-11-08: internal scan mode (LAN zones, no external egress)

- `DOMIN_INTERNAL_ZONES` lists domain suffixes (e.g. `home.arpa,corp.example`) scanned as internal. A scan of a name
  under one of these zones: resolves only over `DOMIN_INTERNAL_DNS` (the LAN DNS server, e.g. the house resolver),
  discovers host names over that DNS alone (no crt.sh, no amass, no public resolvers), and does no RDAP owner
  look-up — so an internal scan makes no outbound internet request and never leaks internal names upstream.
- Names under a configured internal zone pass validation even when the suffix is otherwise private (so `home.arpa`
  hosts can be scanned); a special-use suffix that is not a configured zone stays rejected.
- Private/reserved addresses the lookup returns are kept and listed (labelled "Private/reserved"), as before — this
  change makes the internal lookups actually return them instead of public DNS answers.
- Reversible: unset `DOMIN_INTERNAL_ZONES` (scans go back to the public/external path); no data change.

## 2026-11-08: Settings tick-box to disable scan limits; nav keeps admin links

- The **Settings** page gains a **Disable scan limits** tick-box (under "Scan limits"). With it on, `POST /api/scan`
  skips every visitor limit (once-per-day, per-client hour/day caps, the daily total and the queue cap), so a domain
  can be re-scanned freely. Off by default; leave it off on an instance exposed to abuse. Also settable at start with
  `DOMIN_SCAN_LIMITS_OFF=1`.
- The signed-in navigation (Security, Dashboard, Settings, Users, account) now stays on the public pages too, instead
  of dropping to just an account link when you leave the admin views.
- Settings copy: the security posture scope is labelled as governing the Host fingerprint tool (now active), not "not
  active yet".
- Reversible: untick the box (or revert the commit); no data change.

## 2026-11-08: security portal (CVE look-up and host fingerprinting)

- A Security page (analyst or admin runs it; any signed-in user reads it). Look up the known vulnerabilities (CVEs)
  of a product version (by CPE, against NVD) or a package version (by ecosystem, against OSV.dev) — the same sources
  an infrastructure vulnerability watch uses, updated continuously upstream.
- Host fingerprinting: the Host tab runs an nmap connect scan (`-sT -sV`, no OS detection and no raw packets, so no
  extra privilege) of one in-scope address, then matches each open port's service CPEs against those sources and
  lists the CVEs per service. The target's resolved address must fall inside the security posture scope (Settings).
- Local CVE database: the instance keeps its own cache (`DOMIN_CVE_DB_MODE=own`, re-queried after
  `DOMIN_CVE_TTL_DAYS`) or reads a shared one read-only (`shared` + `DOMIN_CVE_DB_PATH`). `DOMIN_NVD_API_KEY` raises
  the NVD rate limit. nmap must be installed on the host; internet access (for `own` mode) may go through a proxy via
  the usual `HTTPS_PROXY` environment variable.
- Reversible: `deploy/install.sh` applies this in place and keeps the database, `/etc/domin.env` and certificates; to
  undo, redeploy the previous build.

## 2026-11-08: signed-in area (users, roles, two-factor, scope)

- The single admin password is replaced by user accounts with roles: viewer (reads the signed-in reports), analyst
  (also runs scans and tuning) and admin (also manages users and settings). An existing `admin_password` becomes an
  `admin` user automatically on the first start.
- Optional two-factor (TOTP, standard library) per user, with one-time recovery codes; an admin can require it per
  role in Settings. Second-factor step after the password at sign-in.
- Users page (admin): add, change role, reset password (one-time set-password link), reset two-factor, disable,
  delete; the last remaining admin is protected. Account page (every user): change password, enrol/replace or turn
  off two-factor, regenerate recovery codes.
- Settings page (admin): two separate scope guardrails, one per engine, each with its own live in-scope count, plus
  the per-role two-factor requirement.
  - Domain inventory scope: a domain/suffix allow and deny list that governs the domain scanner. A scan or refresh of
    an out-of-scope domain is refused at every entry point (web, CLI, scheduled refresh, auto-retry); this engine is
    never limited by IP or geolocation.
  - Security posture scope: IP range (CIDR) allow/deny lists and a per-country allow/deny pick-list built from the
    countries present in the inventory. Stored and validated now for the later posture engine; it never affects the
    domain scanner.
- Security tab: signed-in landing page for the planned vulnerability tools, with an authorised-use notice. No
  scanning yet.
- `DOMIN_ADMIN_IPS` is now an optional network allowlist in front of the whole signed-in area; empty means the
  sign-in alone governs access.
- CLI: `domin user-add|user-list|user-passwd|user-role|user-2fa-reset`; `admin-password` still sets the `admin`
  user's password.

## 2026-11-08: uninstall script

- `deploy/uninstall.sh` removes the services, code and nginx config (keeps the database and `/etc/domin.env`);
  `--purge` also deletes the data and the `domin` user. domin is now a clean install/uninstall package.
- Reinstall fix: `install.sh` now starts/enables nginx (`enable --now`) before reloading it. On a host where domin
  is nginx's only site, `uninstall.sh` stops+disables nginx, so a bare `reload` on the next install aborted the
  script (public site down while the app ran). The uninstall → reinstall cycle now completes cleanly.

## 2026-11-08: security hardening

- No built-in admin address: `DOMIN_ADMIN_IPS` is empty by default (no admin page); `install.sh --admin-ip` sets it.
  Existing `/etc/domin.env` files keep their value.
- Both services also refuse this server's own addresses and the `--deny` list (kept as `DOMIN_DENY_IPS` in
  `/etc/domin.env` for later runs).
- Sandbox additions: `UMask=0077`, `ProcSubset=pid`, `RemoveIPC`, no `@privileged` or `@resources` system calls.
- Headers: `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`; HSTS (one year) on the
  Origin CA (Cloudflare) HTTPS server.
- Filtered searches and CSV downloads run at most two at a time per web process; others wait up to 10 s, then 503.
- Daily limit for visitor scans from all clients together: `DOMIN_SCANS_PER_DAY_TOTAL` (500), tunable on the admin
  page.
- Admin password hashes use scrypt N=2^15; older hashes are replaced at the next sign-in.
- install.sh installs the exact package versions in `deploy/requirements.txt` and no longer upgrades pip.
- install.sh turns on daily security updates (unattended-upgrades, no automatic reboot) unless the host has its own
  apt setup or `AUTO_UPDATES=off`.
- `--firewall --ssh-from CIDRS`: SSH only from those networks.
- `pip install -e .` works (package list in pyproject.toml).
- SECURITY.md: privilege model, protections, reporting a vulnerability.
