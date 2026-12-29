=== WordGate Security ===
Contributors: wordgate
Tags: security, firewall, malware scanner, two-factor authentication, brute force
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Open-source WordPress security: firewall, malware & integrity scanner, brute-force protection and two-factor authentication. No paid tiers, no account.

== Description ==

WordGate protects your site with:

* **Web application firewall** that runs before WordPress (via auto_prepend_file), blocking SQL injection, XSS, file inclusion, code injection, malicious uploads and scanners. Includes rate limiting, IP/CIDR blocking and learning mode.
* **Scanner**: core and plugin files checked against official wordpress.org checksums, known-vulnerability lookups, malware signatures, PHP in uploads, configuration checks, and one-click verified restore.
* **Login security**: brute-force lockouts enforced by the firewall, generic login errors, banned usernames.
* **Two-factor authentication**: TOTP with any authenticator app, recovery codes, and per-role enforcement.
* **Hardening**: XML-RPC control, user-enumeration blocking, security headers, file editor lock.

All rules and signatures are open source. No data leaves your site except checksum and vulnerability lookups (component slugs only, which can be disabled).

== Installation ==

1. Upload the `wordgate` folder to `/wp-content/plugins/` and activate it.
2. Go to WordGate → Firewall and set up extended protection.
3. Turn on 2FA from your profile page.
4. Run your first scan from WordGate → Scan.

== Frequently Asked Questions ==

= I locked myself out =

Create an empty file named `disable-waf` in `wp-content/wordgate/`, or run `wp wordgate unblock <ip>`. For 2FA, run `wp wordgate 2fa reset <user>`.

= My site is behind Cloudflare =

Set "Client IP comes from" to CF-Connecting-IP and add Cloudflare's IP ranges to "Trusted proxy IPs".

== Changelog ==

= 0.2.0 =
* Firewall: added pure-PHP libinjection-style SQL tokenizer and rule 1006 (`type: sqli`) covering 1,614 SQLi payloads with 0 false positives on 513 benign samples (#2).
* Firewall: added Ed25519-signed security feed updater with downgrade protection, atomic snapshots, WP-CLI support, and automated GitHub Actions publishing (#1).
* Firewall: added Apache 2.2/2.4 uploads PHP execution blocking with Nginx snippet and live self-test probe (#8).
* Scanner: added resumable cursor-paginated database content scan for posts, comments, and options (including `siteurl`/`home` tampering checks) (#3).
* Scanner: added suspicious and hidden administrator account detection (direct DB vs `get_users()` diff, `pre_user_query` hook inspection, baseline snapshots) (#4).
* Login: added breached & common password protection with local list and HIBP k-anonymity range API (#7).
* Login: added per-IP and per-user password reset rate limiting with generic confirmation responses (#6).
* Operations: added tamper alerts and WAF heartbeat monitoring (deactivation, WAF removal, kill switch, admin creation, settings changes) (#5).
* Security: fixed 2FA pre-verification cookie/session bypass, SQL comment WAF bypass, XML-RPC multicall rule 7002, >64 KB JSON & `PATH_INFO` bypasses, `wp_die()` status codes, transient leak, Nginx data-dir exposure, `IpUtil` mapped CIDR handling, `drainLog` remainder preservation, stub cleanup, `allow_rules` validation, and atomic file restore (#37–#52).

= 0.1.3 =
* Scanner: an up-to-date free plugin is no longer flagged for vulnerability records that only have a premium-edition fix (e.g. UpdraftPlus 1.26.16).
* Scanner: vulnerabilities recorded as affecting "up to and including" a version are treated as fixed in a later release, not as unfixed.

= 0.1.2 =
* Security: application-password (REST API / XML-RPC) logins now count toward brute-force lockouts, are refused from locked-out IPs, and no longer reveal whether a username exists.
* Scanner: one finding per vulnerable plugin/theme with a table of its vulnerabilities, readable titles, CVSS-based severity (unrated entries no longer default to high) and a correct target version.
* Scanner: refreshes stale update data so outdated plugins are reported; warns when update checks fail.
* Scanner: unknown files in the site root are low severity and show size, date and SHA-256.
* API: status includes update-check diagnostics, must-use plugins and drop-ins.

= 0.1.1 =
* New: read-only REST API (wordgate/v1) for remote diagnostics.
* New: "WordGate Auditor" role for use with application passwords.
* Activity log can be filtered by time (since).

= 0.1.0 =
* First release.
