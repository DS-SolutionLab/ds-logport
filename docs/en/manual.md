# DS LogPort – Manual

[Deutsche Version](../de/handbuch.md) · [Back to overview](../../README.md)

This manual describes the installation, operation and interfaces of DS LogPort in detail. For a quick start, the [overview](../../README.md) is enough.

## Contents

1. [Installation](#1-installation)
2. [Sign-in and accounts](#2-sign-in-and-accounts)
3. [Receiving syslog](#3-receiving-syslog)
4. [Console](#4-console)
5. [Rules and notifications](#5-rules-and-notifications)
6. [Backup, upgrade and monitoring](#6-backup-upgrade-and-monitoring)
7. [Interfaces: REST and MCP](#7-interfaces-rest-and-mcp)
8. [Troubleshooting](#8-troubleshooting)
9. [Limits](#9-limits)
10. [Development and tests](#10-development-and-tests)

## 1. Installation

Prebuilt images for amd64 and arm64 are available at `ghcr.io/ds-solutionlab/ds-logport`. The tag `1` follows all 1.x versions, `1.0` only the bug fixes of 1.0, and `1.0.0` stays fixed. The Compose file from the [Quick start](../../README.md#quick-start) is the recommended basis; it also works unchanged in Arcane, Portainer or Synology Container Manager.

To build from source, the template `deploy/compose.yaml` starts LogPort with Docker Compose. It publishes the web interface and syslog on loopback only.

```sh
docker compose -f deploy/compose.yaml up -d --build
```

Open http://127.0.0.1:18080 and create the first admin account right away. As long as no account exists, anyone with access to the web interface can set up the first administrator. Until then, restrict access to trusted devices. The first setup that completes successfully blocks any further initial setup.

### Configuration

Everything else is configured in the web interface under **System** and stored in the database: allowed syslog senders, retention, notifications (Home Assistant or a custom HTTPS URL) and access keys. You assign device names under **Devices** and manage accounts under **Users**. Changes take effect immediately without a restart. You do not need to create any keys or tokens.

The System page groups configuration into **Reception**, **Data** and **Access**, refreshes its live health summary every 30 seconds and remembers the active main and System section after a reload. It warns before unsaved form changes are discarded. On small screens, the section navigation becomes a compact horizontal bar.

| Variable | Purpose |
|---|---|
| HTTP_ADDR | Bind address for web and API, default :8080. With host networking, set it to loopback, e.g. 127.0.0.1:18080. |
| SYSLOG_ADDR | Shared bind address for TCP and UDP, default :5514. With host networking, restrict it to a LAN IP. |

Both variables are optional. Only for special cases:

| Variable | Purpose |
|---|---|
| SYSLOG_TLS_ADDR, SYSLOG_CERT_FILE, SYSLOG_KEY_FILE | Additional syslog listener with TLS, see [TLS](#tls) |
| SETUP_CIDRS | Allowed source networks for the initial setup. Empty allows all clients that can reach the server. |
| ALLOW_HTTP_WEBHOOK | Only the value 1 allows unencrypted HTTP as a notification destination, in an isolated test network |

The data key for TOTP secrets, the OIDC client secret and the stored notification destination is in /data/.logport-key. LogPort creates it on first start. The /data volume therefore contains everything needed for backup and restore.

### HTTPS and reverse proxy

LogPort detects a local reverse proxy automatically: for connections from loopback, the address in `X-Real-IP` counts as the client address for the login rate limit and SETUP_CIDRS. The proxy must therefore always set and overwrite this header itself, as the reverse proxy rules in Synology DSM and nginx with `proxy_set_header X-Real-IP $remote_addr` do. For connections from other addresses, LogPort ignores the header. As a result, processes on the same host that reach the listener directly are treated as trusted.

For iOS, serve the root domain through a trusted HTTPS reverse proxy on the private network and add it to the home screen in Safari. Manifest and icons are included. A service worker keeps the static app shell available while offline, but logs, settings and actions still require the server and no log data is cached. Web push is not provided. The view refreshes every four seconds.

## 2. Sign-in and accounts

On first access, the interface guides you through setting up the first administrator account. Until then, any client that reaches the interface can perform this setup; SETUP_CIDRS restricts this to specific networks. Use it only on a private network over HTTPS or locally on loopback. After choosing the username, confirm the account within five minutes with an authenticator app, a password of at least twelve characters and a six-digit TOTP. Store the recovery code separately. Back up the file /data/.logport-key permanently together with the volume and never store it in Git.

You can replace a lost authenticator with your password and recovery code. Only a successful completion replaces the old code and the second factor. This procedure requires that you know the password. Under “Forgot password?”, a valid recovery code together with a fresh TOTP resets the password. The previous recovery code and existing sessions expire. Store the new code separately. The normal login accepts only password and TOTP. For emergencies, you can set up a second administrator.

Under **Users**, administrators can invite more admin or read-only accounts and delete other accounts. Invitations expire after 15 minutes and on a restart. All local users can change their password with their current password and a fresh TOTP.

### Sessions and automatic logout

Sign-ins persist across page reloads and restarts. A random HttpOnly cookie identifies the server-side session; the database stores only its hash. With HTTPS, the cookie is also `Secure`. `SameSite=Lax` protects together with the origin check. Under **System → Sign-in**, you can set the automatic logout after inactivity to between 1 and 10080 minutes (default 480 minutes). Clicks, keyboard input, touch and scrolling count as activity; automatic refreshes do not. Signing out, deleting an account and changing a password revoke the affected sessions. Changes to the timeout also apply to existing sessions. Access keys remain separate from user sign-in. See also [Login rate limit](#login-rate-limit).

### Single sign-on with OIDC

Optionally, you can set up an OIDC provider under **System → Single sign-on (OIDC)**. Local accounts with password and TOTP remain available as emergency access. You need the HTTPS issuer or well-known URL, the client ID and, depending on the provider, a client secret. LogPort stores the secret encrypted in `/data` and does not display it again. A well-known URL is normalized to the issuer; the form shows the full discovery address and whether a secret is stored. You must enter the displayed HTTPS redirect URL at the provider. Synology SSO Server, Entra ID and Keycloak are intended as standards-compliant providers; you must test each specific provider configuration.

LogPort uses the authorization code flow with PKCE S256, state, nonce and a signed ID token. The provider must support discovery, HTTPS and PKCE S256. An administrator must explicitly approve each OIDC identity in advance by its stable `sub` claim, with the read-only or admin role. A user who authenticates successfully but is not approved yet sees their subject on the sign-in page so they can pass it on to the administrator. Other SSO errors also appear there as a readable message in the interface language. LogPort does not automatically use an email address or a display name as the identity. Removing an approval revokes its active sessions. Signing out of LogPort ends only the LogPort session, not the central SSO session at the provider.

If the token exchange fails, the interface and the server log show an error code from a limited set, with the HTTP status if available. They do not output raw provider responses, authorization codes or tokens. Synology SSO Server has been tested in practice; Entra ID and Keycloak have not been tested yet.

### Login rate limit

Sign-in, registration, password change and recovery allow 20 requests with a valid username per client address in a 60-second window, even if they succeed, plus 300 such requests per minute in total. Status, sign-out and user management do not count. If the limit is exceeded, LogPort responds with HTTP 429; devices behind the same NAT share the limit. The counters are kept in process memory and reset on restart. At most 4096 source addresses can be active at the same time; at full capacity, new addresses are rejected with HTTP 503 until a window expires. A proxy on another host without a local proxy in front of LogPort appears as a single client address.

## 3. Receiving syslog

The example file `deploy/compose.yaml` publishes loopback ports only. For real senders, publish a specific LAN address, configure the firewall and enter the allowed senders under **System → Reception**. LogPort drops messages from other senders silently and without counting them. Check source addresses after NAT. UDP is lossy, and sender information can be spoofed. TCP is line-based and supports octet counting for messages with a PRI prefix, up to 65535 bytes per counted message. TLS is optional.

### Formats

LogPort stores every message as raw text and extracts only the severity and the device name from it. Invalid UTF-8 is replaced with �; trailing line breaks and null bytes are removed.

| Input | Detection |
|---|---|
| PRI `<0>` to `<191>` | Severity is PRI modulo 8. Without a valid PRI, the message appears as RAW. |
| RFC 5424: `<PRI>1 TIME HOST APP PROCID MSGID SD MESSAGE` | HOST becomes the device name, also as an IPv6 address. NILVALUE `-` is allowed for time and host; the sender address then applies. The list hides structured data and BOM; the raw text remains complete. |
| RFC 3164: `<PRI>Mmm dd hh:mm:ss HOST TAG: MESSAGE`, also with an RFC 3339 timestamp as used by rsyslog | HOST becomes the device name. If a tag such as `sshd[42]:` or `kernel:` follows directly, the sender address applies. |
| LANCOM `PACKET_INFO` without header | Vendor heuristic: name from the field `Dst: … {Name}`. |
| Everything else | Sender address as device name. |

An IP alias under **Devices** takes precedence over any detection and applies to future messages; existing events remain unchanged. The timeline, filters, retention and alerts always use the server's receive time, because device clocks are often wrong and RFC 3164 timestamps carry neither year nor time zone. If the header contains a timestamp with a time zone (RFC 5424 or RFC 3339), the detail view shows it as device time and points out the wrong clock if it deviates by one minute or more.

UDP: one datagram is one message. TCP and TLS: octet counting according to RFC 6587 (`LENGTH <PRI>…`, at most 65535 bytes) or end of line as the delimiter; if the counted content does not start with `<`, line framing applies. Oversized or truncated frames close the connection and count as dropped. LogPort does not merge multi-line messages or messages split across several packets.

### TLS

Optional TLS listener via SYSLOG_TLS_ADDR, SYSLOG_CERT_FILE and SYSLOG_KEY_FILE. Mount the certificate chain and the private key so that UID 65532 can read them, and publish the additional TCP port in the Compose project. TLS 1.2 or later with a server certificate. No mTLS. Secure existing plaintext ports separately.

### Devices and names

**Devices** shows at most 1000 sender/device combinations. An IP alias overrides the name for future messages; the history remains unchanged. Rules and monitoring use the name. With NAT or log relays, do not set a shared IP as an alias.

## 4. Console

The **Overview** shows key figures and an hourly chart of the last 24 hours across all devices. Clicking one of the ten most frequent senders filters the event list.

The selected main section and the overview's collapsed state are remembered in the browser and restored after a reload. On small screens, the overview starts collapsed so the live logs remain immediately reachable.

### Filters and views

Under **Events**, you filter messages by time range, device, severity, text and group. You can sort by newest or oldest messages, set absolute “From”/“To” times and save filter views per user. Load more messages with “Load older”. “Pause” stops the automatic refresh; “Single line” reduces the line spacing and is stored locally in the browser.

Clicking a message opens its details and pauses the live feed. The details show the receive time, the device time if available, severity, group and sender, and offer “Copy”, “Only this sender” and “Create rule”.

### Log groups

Every message belongs to exactly one group. The defaults are “Security”, “Network”, “System”, “Applications” and “Other”. Under **System → Log groups and detection rules**, you can rename, color, delete and create groups; only “Other” always remains as the catch-all group. Assignment uses text rules: each rule is a substring that must occur in the raw text or the device name (case-insensitive for ASCII letters). If several rules match, the oldest wins; if none matches, “Other” applies. Changes also reassign existing messages. Deleting a group removes its rules and reassigns the affected messages.

### Export

The export provides CSV or JSON, either for the loaded rows or for all matches of the filter. With more than 10,000 matches or 16 MiB of content, the server rejects the request with HTTP 413 instead of returning an incomplete file. For larger amounts of data, narrow the filter or the time range. JSON preserves the raw text; CSV protects against typical spreadsheet formulas.

## 5. Rules and notifications

By default, a search pattern is a substring. regex enables Go regular expressions. Both variants are case-insensitive. severity is the highest permitted numeric level (0 to 7, −1 for all). Unknown priorities match only with −1. threshold is the number of matches per device (1–1000), window the rolling time window (1–86400 seconds). The cooldown period starts when the rule fires. Changes reset the rule's match window and cooldown. paused stops new triggers. If you set up a webhook later, LogPort does not resend earlier local alerts.

The failed sign-in template (“Template: failed sign-ins”) detects typical sign-in failures from NAS devices, network devices, Dropbear and SSH. Initially it applies to all devices. Before saving, narrow the device selection and check the preview. New rules apply only to future events. An SMTP error message containing “authentication failed” alone does not trigger this template. Administrators can acknowledge an incident, mute a rule for one hour and manually requeue failed webhook deliveries. A retry requires an active webhook destination and the original event. Acknowledging does not change delivery; muting suppresses new triggers, but not deliveries that are already pending.

### Rule options

| Option in REST and MCP | Behavior |
|---|---|
| device_regex | Checks the entire device name against a case-sensitive Go regular expression. Example: `(AP-.*)&#124;(SW-.*)` |
| shared | All matching devices share the match window and the alert interval. The alert names the device that triggered it. |
| quiet | Only with threshold 1. Fires immediately on the first match. Each match restarts the quiet period (cooldown). After it expires, the next match fires again. If matches continue, a reminder follows on the next match after seven days. |

All three options are off by default. The state survives restarts. The preview starts at the beginning of the 24-hour window without any previous alert state.

### Device monitoring

Optional monitoring checks the last message of a device every minute. Use it only for devices that send regularly. After the configured period, an alert follows (silent), and when the device returns, an all-clear (recovered). To remove monitoring, set it to 0 minutes.

### Webhook

The webhook sends a JSON POST with event=alert, rule, device, message (by default the complete raw message), severity (0–7, unknown −1), timestamp (UTC receive time) and id (event ID). HTTP 2xx counts as success. No redirects. Retries with increasing intervals of up to one hour; hourly cleanup after 48 failed attempts. At most one delivery per second. With 10,000 pending entries, further alerts are dropped. Duplicate delivery is possible. When you change the destination, pending entries go to the new destination, so let the queue drain first. When you turn the webhook off, pending entries are dropped and marked as local in the alert history. You set the destination and the “Include log text” option under **System → Notifications**; if unchecked, message contains the rule name instead of the raw message. “Notification language” (German or English) sets the language of operations and device notifications and of the test message; your own rule names and raw messages stay unchanged. New installations use the language in which the first admin account was created; existing installations keep sending in German. The interface always shows the alert history, health status and audit log in the selected interface language.

### Home Assistant

For Home Assistant, select “Home Assistant” under **System → Notifications** and enter the HTTPS address of the instance. “Generate template” creates a random webhook ID and a YAML automation in the browser. Paste it into Home Assistant as a new automation, save it there, and then save in LogPort. Alternatively, “Custom URL” accepts any HTTPS destination. The destination is stored encrypted; afterwards, the interface shows only its origin. The “Send test” button sends only after confirmation. The destination must accept internal POST requests under /api/webhook/. The generated template reports within Home Assistant without configuring smartphone push. Keep the webhook ID and the template secret. The alert history shows the last 100 triggers.

## 6. Backup, upgrade and monitoring

**System** shows the database status, free storage, dropped messages and the webhook queue. LogPort creates a local ZIP archive with a consistent SQLite snapshot and the data key daily at 02:00 UTC and on demand; at most 14 archives are kept in `/data/backups`. The archives contain all logs and the secret data key in plain text: store them separately and confidentially. Because they are on the same volume, they **do not replace an external NAS backup**. An administrator can download an archive or restore it after confirmation. The server checks the archive, key and database, stages the restore and restarts the container through its restart policy. Data collected since the backup was taken is lost. Without a restart policy, restoring from the UI does not work. After the restart, check the data and sign-in.

You can revoke active sessions individually in the **System** area. The “Audit log” shows the last 100 successful changes made through the protected API, with time, user and path; password and sign-in actions and changes made through MCP are not part of this log. If the log cannot be written after a successful change, an error appears in the server log. It is not a tamper-proof audit trail.

### Self-monitoring

LogPort checks itself every minute and reports problems without further configuration under **System** and through the configured notification destination as the device “DS LogPort”:

- less than 1 GiB or 5 % free storage under /data
- database filled to at least 90 % of its limit
- dropped messages in the last 15 minutes
- a webhook delivery with at least five failed attempts, or 1000 pending deliveries
- a failed automatic backup, or no backup in the last 26 hours

LogPort reports only when a problem occurs and when it is resolved (webhook events `ops_problem` and `ops_recovered`). `GET /api/v1/health` returns the open issues under `problems`; `ok` is then false.

### Upgrades

Before an upgrade, read the changes in the [CHANGELOG](../../CHANGELOG.md). With the tag `1`, `docker compose pull && docker compose up -d` fetches the latest 1.x version; in Arcane or Portainer, pull the image again and redeploy the project. A new major version (2.x) must be entered in the tag deliberately.

The database carries a schema version. If a new version requires a change, LogPort first creates a backup automatically at startup and runs each step in its own transaction. A database with a newer schema version does not start with older software, and restore rejects backups from a newer version. To go back to an older version: stop the container, extract the backup from before the upgrade into /data (`logpulse.db` and `.logport-key`, owner UID 65532) and start the older image.

### Migrating from 0.5 and 0.6

Older installations could be configured with ADMIN_TOKEN, READ_TOKEN, MCP_WRITE_TOKEN, INGEST_TOKEN, WEBHOOK_URL, HA_ORIGIN, WEBHOOK_REDACT, SYSLOG_CIDRS and DEVICE_MAP (each also with the suffix _FILE). On the first start of 0.6, LogPort imports these values once, as long as the database does not yet contain its own setting. The log lists the imported variables. After that, you can remove them, including secret mounts, from the container configuration; the web interface is authoritative.

- ADMIN_TOKEN is written to /data/.logport-key if the file does not exist yet. If an existing file differs, ADMIN_TOKEN remains authoritative and must stay set.
- The three tokens appear as access keys named “… (Container)” under **System** and continue to work unchanged. You can revoke them there; a revocation persists even if the variable is still set.
- WEBHOOK_URL, or HA_ORIGIN together with the previously stored Home Assistant ID, becomes the notification destination. WEBHOOK_REDACT=1 unchecks “Include log text”.
- SYSLOG_CIDRS becomes the list of allowed senders.
- DEVICE_MAP becomes IP aliases under **Devices**, unless an alias already exists for the address. An alias applies to all future messages from that address, including messages with a detected host name.
- On the first start with version 0.7 or later, the sessions that versions up to 0.6 kept only in memory are ended once.

## 7. Interfaces: REST and MCP

Scripts, Home Assistant and AI assistants use access keys. Administrators create them under **System → Access keys** with a name and a permission; the key is shown exactly once and stored only as a SHA-256 hash. At most 50 active keys. The list shows the last use (accurate to five minutes); revoking takes effect immediately. The web interface does not need a key. Requests send the key in the header `Authorization: Bearer KEY` and use JSON. The static interface is publicly readable.

| Permission | Allows |
|---|---|
| Read · REST and MCP | GET /api/v1/events, /api/v1/stats and /api/v1/devices, plus MCP with search_logs, log_stats and preview_rule |
| Read and create rules · MCP | MCP as with Read, plus create_rule. No REST access |
| Submit messages · REST | Only POST /api/v1/ingest |

| Method and path | Result |
|---|---|
| GET /api/v1/events?q=down&device=AP-Test&limit=30&before=500 | Descending IDs before the given ID. All parameters optional. At most 100 rows. SQLite substring search, case-insensitive for ASCII |
| GET /api/v1/stats | devices, total for the last 24 hours, pending and webhook |
| POST /mcp | Stateless Streamable HTTP via the official Go SDK. For server-side clients without Origin, with a static bearer header |

The web interface manages rules, settings, keys and accounts through an administrator's signed-in session; access keys have no access to these. MCP provides search_logs (filters as for events), log_stats and preview_rule, and with the “Read and create rules · MCP” permission also create_rule. Example for preview and creation:

```json
{"name":"VPN down","device":"AP-Test","match":"vpn: down","cooldown":300}
```

An empty device means all devices. Literal, case-insensitive match. cooldown is given in seconds and by default applies per device and rule (10 to 86400). The preview counts matches and simulated triggers for the last 24 hours. At most 100 rules. Before create_rule, the client must check the parameters and obtain the user's consent. The server does not enforce this confirmation. Logs and device names are untrusted. MCP transfers potentially confidential data to the client. Use only approved clients.

- GET /api/v1/stats contains 24 consecutive hourly intervals up to window_end (Unix seconds), oldest first. hours counts all entries and hour_errors the subset with severity 0 to 3. errors is their sum. unknown counts events without a detected priority.
- GET /api/v1/events also supports level, source, since and until (Unix seconds). GET /api/v1/devices returns sender statistics.
- POST /api/v1/ingest requires an access key with the “Submit messages · REST” permission. Body up to 65535 bytes as raw text or as a JSON object with the optional fields device and severity (0–7). The complete JSON text is preserved. The key authorizes submission only.
- When signed in as an administrator, the web interface also uses /api/v1/rules, /api/v1/rules/preview, /api/v1/incidents, /api/v1/watch, /api/v1/settings, /api/v1/alias, /api/v1/keys and /api/v1/test. These paths are not a stable interface for scripts.

## 8. Troubleshooting

| Symptom | Cause and solution |
|---|---|
| No messages arrive | Check the port forwarding in the Compose project (host port to 5514 in the container, UDP and TCP separately). Check the firewall of the host and the NAS. Under **System → Reception**, check the allowed senders: messages from other addresses are dropped without being counted. Send a test message with `logger --server HOST --port 514 --udp test`. |
| A device appears under its IP address or with the wrong name | The device does not send a host name that LogPort can evaluate (see [Formats](#formats)). Under **Devices**, assign a name to the address; it applies to future messages. |
| Operational problem “Messages are being dropped” | Messages could not be stored, for example because the storage is full, the database is full, or TCP frames were too large or truncated. Check the container's server log. |
| Sign-in returns HTTP 429 | The [login rate limit](#login-rate-limit) was reached. Wait one minute. |
| Authenticator lost | Set up a new second factor with your password and recovery code, see [Sign-in and accounts](#2-sign-in-and-accounts). Without a recovery code, another administrator can delete the account and invite it again. |
| OIDC: “This SSO identity has not been approved yet” | An administrator approves the displayed subject under **System → Single sign-on (OIDC)**. |
| OIDC: “SSO sign-in failed (invalid_client …)” or “(invalid_grant …)” | Compare client ID, client secret and redirect URL at the provider with the values under **System → Single sign-on (OIDC)**. |
| Notifications do not arrive | Check the delivery status in the alert history; you can resend failed deliveries there. Check the destination with “Send test” under **System → Notifications**. From five failed attempts on, LogPort also reports the operational problem “Notifications are not being delivered”. |
| Container does not start: `existing accounts require original data key` or `invalid data key` | `/data/.logport-key` is missing or does not match the database. Restore the file from the backup that belongs to the database. |
| Container does not start: `database schema version … is newer than this DS LogPort release supports` | An older image was started on a newer database. Use the newer image or restore the backup from before the upgrade, see [Upgrades](#upgrades). |
| Restore through the interface hangs | The container needs a restart policy such as `restart: unless-stopped`. Start the container manually; the prepared restore is applied at startup. |

## 9. Limits

- No complete syslog parser, only the detection described under [Formats](#formats).
- SQLite under /data. Hourly deletion after 30 days by default, configurable under **System** (1–3650 days). Upper limit of 524288 pages (typically 2 GiB without WAL). LogPort reports low storage itself (see [Self-monitoring](#self-monitoring)). When the database is full, logs can be lost. The app does not encrypt the database. Protect the volume.
- Built for operation on a private network, not for direct access from the internet. No external security audit has been carried out. Not a replacement for tamper-proof storage.
- UDP messages that the kernel drops under overload never reach LogPort and therefore do not appear as “dropped”. If you cannot accept losses, send via TCP.
- Sender addresses of UDP messages can be spoofed. The list of allowed senders filters messages but does not replace authentication. With TCP and TLS, the connection handshake prevents spoofed sender addresses; the ingest endpoint requires an access key.

### Performance

Measured with `test/load/load.py` (see [Tests](#tests)) on a Mac with Apple silicon (arm64) under Docker Desktop. LogPort ran with the limits from `deploy/compose.yaml` (256 MiB RAM, 100 processes) and ten alert rules; the sender ran in a separate container on the same Docker network. During each phase, a client continuously queried the event list, text search and statistics.

| CPU | Phase | Sent | Stored | Loss | API p95 | Max. memory |
|---|---|---:|---:|---:|---:|---:|
| 2 | UDP 2,000/s, 20 s | 40,000 | 40,000 | 0 % | 32 ms | 31 MiB |
| 2 | TCP at full speed, ≈ 7,500/s | 500,000 | 500,000 | 0 % | 189 ms | 34 MiB |
| 1 | UDP 4,000/s, 10 s | 40,000 | 40,000 | 0 % | 17 ms | 43 MiB |
| 1 | TCP at full speed, ≈ 7,700/s | 50,000 | 50,000 | 0 % | 72 ms | 44 MiB |
| 1 | UDP 8,000/s, 10 s | 80,000 | 74,928 | 6.3 % | 62 ms | 44 MiB |

With one core, LogPort accepted 4,000 UDP messages per second without loss and about 7,700 per second via TCP. With two cores, 500,000 messages via TCP ran for just over a minute without loss. Home and small business networks are usually far below that. Including indexes, one message takes about 250 bytes, so the 2 GiB database limit is enough for about eight million messages. The overview statistics become slower as the number of messages in the last 24 hours grows (189 ms at 500,000). NAS processors are often slower than the test machine; for reliable figures, repeat the test on the target hardware.

## 10. Development and tests

### Project structure

| Path | Content |
|---|---|
| `cmd/ds-logport/` | Entry point |
| `internal/app/` | Application: syslog reception, storage, API, sign-in, rules, MCP |
| `web/` | Web interface without a build step, embedded into the binary |
| `assets.go` | Embeds `LICENSE` and `web/` |
| `deploy/` | Docker Compose template for local development |
| `scripts/` | Build helpers: third-party licenses, SBOM and license check |
| `test/integration/` | Integration tests with Docker and a browser |
| `test/load/` | Load test |
| `test/i18n/` | Translation check |
| `docs/` | Manual in German and English, screenshots |
| `.github/workflows/` | Build on every push, release on version tags |

### Tests

The Dockerfile runs `go vet` and the Go tests. GitHub Actions builds AMD64 and ARM64, generates a CycloneDX SBOM per architecture and runs the restore test on both platforms. Transport, incident, browser-language and smoke tests run on the AMD64 build. For the local integration test with Python, Playwright, Chrome and Docker:

```sh
docker build -t ds-logport:dev .
python3 test/integration/smoke.py
```

The test uses temporary containers and synthetic data. It deliberately starts LogPort with the older variables READ_TOKEN, MCP_WRITE_TOKEN and WEBHOOK_URL and thus also checks that they are imported. It covers MCP, UDP/TCP, webhook, initial setup, text rendering and four window widths. WEBKIT=1 uses WebKit instead of Chrome. GitHub Actions runs it on the AMD64 build. For TLS and ingest, there is `python3 test/integration/transports.py` with OpenSSL. `python3 test/integration/restore.py` tests backup and restore with a real container restart and needs only Python and Docker. Restore runs on both architectures; transport runs on AMD64. `node test/i18n/check.mjs` checks that every UI text has an English translation and that every text the server stores (operations and device alerts, audit log) appears in English exactly as in the notification. `python3 test/integration/language.py` checks this in the browser: it creates these messages, SSO and API errors and reads them from the UI in English and German. It needs only Python and Docker, takes about four minutes and runs on AMD64.

The load test `LOGPORT_IMAGE=ds-logport:dev python3 test/load/load.py` also needs only Python and Docker. It starts LogPort with the Compose limits, creates rules, sends synthetic messages from a second container and reports sent and stored messages, loss, API latency and memory usage per phase. You can set rates, duration, CPU limit and number of rules with environment variables (see the header of the file).

The isolated integration test `LOGPORT_IMAGE=ds-logport:dev python3 test/integration/incidents.py` uses a locally built image and a temporary Python container as the receiver. It checks paused MCP rule creation and activation, the template, the MCP preview, the aggregation of matches and the suppression of raw messages. It runs in GitHub Actions on AMD64.

### Releases

A tag `vX.Y.Z` starts `.github/workflows/release.yml`. The workflow aborts if the tag does not match the constant `version` in `internal/app/writer.go` or if the CHANGELOG has no section `## [X.Y.Z]`. It then builds and tests on native amd64 and arm64 runners, publishes a multi-arch image at `ghcr.io/ds-solutionlab/ds-logport` with the tags `X.Y.Z`, `X.Y`, `X` and `latest`, and creates a GitHub release with the SBOMs and the CHANGELOG section. Pre-releases such as `1.1.0-rc.1` get only their own tag and are marked as pre-releases. No additional secrets are needed; the package must be set to public once in the organization's package settings.

### License check and third-party components

LICENSE, LICENSE.sha256 and the full license text in the binary and under /LICENSE in the image belong together. GitHub Actions and Docker verify the SHA-256 checksum. Adopt changed terms only after a deliberate review, with a new checksum. This does not retroactively protect old commits. Before a release, also review the history and the rights to third-party components.

For compatibility reasons, the database file is still named `logpulse.db`. Under `/THIRD_PARTY.txt`, the image contains the license texts of the Go runtime, the Go modules, the statically linked musl library, the CA certificate bundle, SQLite and the Inter typeface. `scripts/sbom.py` adds these components to the SBOM and fails the CI build if a component has no license or a license that is not approved. Licensing model: see [LICENSING.md](../../LICENSING.md).
