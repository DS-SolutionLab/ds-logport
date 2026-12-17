# DS LogPort

**Syslog server with a web console, alert rules and Home Assistant notifications – in a single 12 MB container.**

![License: PolyForm Strict 1.0.0](https://img.shields.io/badge/license-PolyForm%20Strict%201.0.0-blue)
![Platforms: amd64, arm64](https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-informational)
![Languages: English, German](https://img.shields.io/badge/UI-English%20%7C%20Deutsch-informational)

DS LogPort collects syslog from routers, switches, access points, NAS systems and servers, stores it in SQLite and shows it in a fast web console that also works on a phone. Rules turn important messages into notifications. There is no database server, no agent and no build step, and everything after the first start is configured in the web interface.

[Deutsche Version](README.de.md) · [Manual](docs/en/manual.md) · [Changelog](CHANGELOG.md) · [Licensing](LICENSING.md)

![DS LogPort console with overview, hourly chart and live log feed](docs/images/console-en.png)

## Features

- **Receive** syslog over UDP, TCP and TLS: RFC 3164, RFC 5424 and RFC 6587 octet counting, plus an HTTP ingest endpoint
- **Search** with a live feed, filters for time, device, severity, text and log group, saved views and CSV/JSON export
- **Log groups** such as Security, Network, System and Applications, assigned by rules you can edit in the browser
- **Alert rules** with thresholds, time windows, cooldowns and a 24-hour preview; alarms when a device goes silent
- **Notifications** to Home Assistant or any HTTPS webhook, with retries and a delivery history
- **Accounts** with password and TOTP, optional OIDC single sign-on, admin and read-only roles, invitations and automatic logout
- **Operations**: daily backups, restore from the web interface, automatic database migrations and self-monitoring of disk space, database size, dropped messages, delivery and backups
- **Integrations**: REST API with scoped access keys and an MCP endpoint for AI assistants
- English and German interface, installable as a web app
- Static Go binary in a `scratch` image for amd64 and arm64, read-only file system, runs as a non-root user

## Quick start

You need Docker with Compose. Save this as `compose.yaml`:

```yaml
services:
  ds-logport:
    image: ghcr.io/ds-solutionlab/ds-logport:1
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 100
    mem_limit: 256m
    volumes:
      - logport-data:/data
    ports:
      - "127.0.0.1:18080:8080"   # web interface, see "HTTPS" below
      - "514:5514/udp"           # syslog UDP
      - "514:5514/tcp"           # syslog TCP
volumes:
  logport-data:
```

```sh
docker compose up -d
```

Open http://127.0.0.1:18080 and create the first administrator with an authenticator app. Until this is done, anyone who can reach the web interface could do it, so keep it on a trusted network. Store the recovery code in a safe place.

If port 514 is already in use on the host (for example by Synology Log Center), publish another port such as `5514:5514/udp` and point your devices to it.

**HTTPS:** for access from other computers, put DS LogPort behind a reverse proxy with HTTPS on the same host, for example the reverse proxy in Synology DSM or nginx. It must set the `X-Real-IP` header. Details: [Installation](docs/en/manual.md#1-installation).

## Connect devices

1. Point your devices to the host's IP address, port 514 (UDP or TCP).
2. Under **System → Reception**, enter the **Allowed senders** or use **Adopt known senders**. Messages from other addresses are discarded.
3. Devices appear under **Devices**. Names come from the syslog header or the sender address; you can give any IP address a fixed name there.

Test from a Linux machine:

```sh
logger --server 192.0.2.10 --port 514 --udp "Hello DS LogPort"
```

Supported formats and the exact parsing rules are described in the [manual](docs/en/manual.md#formats).

## Configuration

Everything except the listen addresses is set in the web interface and stored in the database: allowed senders, retention, notification target, single sign-on, access keys, users and log groups. Changes take effect without a restart, and you do not need to create tokens or secrets in advance.

| Variable | Default | Purpose |
|---|---|---|
| `HTTP_ADDR` | `:8080` | Web interface and API |
| `SYSLOG_ADDR` | `:5514` | Syslog over UDP and TCP |

Both are optional. Variables for TLS syslog, restricting first-time setup to certain networks and test environments are listed in the [manual](docs/en/manual.md#configuration).

All data, including the key that encrypts TOTP secrets and stored credentials, lives in the `/data` volume.

## Upgrade and backup

```sh
docker compose pull && docker compose up -d
```

Database migrations run automatically on startup. LogPort creates a backup every night and keeps the last 14 in the data volume; you can also create, download and restore backups under **System → Data**. Copy backups to another system to protect against hardware failure. See [Backup, upgrade and monitoring](docs/en/manual.md#6-backup-upgrade-and-monitoring).

## Security

- Every local account uses a password and TOTP. OIDC identities must be approved by an administrator.
- Sessions use HttpOnly cookies, changes require same-origin requests, and sign-in attempts are rate-limited.
- Access keys are shown once and stored only as hashes.
- The container runs read-only, without capabilities and as UID 65532.
- DS LogPort is built for private networks and has not had an external security audit. Do not expose it to the internet.

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Documentation

| Topic | Manual section |
|---|---|
| Installation, variables, reverse proxy | [Installation](docs/en/manual.md#1-installation) |
| Accounts, sessions, OIDC | [Sign-in and accounts](docs/en/manual.md#2-sign-in-and-accounts) |
| Syslog formats, TLS, device names | [Receiving syslog](docs/en/manual.md#3-receiving-syslog) |
| Filters, saved views, log groups, export | [Console](docs/en/manual.md#4-console) |
| Rules, webhooks, Home Assistant | [Rules and notifications](docs/en/manual.md#5-rules-and-notifications) |
| Backups, upgrades, self-monitoring | [Backup, upgrade and monitoring](docs/en/manual.md#6-backup-upgrade-and-monitoring) |
| REST API and MCP | [Interfaces](docs/en/manual.md#7-interfaces-rest-and-mcp) |
| Common problems | [Troubleshooting](docs/en/manual.md#8-troubleshooting) |
| Known limits and measured throughput | [Limits](docs/en/manual.md#9-limits) |

## Development

Builds and tests only need Docker and Python 3.

```sh
docker build -t ds-logport:dev .                      # runs go vet and the Go tests
docker compose -f deploy/compose.yaml up -d --build   # local instance on 127.0.0.1:18080
python3 test/integration/restore.py                   # backup and restore end to end
python3 test/integration/transports.py                # TLS, ingest and token isolation
python3 test/integration/incidents.py                  # MCP rule preview and delivery flow
python3 test/integration/language.py                  # server texts in English and German in the browser
python3 test/load/load.py                             # throughput and latency
```

| Path | Content |
|---|---|
| `cmd/ds-logport/` | Entry point |
| `internal/app/` | Syslog receiver, storage, API, accounts, rules, MCP |
| `web/` | Web interface without a build step, embedded into the binary |
| `deploy/` | Docker Compose file for local development |
| `scripts/` | Build helpers: third-party notices, SBOM and license policy |
| `test/` | Integration, load and translation tests |
| `docs/` | Manual in English and German |

More tests and the release pipeline are described in [Development and tests](docs/en/manual.md#10-development-and-tests). Bug reports and feature requests are welcome as GitHub issues; please read [CONTRIBUTING.md](CONTRIBUTING.md) before sending code.

## License

DS LogPort is source-available under the [PolyForm Strict License 1.0.0](LICENSE). It is not open source.

- **Free** for personal use and for non-profit organisations, education, public research and government institutions.
- **Commercial use** requires a license from DS-SolutionLab.

Details in [LICENSING.md](LICENSING.md). Contact: info@ds-solutionlab.de · https://ds-solutionlab.de/

© 2026 Daniel Schwerdtfeger, DS-SolutionLab
