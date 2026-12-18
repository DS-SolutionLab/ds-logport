# Changelog

All notable changes to DS LogPort. Versions follow [Semantic Versioning](https://semver.org/). Container images are published as `ghcr.io/ds-solutionlab/ds-logport:<version>`.

## [1.0.5] - 2026-12-18

### Changed

- Redesign the System settings page with a live status overview, persistent section navigation, clearer grouped cards and a responsive OIDC workspace.
- Refresh System health in the background without overwriting open forms, restore the last System subsection and warn before discarding unsaved changes.

## [1.0.4] - 2026-12-17

### Added

- Persistent main navigation, a collapsible overview, active-filter chips and an interactive hourly chart.
- Static offline app-shell caching without caching logs, settings or API data.

### Changed

- Improve responsive layouts, loading and empty states, keyboard navigation and screen-reader semantics.
- Run transport, MCP incident and browser smoke integration tests in CI.

### Fixed

- Avoid a deadlock between concurrent settings changes, SQLite writes and alert delivery.
- Align saved-view, log-group and category-rule limits with the interface.
- Remove saved views when local accounts are deleted and clean up orphaned local views on startup.
- Keep device monitoring recovery reliable at the exact silence-timeout boundary.
- Update MCP integration tests for paused rule creation.
- Show “Load newer” when paging through an oldest-first event view.

## [1.0.3] - 2026-12-15

### Fixed

- German texts use a decimal comma: health problems and notifications (“Noch 0,1 GiB frei”) and the sizes of the database and backups in the interface. Entries stored with a decimal point by earlier versions are shown correctly as well.

## [1.0.2] - 2026-12-15

### Added

- Setting “Notification language” (German or English) under System → Notifications. Operations and device notifications and the test message are sent in this language. New installations use the language in which the first admin account was created; existing installations keep German.

### Changed

- Messages from the server now follow the interface language: alert history, health problems, audit log, error messages and SSO sign-in errors are shown in English or German. SSO errors return to the sign-in page instead of a plain-text page.
- Server log lines are English throughout.
- CI and release workflows use the current Node 24 based versions of the GitHub and Docker actions.

## [1.0.1] - 2026-12-15

### Security

- Updated `github.com/go-jose/go-jose/v4` from 4.1.3 to 4.1.9. Older versions could panic or exhaust resources while verifying OIDC ID tokens and JWKs (GHSA-78h2-9frx-2jm8, GHSA-mgcc-cww5-fp2q, GHSA-4w3g-jfj2-cw2q, GHSA-vvm8-gf78-28g4). Only installations with OIDC sign-in enabled were affected.

### Changed

- The `org.opencontainers.image.version` label of the per-architecture images now matches the release version without the `v` prefix.

## [1.0.0] - 2026-12-15

First stable release.

### Added

- English user interface. The language follows the browser and can be switched in the account menu or the footer; German remains available.
- Versioned database schema with automatic migrations on startup. LogPort refuses to start on a database from a newer release and rejects restores of such backups.
- Self-monitoring: storage space, database size, dropped messages, notification delivery and missing or failed backups appear as problems in the health check, in the alert history and through the configured notification.
- Syslog parser for RFC 5424 and RFC 3164, including RFC 3339 timestamps, IPv6 host names and NILVALUE fields. The detail view shows the device clock and warns about clock drift of one minute or more.
- CycloneDX SBOM per architecture with a license allowlist, attached to every release.
- Release pipeline that publishes multi-architecture images (amd64, arm64) to GitHub Container Registry.
- Load test (`test/load/load.py`) and backup/restore end-to-end test (`test/integration/restore.py`).
- Manual in English and German, troubleshooting guide and measured performance figures.

### Fixed

- Statistics, export and log group reassignment failed with a storage error on larger databases because SQLite could not write temporary files in the read-only container. Temporary files now go to `/data/.tmp`.
- Storage errors are written to the server log instead of only returning HTTP 500.

### Changed

- Log groups can be renamed, recoloured, deleted and added in the web interface.
- Repository layout with `cmd/`, `internal/`, `web/`, `deploy/`, `scripts/`, `test/` and `docs/`.

## [0.7.3-alpha] - 2026-12-15

- Design revision of the console and settings, logic fixes and security hardening.

## [0.7.0-alpha] - 2026-12-15

- Log groups, local backups with restore from the web interface, administration of sessions, automatic logout and OIDC single sign-on.

## [0.6.0-alpha] - 2026-12-15

- All settings managed in the web interface and stored in the database; new design.

## [0.5.0-alpha] - 2026-12-15

- Grouped login incidents across devices, webhook message redaction and compact log view.
- Earlier pre-releases: syslog over UDP, TCP and TLS, accounts with TOTP, device monitoring, alert rules, ingest API and MCP endpoint.

[1.0.5]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.5
[1.0.4]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.4
[1.0.3]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.3
[1.0.2]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.2
[1.0.1]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.1
[1.0.0]: https://github.com/DS-SolutionLab/ds-logport/releases/tag/v1.0.0
