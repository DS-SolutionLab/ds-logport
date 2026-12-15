# Security policy

## Supported versions

Security fixes are provided for the latest 1.x release. Please upgrade before reporting an issue that may already be fixed; see the [changelog](CHANGELOG.md).

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them privately, either through [GitHub's private vulnerability reporting](https://github.com/DS-SolutionLab/ds-logport/security/advisories/new) or by e-mail to info@ds-solutionlab.de.

Include the affected version, your setup (reverse proxy, OIDC provider, exposed ports) and the steps to reproduce. You will receive an acknowledgement within seven days. Once a fix is released, the advisory names the reporter unless you prefer otherwise.

## Scope

DS LogPort is designed for private networks behind a reverse proxy with HTTPS. Reports are welcome for the web interface, the REST and MCP interfaces, authentication and sessions, the syslog receivers, backups and the container image. Message loss when the syslog ports are flooded and spoofed UDP sender addresses are inherent to syslog and documented in the [manual](docs/en/manual.md#9-limits); they are not treated as vulnerabilities.
