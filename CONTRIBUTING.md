# Contributing

Thank you for your interest in DS LogPort.

## Issues

Bug reports, feature requests and questions are welcome as [GitHub issues](https://github.com/DS-SolutionLab/ds-logport/issues). For bugs, please include:

- DS LogPort version (shown under **System**) and how you run it (Docker Compose, Arcane, Synology Container Manager, …)
- the device or software that sends the syslog messages, with an example message if parsing is affected (remove private data)
- what you expected and what happened, plus relevant lines from `docker logs`

Security problems belong in a private report, see [SECURITY.md](SECURITY.md).

## Code contributions

DS LogPort is source-available under the [PolyForm Strict License 1.0.0](LICENSE) and is sold commercially by DS-SolutionLab. To keep the licensing clear, pull requests can only be accepted after a separate written agreement about the rights to the contribution. Please open an issue first and describe the change; we will get in touch if it fits.

## Development

Builds and tests run in Docker; see [Development and tests](docs/en/manual.md#10-development-and-tests). Before opening a pull request, run:

```sh
docker build -t ds-logport:dev .
python3 test/integration/restore.py
python3 test/integration/transports.py
python3 test/integration/incidents.py
python3 test/integration/language.py
docker run --rm -v "$PWD:/work" -w /work node:24-alpine node test/i18n/check.mjs
```

New interface texts are written in German in `web/` and need an English entry in `web/i18n.js`.
