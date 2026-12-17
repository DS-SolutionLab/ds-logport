# DS LogPort

**Syslog-Server mit Weboberfläche, Alarmregeln und Home-Assistant-Benachrichtigungen – in einem einzigen 12-MB-Container.**

![Lizenz: PolyForm Strict 1.0.0](https://img.shields.io/badge/Lizenz-PolyForm%20Strict%201.0.0-blue)
![Plattformen: amd64, arm64](https://img.shields.io/badge/Plattformen-amd64%20%7C%20arm64-informational)
![Sprachen: Deutsch, Englisch](https://img.shields.io/badge/Oberfl%C3%A4che-Deutsch%20%7C%20English-informational)

DS LogPort sammelt Syslog von Routern, Switches, Access Points, NAS-Systemen und Servern, speichert die Meldungen in SQLite und zeigt sie in einer schnellen Weboberfläche, die auch auf dem Smartphone funktioniert. Regeln machen aus wichtigen Meldungen Benachrichtigungen. Es gibt keinen Datenbankserver, keinen Agenten und keinen Build-Schritt; nach dem ersten Start wird alles in der Weboberfläche eingestellt.

[English version](README.md) · [Handbuch](docs/de/handbuch.md) · [Änderungen](CHANGELOG.md) · [Lizenz](LICENSING.md#deutsch)

![DS LogPort mit Übersicht, Stundendiagramm und Live-Logs](docs/images/console-de.png)

## Funktionen

- **Empfang** über UDP, TCP und TLS: RFC 3164, RFC 5424 und Oktettzählung nach RFC 6587, dazu ein HTTP-Endpunkt zum Einliefern
- **Suche** mit Live-Ansicht, Filtern nach Zeit, Gerät, Schweregrad, Text und Log-Gruppe, gespeicherten Ansichten und Export als CSV oder JSON
- **Log-Gruppen** wie Sicherheit, Netzwerk, System und Anwendungen, zugeordnet über im Browser editierbare Regeln
- **Alarmregeln** mit Schwellwerten, Zeitfenstern, Ruhezeiten und 24-Stunden-Vorschau; Alarm, wenn ein Gerät verstummt
- **Benachrichtigungen** an Home Assistant oder einen beliebigen HTTPS-Webhook, mit Wiederholungen und Zustellverlauf
- **Konten** mit Passwort und TOTP, optional Single Sign-on per OIDC, Admin- und Leserolle, Einladungen und automatische Abmeldung
- **Betrieb**: tägliche Sicherungen, Wiederherstellung über die Oberfläche, automatische Datenbankmigrationen und Selbstüberwachung von Speicherplatz, Datenbankgröße, verworfenen Meldungen, Zustellung und Sicherungen
- **Schnittstellen**: REST-API mit Zugriffsschlüsseln je Berechtigung und MCP-Endpunkt für KI-Assistenten
- Oberfläche auf Deutsch und Englisch, als Web-App installierbar
- Statisches Go-Programm in einem `scratch`-Image für amd64 und arm64, schreibgeschütztes Dateisystem, läuft ohne Root-Rechte

## Schnellstart

Voraussetzung ist Docker mit Compose. Als `compose.yaml` speichern:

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
      - "127.0.0.1:18080:8080"   # Weboberfläche, siehe „HTTPS“ unten
      - "514:5514/udp"           # Syslog UDP
      - "514:5514/tcp"           # Syslog TCP
volumes:
  logport-data:
```

```sh
docker compose up -d
```

http://127.0.0.1:18080 öffnen und das erste Administratorkonto mit einer Authenticator-App anlegen. Bis dahin könnte das jede Person tun, die die Oberfläche erreicht; deshalb nur in einem vertrauenswürdigen Netz starten. Den Wiederherstellungscode sicher aufbewahren.

Ist Port 514 auf dem Host belegt (zum Beispiel durch das Synology Log Center), einen anderen Port wie `5514:5514/udp` veröffentlichen und die Geräte darauf einstellen.

**HTTPS:** Für den Zugriff von anderen Rechnern DS LogPort hinter einen Reverse-Proxy mit HTTPS auf demselben Host stellen, etwa den Reverse-Proxy in Synology DSM oder nginx. Er muss den Header `X-Real-IP` setzen. Details: [Installation](docs/de/handbuch.md#1-installation).

## Geräte anbinden

1. Auf den Geräten die IP-Adresse des Hosts und Port 514 (UDP oder TCP) als Syslog-Ziel eintragen.
2. Unter **System → Empfang** die **Erlaubten Absender** eintragen oder **Bekannte Absender übernehmen** nutzen. Meldungen anderer Adressen werden verworfen.
3. Geräte erscheinen unter **Geräte**. Der Name stammt aus dem Syslog-Kopf oder der Absenderadresse; dort kann jede IP-Adresse einen festen Namen bekommen.

Test von einem Linux-Rechner:

```sh
logger --server 192.0.2.10 --port 514 --udp "Hallo DS LogPort"
```

Unterstützte Formate und die genauen Regeln stehen im [Handbuch](docs/de/handbuch.md#formate).

## Konfiguration

Bis auf die Bind-Adressen wird alles in der Weboberfläche eingestellt und in der Datenbank gespeichert: erlaubte Absender, Aufbewahrung, Benachrichtigungsziel, Single Sign-on, Zugriffsschlüssel, Benutzer und Log-Gruppen. Änderungen wirken ohne Neustart, und es müssen vorab keine Tokens oder Schlüssel angelegt werden.

| Variable | Standard | Zweck |
|---|---|---|
| `HTTP_ADDR` | `:8080` | Weboberfläche und API |
| `SYSLOG_ADDR` | `:5514` | Syslog über UDP und TCP |

Beide sind optional. Variablen für TLS-Syslog, die Beschränkung der Ersteinrichtung auf bestimmte Netze und Testumgebungen stehen im [Handbuch](docs/de/handbuch.md#konfiguration).

Alle Daten, auch der Schlüssel für TOTP-Geheimnisse und gespeicherte Zugangsdaten, liegen im Volume `/data`.

## Aktualisieren und sichern

```sh
docker compose pull && docker compose up -d
```

Datenbankmigrationen laufen beim Start automatisch. LogPort legt jede Nacht eine Sicherung an und behält die letzten 14 im Datenvolume; unter **System → Daten** lassen sich Sicherungen auch manuell anlegen, herunterladen und wiederherstellen. Gegen Hardwareausfall schützt nur eine Kopie auf einem anderen System. Siehe [Sicherung, Upgrade und Überwachung](docs/de/handbuch.md#6-sicherung-upgrade-und-überwachung).

## Sicherheit

- Jedes lokale Konto verwendet Passwort und TOTP. OIDC-Identitäten muss ein Administrator freigeben.
- Sitzungen nutzen HttpOnly-Cookies, Änderungen erfordern Anfragen vom selben Ursprung, Anmeldeversuche sind begrenzt.
- Zugriffsschlüssel werden einmal angezeigt und nur als Hash gespeichert.
- Der Container läuft schreibgeschützt, ohne Capabilities und als UID 65532.
- DS LogPort ist für private Netze gebaut und wurde nicht extern auditiert. Nicht ins Internet freigeben.

Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](SECURITY.md) beschrieben.

## Dokumentation

| Thema | Abschnitt im Handbuch |
|---|---|
| Installation, Variablen, Reverse-Proxy | [Installation](docs/de/handbuch.md#1-installation) |
| Konten, Sitzungen, OIDC | [Anmeldung und Konten](docs/de/handbuch.md#2-anmeldung-und-konten) |
| Syslog-Formate, TLS, Gerätenamen | [Syslog empfangen](docs/de/handbuch.md#3-syslog-empfangen) |
| Filter, Ansichten, Log-Gruppen, Export | [Konsole](docs/de/handbuch.md#4-konsole) |
| Regeln, Webhooks, Home Assistant | [Regeln und Benachrichtigungen](docs/de/handbuch.md#5-regeln-und-benachrichtigungen) |
| Sicherungen, Upgrades, Selbstüberwachung | [Sicherung, Upgrade und Überwachung](docs/de/handbuch.md#6-sicherung-upgrade-und-überwachung) |
| REST-API und MCP | [Schnittstellen](docs/de/handbuch.md#7-schnittstellen-rest-und-mcp) |
| Häufige Probleme | [Fehlerbehebung](docs/de/handbuch.md#8-fehlerbehebung) |
| Grenzen und gemessener Durchsatz | [Grenzen](docs/de/handbuch.md#9-grenzen) |

## Entwicklung

Für Build und Tests genügen Docker und Python 3.

```sh
docker build -t ds-logport:dev .                      # führt go vet und die Go-Tests aus
docker compose -f deploy/compose.yaml up -d --build   # lokale Instanz auf 127.0.0.1:18080
python3 test/integration/restore.py                   # Sicherung und Wiederherstellung Ende zu Ende
python3 test/integration/transports.py                # TLS, Ingest und Token-Trennung
python3 test/integration/incidents.py                  # MCP-Regelvorschau und Zustellablauf
python3 test/integration/language.py                  # Serverseitige Texte im Browser auf Deutsch und Englisch
python3 test/load/load.py                             # Durchsatz und Latenz
```

| Pfad | Inhalt |
|---|---|
| `cmd/ds-logport/` | Einstiegspunkt |
| `internal/app/` | Syslog-Empfang, Speicherung, API, Konten, Regeln, MCP |
| `web/` | Weboberfläche ohne Build-Schritt, ins Programm eingebettet |
| `deploy/` | Docker-Compose-Datei für die lokale Entwicklung |
| `scripts/` | Build-Hilfen: Drittanbieter-Hinweise, SBOM und Lizenzprüfung |
| `test/` | Integrations-, Last- und Übersetzungstests |
| `docs/` | Handbuch auf Deutsch und Englisch |

Weitere Tests und die Release-Pipeline beschreibt [Entwicklung und Tests](docs/de/handbuch.md#10-entwicklung-und-tests). Fehlerberichte und Wünsche sind als GitHub-Issues willkommen; vor Code-Beiträgen bitte [CONTRIBUTING.md](CONTRIBUTING.md) lesen.

## Lizenz

DS LogPort ist quelloffen einsehbar unter der [PolyForm Strict License 1.0.0](LICENSE), aber keine Open-Source-Software.

- **Kostenlos** für private Nutzung sowie für gemeinnützige Organisationen, Bildung, öffentliche Forschung und Behörden.
- **Kommerzielle Nutzung** erfordert eine Lizenz von DS-SolutionLab.

Details in [LICENSING.md](LICENSING.md#deutsch). Kontakt: info@ds-solutionlab.de · https://ds-solutionlab.de/

© 2026 Daniel Schwerdtfeger, DS-SolutionLab
