# DS LogPort – Handbuch

[English version](../en/manual.md) · [Zurück zur Übersicht](../../README.de.md)

Dieses Handbuch beschreibt Installation, Betrieb und Schnittstellen von DS LogPort im Detail. Für einen schnellen Einstieg genügt die [Übersicht](../../README.de.md).

## Inhalt

1. [Installation](#1-installation)
2. [Anmeldung und Konten](#2-anmeldung-und-konten)
3. [Syslog empfangen](#3-syslog-empfangen)
4. [Konsole](#4-konsole)
5. [Regeln und Benachrichtigungen](#5-regeln-und-benachrichtigungen)
6. [Sicherung, Upgrade und Überwachung](#6-sicherung-upgrade-und-überwachung)
7. [Schnittstellen: REST und MCP](#7-schnittstellen-rest-und-mcp)
8. [Fehlerbehebung](#8-fehlerbehebung)
9. [Grenzen](#9-grenzen)
10. [Entwicklung und Tests](#10-entwicklung-und-tests)

## 1. Installation

Fertige Images für amd64 und arm64 liegen unter `ghcr.io/ds-solutionlab/ds-logport`. Der Tag `1` folgt allen 1.x-Versionen, `1.0` nur den Fehlerbehebungen von 1.0, `1.0.0` bleibt fest. Die Compose-Datei aus dem [Schnellstart](../../README.de.md#schnellstart) ist die empfohlene Grundlage; sie funktioniert unverändert auch in Arcane, Portainer oder dem Synology Container Manager.

Zum Bauen aus dem Quelltext startet die Vorlage `deploy/compose.yaml` LogPort mit Docker Compose. Sie veröffentlicht Web und Syslog nur auf Loopback.

```sh
docker compose -f deploy/compose.yaml up -d --build
```

http://127.0.0.1:18080 öffnen und das erste Admin-Konto direkt anlegen. Solange es kein Konto gibt, kann jede Person mit Zugriff auf die Weboberfläche den ersten Administrator einrichten. Zugriff bis dahin auf vertrauenswürdige Geräte beschränken. Die erste erfolgreich abgeschlossene Einrichtung sperrt weitere Erstanmeldungen.

### Konfiguration

Alles Weitere wird in der Weboberfläche unter **System** eingestellt und in der Datenbank gespeichert: erlaubte Syslog-Absender, Aufbewahrung, Benachrichtigung (Home Assistant oder eigene HTTPS-URL) und Zugriffsschlüssel. Gerätenamen werden unter **Geräte** vergeben, Konten unter **Benutzer**. Änderungen wirken sofort ohne Neustart. Es müssen keine Schlüssel oder Token angelegt werden.

Die Systemseite bündelt die Einstellungen in **Empfang**, **Daten** und **Zugang**, aktualisiert den Betriebsstatus alle 30 Sekunden und stellt den aktiven Haupt- sowie Systembereich nach einem Neuladen wieder her. Vor dem Verwerfen ungespeicherter Formulareingaben wird gewarnt. Auf kleinen Bildschirmen wird die Bereichsnavigation zu einer kompakten Leiste.

| Variable | Funktion |
|---|---|
| HTTP_ADDR | Bind-Adresse für Web und API, Standard :8080. Im Hostnetz auf Loopback setzen, z. B. 127.0.0.1:18080. |
| SYSLOG_ADDR | Gemeinsame Bind-Adresse für TCP und UDP, Standard :5514. Im Hostnetz auf eine LAN-IP begrenzen. |

Beide Variablen sind optional. Nur für Sonderfälle:

| Variable | Funktion |
|---|---|
| SYSLOG_TLS_ADDR, SYSLOG_CERT_FILE, SYSLOG_KEY_FILE | Zusätzlicher Syslog-Listener mit TLS, siehe [TLS](#tls) |
| SETUP_CIDRS | Erlaubte Quellnetze für die erste Einrichtung. Leer erlaubt alle erreichbaren Clients. |
| ALLOW_HTTP_WEBHOOK | Nur 1 erlaubt unverschlüsseltes HTTP als Benachrichtigungsziel im isolierten Testnetz |

Der Datenschlüssel für TOTP-Geheimnisse, OIDC-Client-Secret und das gespeicherte Benachrichtigungsziel liegt in /data/.logport-key und wird beim ersten Start erzeugt. Das Volume /data enthält damit alles für Sicherung und Wiederherstellung.

### HTTPS und Reverse-Proxy

Ein lokaler Reverse-Proxy wird automatisch erkannt: Bei Verbindungen von Loopback gilt die Adresse aus `X-Real-IP` als Client-Adresse für Anmeldelimit und SETUP_CIDRS. Der Proxy muss diesen Header deshalb immer selbst setzen und überschreiben, wie es die Reverse-Proxy-Regeln in Synology DSM und nginx mit `proxy_set_header X-Real-IP $remote_addr` tun. Bei Verbindungen von anderen Adressen wird der Header ignoriert. Prozesse auf demselben Host, die den Listener direkt erreichen, gelten damit als vertrauenswürdig.

Für iOS die Root-Domain über einen vertrauenswürdigen HTTPS-Reverse-Proxy im privaten Netz bereitstellen und in Safari zum Home-Bildschirm hinzufügen. Manifest und Icons sind enthalten. Ein Service Worker hält die statische App-Oberfläche offline verfügbar; Protokolle, Einstellungen und Aktionen benötigen weiterhin den Server und Protokolldaten werden nicht zwischengespeichert. Web Push gibt es nicht. Aktualisierung alle vier Sekunden.

## 2. Anmeldung und Konten

Beim ersten Aufruf führt die Oberfläche durch die Einrichtung des ersten Administratorkontos. Bis dahin kann jeder Client, der die Oberfläche erreicht, diese Einrichtung vornehmen; SETUP_CIDRS begrenzt das auf bestimmte Netze. Nur im privaten Netz über HTTPS oder lokal auf Loopback verwenden. Nach Auswahl des Benutzernamens das Konto innerhalb von fünf Minuten mit Authenticator-App, Passwort ab zwölf Zeichen und sechsstelliger TOTP bestätigen. Den Wiederherstellungscode separat sichern. Die Datei /data/.logport-key mit dem Volume dauerhaft sichern und niemals in Git ablegen.

Mit Passwort und Wiederherstellungscode kann ein verlorener Authenticator ersetzt werden. Erst der erfolgreiche Abschluss ersetzt den alten Code und den zweiten Faktor. Das Verfahren setzt das bekannte Passwort voraus. Unter „Passwort vergessen?“ setzt ein gültiger Wiederherstellungscode zusammen mit einem frischen TOTP das Passwort zurück. Der bisherige Wiederherstellungscode und bestehende Sitzungen verfallen. Den neuen Code separat sichern. Der normale Login akzeptiert nur Passwort und TOTP. Für den Notfall kann ein zweiter Administrator eingerichtet werden.

Unter Benutzer können Administratoren weitere Admin- oder Lesekonten einladen und andere Konten löschen. Einladungen verfallen nach 15 Minuten und bei einem Neustart. Alle lokalen Benutzer können ihr Passwort mit aktuellem Passwort und frischem TOTP ändern.

### Sitzungen und automatische Abmeldung

Anmeldungen bleiben beim Neuladen und Neustart erhalten. Ein zufälliges HttpOnly-Cookie identifiziert die serverseitige Sitzung; in der Datenbank wird nur sein Hash gespeichert. Bei HTTPS ist das Cookie zusätzlich `Secure`, `SameSite=Lax` schützt zusammen mit der Origin-Prüfung. Unter System → Anmeldung lässt sich die automatische Abmeldung nach Inaktivität zwischen 1 und 10080 Minuten einstellen (Standard 480 Minuten). Klicks, Tastatur, Berührung und Scrollen zählen als Aktivität; automatische Aktualisierungen nicht. Abmelden, Kontolöschung und Passwortänderung widerrufen betroffene Sitzungen. Änderungen der Frist gelten auch für bestehende Sitzungen. Zugriffsschlüssel bleiben von der Benutzeranmeldung getrennt. Siehe auch [Anmeldelimit](#anmeldelimit).

### Single Sign-on mit OIDC

Optional lässt sich unter System → Single Sign-on ein OIDC-Anbieter einrichten. Lokale Konten mit Passwort und TOTP bleiben als Notzugang erhalten. Benötigt werden die HTTPS-Issuer- oder Well-Known-URL, Client-ID und je nach Anbieter ein Client-Secret; das Secret wird verschlüsselt in `/data` gespeichert und nicht wieder angezeigt. Eine Well-Known-URL wird auf den Issuer normalisiert; die vollständige Discovery-Adresse und der Speicherstatus des Secrets werden im Formular angezeigt. Die angezeigte HTTPS-Rücksprungadresse muss beim Anbieter eingetragen werden. Synology SSO Server, Entra ID und Keycloak sind als standardkonforme Anbieter vorgesehen; die konkrete Anbieter-Konfiguration muss jeweils getestet werden.

Es wird der Authorization-Code-Flow mit PKCE S256, State, Nonce und signiertem ID-Token verwendet. Der Anbieter muss Discovery, HTTPS und PKCE S256 unterstützen. Ein Administrator muss jede OIDC-Identität vorab anhand ihres stabilen `sub`-Claims explizit mit Lese- oder Adminrolle freigeben. Ein erfolgreich authentifizierter, noch nicht freigegebener Benutzer sieht auf der Anmeldeseite sein Subject zur Weitergabe an den Administrator. Auch andere SSO-Fehler erscheinen dort als verständliche Meldung in der Oberflächensprache; eine E-Mail-Adresse oder ein Anzeigename wird nicht automatisch als Identität verwendet. Das Entfernen einer Freigabe widerruft ihre aktiven Sitzungen. Der LogPort-Logout beendet nur die LogPort-Sitzung, nicht die zentrale SSO-Sitzung beim Anbieter.

Bei einem fehlgeschlagenen Tokenaustausch zeigen Oberfläche und Serverprotokoll einen begrenzten Fehlercode mit HTTP-Status, sofern verfügbar. Provider-Rohantworten, Anmeldecodes und Tokens werden dabei nicht ausgegeben. Synology SSO Server wurde praktisch geprüft; Entra ID und Keycloak noch nicht.

### Anmeldelimit

Für Anmeldung, Registrierung, Passwortänderung und Wiederherstellung gelten 20 Anfragen mit gültigem Benutzernamen pro Client-Adresse in einem 60-Sekunden-Fenster, auch bei Erfolg, und zusätzlich 300 solcher Anfragen insgesamt pro Minute. Status, Abmeldung und Benutzerverwaltung zählen nicht dazu. Bei Überschreitung folgt HTTP 429; Geräte hinter demselben NAT teilen sich das Limit. Die Zähler liegen im Prozessspeicher und werden beim Neustart zurückgesetzt. Es gibt höchstens 4096 gleichzeitig aktive Quelladressen; bei voller Kapazität werden neue Adressen bis zum Ablauf eines Fensters mit HTTP 503 abgewiesen. Ein Proxy auf einem anderen Host ohne lokalen Proxy davor erscheint als eine einzige Client-Adresse.

## 3. Syslog empfangen

Die Beispieldatei `deploy/compose.yaml` veröffentlicht nur Loopback-Ports. Für echte Sender gezielt eine LAN-Adresse veröffentlichen, die Firewall konfigurieren und unter System → Empfang die erlaubten Absender eintragen. Meldungen anderer Absender werden ohne Rückmeldung und ohne Zählung verworfen. Quelladressen nach NAT prüfen. UDP ist verlustbehaftet und Absenderangaben können gefälscht sein. TCP zeilenbasiert und mit Oktettzählung für Meldungen mit PRI-Präfix, maximal 65535 Bytes pro gezählter Meldung. TLS optional.

### Formate

LogPort speichert jede Meldung als Rohtext und liest daraus nur Schweregrad und Gerätenamen. Ungültiges UTF-8 wird durch � ersetzt, abschließende Zeilenumbrüche und Nullbytes werden entfernt.

| Eingang | Erkennung |
|---|---|
| PRI `<0>` bis `<191>` | Schweregrad ist PRI modulo 8. Ohne gültigen PRI erscheint die Meldung als RAW. |
| RFC 5424: `<PRI>1 ZEIT HOST APP PROCID MSGID SD MELDUNG` | HOST wird Gerätename, auch als IPv6-Adresse. NILVALUE `-` ist für Zeit und Host erlaubt; dann gilt die Absenderadresse. Structured Data und BOM blendet die Liste aus, der Rohtext bleibt vollständig. |
| RFC 3164: `<PRI>Mmm dd hh:mm:ss HOST TAG: MELDUNG`, auch mit RFC-3339-Zeit wie bei rsyslog | HOST wird Gerätename. Folgt direkt ein Tag wie `sshd[42]:` oder `kernel:`, gilt die Absenderadresse. |
| LANCOM `PACKET_INFO` ohne Kopf | Herstellerheuristik: Name aus dem Feld `Dst: … {Name}`. |
| Alles andere | Absenderadresse als Gerätename. |

Ein IP-Alias unter Geräte steht über jeder Erkennung und gilt für künftige Meldungen; bisherige Ereignisse bleiben unverändert. Zeitachse, Filter, Aufbewahrung und Alarme verwenden immer die Empfangszeit des Servers, weil Geräteuhren oft falsch gehen und RFC-3164-Zeiten weder Jahr noch Zeitzone tragen. Enthält der Kopf eine Zeit mit Zone (RFC 5424 oder RFC 3339), zeigt die Detailansicht sie als Gerätezeit und weist ab einer Minute Abweichung auf die falsch gehende Uhr hin.

UDP: ein Datagramm ist eine Meldung. TCP und TLS: Oktettzählung nach RFC 6587 (`LÄNGE <PRI>…`, höchstens 65535 Bytes) oder Zeilenende als Trenner; beginnt der gezählte Inhalt nicht mit `<`, gilt die Zeile. Zu große oder abgebrochene Frames beenden die Verbindung und zählen als verworfen. Mehrzeilige oder auf mehrere Pakete verteilte Meldungen werden nicht zusammengeführt.

### TLS

Optionaler TLS-Listener über SYSLOG_TLS_ADDR, SYSLOG_CERT_FILE und SYSLOG_KEY_FILE. Zertifikatskette und privaten Schlüssel lesbar für UID 65532 einhängen und den zusätzlichen TCP-Port im Compose-Projekt freigeben. TLS ab 1.2 mit Serverzertifikat. Kein mTLS. Vorhandene Klartext-Ports separat absichern.

### Geräte und Namen

Geräte zeigt maximal 1000 Absender-Gerät-Kombinationen. Ein IP-Alias überschreibt den Namen für künftige Nachrichten, die Historie bleibt unverändert. Regeln und Überwachung verwenden den Namen. Bei NAT oder Sammelstellen keine geteilte IP als Alias setzen.

## 4. Konsole

Die Übersicht zeigt Kennzahlen und ein Stundendiagramm der letzten 24 Stunden über alle Geräte. Ein Klick auf einen der zehn häufigsten Sender filtert die Ereignisliste.

Der ausgewählte Hauptbereich und der eingeklappte Zustand der Übersicht bleiben im Browser erhalten und werden nach einem Neuladen wiederhergestellt. Auf kleinen Bildschirmen startet die Übersicht eingeklappt, damit die Live-Logs direkt erreichbar sind.

### Filter und Ansichten

Unter Ereignisse filtern Zeitfenster, Gerät, Schweregrad, Text und Gruppe die Meldungen. Es gibt eine Sortierung nach neuesten oder ältesten Meldungen, absolute Von/Bis-Zeiten und benutzerspezifisch gespeicherte Filteransichten. Weitere Meldungen mit „Ältere laden“ ergänzen. „Pausieren“ hält die automatische Aktualisierung an; „Einzeilig“ reduziert den Zeilenabstand und wird lokal im Browser gespeichert.

Ein Klick auf eine Meldung öffnet die Details und hält den Live-Feed an. Die Details zeigen Empfangszeit, gegebenenfalls Gerätezeit, Schweregrad, Gruppe und Absender und bieten Kopieren, „Nur dieser Absender“ und „Regel erstellen“.

### Log-Gruppen

Jede Meldung gehört zu genau einer Gruppe. Vorgegeben sind Sicherheit, Netzwerk, System, Anwendungen und Sonstige. Unter System → Log-Gruppen und Erkennungsregeln lassen sich Gruppen umbenennen, einfärben, löschen und neu anlegen; nur Sonstige bleibt als Auffanggruppe bestehen. Die Zuordnung erfolgt über Textregeln: Jede Regel ist ein Teilstring, der in Rohtext oder Gerätename vorkommen muss (Großschreibung bei ASCII-Buchstaben egal). Passen mehrere Regeln, gewinnt die älteste, andernfalls gilt Sonstige. Änderungen ordnen auch vorhandene Meldungen neu zu. Beim Löschen einer Gruppe werden ihre Regeln entfernt und betroffene Meldungen neu zugeordnet.

### Export

Der Export liefert CSV oder JSON wahlweise für die geladenen Zeilen oder für alle Treffer des Filters. Bei mehr als 10.000 Treffern oder 16 MiB Inhalt lehnt der Server mit HTTP 413 ab, statt eine unvollständige Datei auszugeben. Für größere Datenmengen Filter oder Zeitfenster eingrenzen. JSON bewahrt den Rohtext, CSV schützt vor typischen Tabellenformeln.

## 5. Regeln und Benachrichtigungen

Ein Suchmuster ist standardmäßig ein Teilstring. regex aktiviert Go-Regulärausdrücke. Beide Varianten ignorieren Großschreibung. severity ist die höchste zulässige numerische Stufe (0 bis 7, −1 für alle). Unbekannte Prioritäten passen nur bei −1. threshold ist die Trefferzahl pro Gerät (1–1000), window das rollierende Zeitfenster (1–86400 Sekunden). Die Sperrzeit cooldown beginnt bei Auslösung. Änderungen setzen Trefferfenster und Sperrzeit der Regel zurück. paused unterbricht neue Auslösungen. Lokale Alarme werden bei späterer Webhook-Einrichtung nicht nachgesendet.

Die Vorlage für Fehlanmeldungen erkennt typische Anmeldefehler von NAS, Netzwerkgeräten, Dropbear und SSH. Sie gilt zunächst für alle Geräte. Vor dem Speichern die Geräteauswahl eingrenzen und die Vorschau prüfen. Neue Regeln wirken nur auf künftige Ereignisse. Eine SMTP-Fehlermeldung mit „authentication failed“ allein löst diese Vorlage nicht aus. Administratoren können einen Vorfall quittieren, eine Regel für eine Stunde stummschalten und fehlgeschlagene Webhook-Zustellungen manuell erneut in die Warteschlange stellen. Ein erneuter Versuch setzt ein aktives Webhook-Ziel und das ursprüngliche Ereignis voraus. Die Quittierung ändert die Zustellung nicht; eine Stummschaltung unterdrückt neue Auslösungen, bereits ausstehende Zustellungen nicht.

### Regeloptionen

| Option in REST und MCP | Verhalten |
|---|---|
| device_regex | Prüft den gesamten Gerätenamen mit einem Go-Regulärausdruck unter Beachtung der Großschreibung. Beispiel: `(AP-.*)&#124;(SW-.*)` |
| shared | Alle passenden Geräte teilen sich Trefferfenster und Alarmabstand. Der Alarm nennt das auslösende Gerät. |
| quiet | Nur bei threshold 1. Sofortige Auslösung beim ersten Treffer. Jeder Treffer startet die Ruhefrist cooldown neu. Nach Ablauf löst der nächste Treffer wieder aus. Bei fortlaufenden Treffern folgt nach sieben Tagen beim nächsten Treffer eine Erinnerung. |

Alle drei Optionen sind standardmäßig aus. Der Zustand überlebt Neustarts. Die Vorschau beginnt ohne vorherigen Alarmzustand am Anfang des 24-Stunden-Fensters.

### Geräteüberwachung

Die optionale Überwachung prüft jede Minute die letzte Meldung eines Geräts. Nur bei regelmäßigen Sendern einsetzen. Nach der gesetzten Frist folgen ein Alarm (silent) und bei Rückkehr eine Entwarnung (recovered). Überwachung mit 0 Minuten entfernen.

### Webhook

Webhook per JSON-POST mit event=alert, rule, device, message (standardmäßig vollständige Rohmeldung), severity (0–7, unbekannt −1), timestamp (UTC-Empfangszeit) und id (Ereignis-ID). Erfolg bei HTTP 2xx. Keine Weiterleitungen. Wiederholungen mit wachsendem Abstand bis eine Stunde, stündliche Bereinigung ab 48 Fehlversuchen. Maximal eine Auslieferung pro Sekunde. Bei 10.000 offenen Einträgen werden weitere Alarme verworfen. Mehrfachzustellung möglich. Bei einem Zielwechsel gehen noch offene Einträge an das neue Ziel; daher vorher die Warteschlange leeren lassen. Beim Ausschalten werden offene Einträge verworfen und im Alarmverlauf als lokal geführt. Ziel und Option „Logtext mitsenden“ werden unter System → Benachrichtigung eingestellt; ohne Haken enthält message den Regelnamen statt der Rohmeldung. „Sprache der Benachrichtigungen“ (Deutsch oder Englisch) legt fest, in welcher Sprache Betriebs- und Gerätemeldungen sowie die Testnachricht gesendet werden; eigene Regelnamen und Rohmeldungen bleiben unverändert. Neue Installationen übernehmen die Sprache, in der das erste Admin-Konto angelegt wurde, bestehende senden weiter auf Deutsch. Alarmverlauf, Betriebszustand und Audit-Log zeigt die Oberfläche immer in der gewählten Oberflächensprache.

### Home Assistant

Für Home Assistant unter System → Benachrichtigung „Home Assistant“ wählen und die HTTPS-Adresse der Instanz eintragen. „Vorlage erzeugen“ erstellt im Browser eine zufällige Webhook-ID und eine YAML-Automation. In Home Assistant als neue Automation einfügen, dort speichern und anschließend in LogPort speichern. Alternativ nimmt „Eigene URL“ jedes HTTPS-Ziel an. Das Ziel wird verschlüsselt gespeichert; die Oberfläche zeigt danach nur noch dessen Ursprung. Der Testknopf sendet erst nach Bestätigung. Das Ziel muss interne POST-Anfragen unter /api/webhook/ akzeptieren. Die generierte Vorlage meldet in Home Assistant, ohne Smartphone-Push zu konfigurieren. Webhook-ID und Vorlage geheim halten. Der Alarmverlauf zeigt die letzten 100 Auslösungen.

## 6. Sicherung, Upgrade und Überwachung

Unter System sind Datenbankzustand, freier Speicher, verworfene Empfänge und Webhook-Warteschlange sichtbar. Ein lokales ZIP-Archiv aus konsistenter SQLite-Momentaufnahme und Datenschlüssel wird täglich um 02:00 UTC sowie auf Knopfdruck erzeugt; maximal 14 Archive verbleiben in `/data/backups`. Die Archive enthalten alle Logs und den geheimen Datenschlüssel im Klartext: separat und vertraulich aufbewahren. Da sie auf demselben Volume liegen, ersetzen sie **keine externe NAS-Sicherung**. Ein Administrator kann ein Archiv herunterladen oder nach Bestätigung wiederherstellen. Der Server prüft Archiv, Schlüssel und Datenbank, legt die Wiederherstellung gestuft ab und startet den Container über dessen Neustartregel neu. Seit dem Sicherungszeitpunkt erfasste Daten gehen verloren. Ohne Neustartregel ist die UI-Wiederherstellung nicht einsatzfähig. Nach Wiederanlauf Daten und Anmeldung prüfen.

Aktive Sitzungen lassen sich im Systembereich einzeln widerrufen. Das Administrationsprotokoll zeigt die letzten 100 erfolgreichen Änderungen über die geschützte API mit Zeit, Benutzer und Pfad; Passwort- und Anmeldehandlungen sowie Änderungen über MCP sind nicht Teil dieses Protokolls. Falls das Protokoll nach einer erfolgreichen Änderung nicht geschrieben werden kann, erscheint ein Fehler im Serverlog. Es ist kein revisionssicheres Audit.

### Betriebsüberwachung

LogPort prüft sich jede Minute selbst und meldet Probleme ohne weitere Einstellung unter System und über das eingerichtete Benachrichtigungsziel als Gerät „DS LogPort“:

- weniger als 1 GiB oder 5 % freier Speicher unter /data
- Datenbank zu mindestens 90 % der Obergrenze gefüllt
- verworfene Empfänge in den letzten 15 Minuten
- eine Webhook-Zustellung mit mindestens fünf Fehlversuchen oder 1000 wartende Zustellungen
- fehlgeschlagene automatische Sicherung oder keine Sicherung in den letzten 26 Stunden

Eine Meldung erfolgt nur beim Auftreten und beim Beheben (Webhook-Ereignisse `ops_problem` und `ops_recovered`). `GET /api/v1/health` liefert die offenen Punkte unter `problems`; `ok` ist dann false.

### Upgrades

Vor einem Upgrade die Änderungen im [CHANGELOG](../../CHANGELOG.md) lesen. Mit dem Tag `1` holt `docker compose pull && docker compose up -d` die neueste 1.x-Version; in Arcane oder Portainer das Image neu ziehen und das Projekt neu bereitstellen. Eine neue Hauptversion (2.x) muss bewusst im Tag eingetragen werden.

Die Datenbank trägt eine Schemaversion. Braucht eine neue Version eine Änderung, legt LogPort beim Start zuerst automatisch eine Sicherung an und führt jeden Schritt in einer eigenen Transaktion aus. Eine Datenbank mit neuerer Schemaversion startet nicht mit älterer Software, und die Wiederherstellung lehnt Sicherungen einer neueren Version ab. Rückweg auf eine ältere Version: Container stoppen, die Sicherung von vor dem Upgrade nach /data entpacken (`logpulse.db` und `.logport-key`, Eigentümer UID 65532) und das ältere Image starten.

### Umstieg von 0.5 und 0.6

Ältere Installationen konnten mit ADMIN_TOKEN, READ_TOKEN, MCP_WRITE_TOKEN, INGEST_TOKEN, WEBHOOK_URL, HA_ORIGIN, WEBHOOK_REDACT, SYSLOG_CIDRS und DEVICE_MAP (jeweils auch mit Suffix _FILE) konfiguriert werden. Beim ersten Start von 0.6 werden diese Werte einmalig übernommen, solange es in der Datenbank noch keine eigene Einstellung gibt. Das Protokoll nennt die übernommenen Variablen. Danach können sie samt Secret-Mounts aus der Container-Konfiguration entfernt werden; maßgeblich ist die Weboberfläche.

- ADMIN_TOKEN wird nach /data/.logport-key geschrieben, falls die Datei noch fehlt. Weicht eine vorhandene Datei ab, bleibt ADMIN_TOKEN maßgeblich und muss gesetzt bleiben.
- Die drei Token erscheinen als Zugriffsschlüssel „… (Container)“ unter System und funktionieren unverändert weiter. Dort lassen sie sich widerrufen; ein Widerruf bleibt auch dann bestehen, wenn die Variable noch gesetzt ist.
- WEBHOOK_URL beziehungsweise HA_ORIGIN mit der bisher gespeicherten Home-Assistant-ID ergeben das Benachrichtigungsziel. WEBHOOK_REDACT=1 entfernt den Haken bei „Logtext mitsenden“.
- SYSLOG_CIDRS wird zur Liste der erlaubten Absender.
- DEVICE_MAP wird zu IP-Aliasen unter Geräte, sofern für die Adresse noch kein Alias existiert. Ein Alias gilt für alle künftigen Meldungen dieser Adresse, also auch für Meldungen mit erkanntem Hostnamen.
- Beim ersten Start mit Version 0.7 oder neuer werden die bis 0.6 nur im Speicher gehaltenen Sitzungen einmalig beendet.

## 7. Schnittstellen: REST und MCP

Skripte, Home Assistant und KI-Assistenten verwenden Zugriffsschlüssel. Administratoren erzeugen sie unter System → Zugriffsschlüssel mit Name und Berechtigung; der Schlüssel wird genau einmal angezeigt und nur als SHA-256-Prüfsumme gespeichert. Höchstens 50 aktive Schlüssel. Die Liste zeigt die letzte Verwendung (auf fünf Minuten genau); Widerrufen wirkt sofort. Für die Weboberfläche ist kein Schlüssel nötig. Anfragen senden den Schlüssel im Header `Authorization: Bearer SCHLÜSSEL` und verwenden JSON. Die statische Oberfläche ist öffentlich lesbar.

| Berechtigung | Erlaubt |
|---|---|
| Lesen · REST und MCP | GET /api/v1/events, /api/v1/stats und /api/v1/devices sowie MCP mit search_logs, log_stats und preview_rule |
| Lesen und Regeln anlegen · MCP | MCP wie Lesen, zusätzlich create_rule. Kein REST-Zugang |
| Meldungen einliefern · REST | Nur POST /api/v1/ingest |

| Methode und Pfad | Ergebnis |
|---|---|
| GET /api/v1/events?q=down&device=AP-Test&limit=30&before=500 | Absteigende IDs vor der angegebenen ID. Alle Parameter optional. Maximal 100 Zeilen. SQLite-Teilstringsuche, ASCII ohne Beachtung der Großschreibung |
| GET /api/v1/stats | devices, total der letzten 24 Stunden, pending und webhook |
| POST /mcp | Stateless Streamable HTTP über das offizielle Go-SDK. Für serverseitige Clients ohne Origin mit statischem Bearer-Header |

Regeln, Einstellungen, Schlüssel und Konten verwaltet die Weboberfläche über die angemeldete Sitzung eines Administrators; Zugriffsschlüssel erhalten darauf keinen Zugriff. MCP stellt search_logs (Filter wie events), log_stats und preview_rule bereit, mit der Berechtigung „Regeln anlegen“ zusätzlich create_rule. Beispiel für Vorschau und Erstellung

```json
{"name":"VPN getrennt","device":"AP-Test","match":"vpn: down","cooldown":300}
```

device leer bedeutet alle Geräte. Literalvergleich ohne Großschreibung. cooldown gilt standardmäßig in Sekunden je Gerät und Regel (10 bis 86400). Die Vorschau zählt Treffer und simulierte Auslösungen für die letzten 24 Stunden. Maximal 100 Regeln. Der Client muss vor create_rule die Parameter prüfen und die Zustimmung des Benutzers einholen. Der Server erzwingt diese Rückfrage nicht. Logs und Gerätenamen sind nicht vertrauenswürdig. MCP überträgt potenziell vertrauliche Daten an den Client. Nur freigegebene Clients verwenden.

- GET /api/v1/stats enthält 24 aufeinanderfolgende Stundenintervalle bis window_end (Unix-Sekunden), ältestes zuerst. hours zählt alle Einträge und hour_errors die Teilmenge mit Severity 0 bis 3. errors ist deren Summe. unknown zählt Ereignisse ohne erkannte Priorität.
- GET /api/v1/events unterstützt zusätzlich level, source, since und until (Unix-Sekunden). GET /api/v1/devices liefert Senderstatistiken.
- POST /api/v1/ingest verlangt einen Zugriffsschlüssel mit der Berechtigung „Meldungen einliefern“. Body bis 65535 Bytes als Rohtext oder JSON-Objekt mit optionalen Feldern device und severity (0–7). Der komplette JSON-Text bleibt erhalten. Der Schlüssel berechtigt ausschließlich zur Einlieferung.
- Die Weboberfläche nutzt als Administrator zusätzlich /api/v1/rules, /api/v1/rules/preview, /api/v1/incidents, /api/v1/watch, /api/v1/settings, /api/v1/alias, /api/v1/keys und /api/v1/test. Diese Pfade sind keine stabile Schnittstelle für Skripte.

## 8. Fehlerbehebung

| Beobachtung | Ursache und Abhilfe |
|---|---|
| Es kommen keine Meldungen an | Port-Weiterleitung im Compose-Projekt prüfen (Host-Port auf 5514 im Container, UDP und TCP getrennt). Firewall von Host und NAS prüfen. Unter System → Empfang die erlaubten Absender prüfen: Meldungen anderer Adressen werden ohne Zählung verworfen. Mit `logger --server HOST --port 514 --udp test` eine Testmeldung senden. |
| Ein Gerät erscheint unter seiner IP-Adresse oder mit falschem Namen | Das Gerät sendet keinen auswertbaren Hostnamen (siehe [Formate](#formate)). Unter Geräte einen Namen für die Adresse vergeben; er gilt für künftige Meldungen. |
| Betriebsproblem „Meldungen werden verworfen“ | Meldungen konnten nicht gespeichert werden, etwa wegen vollem Speicher, voller Datenbank oder zu großer bzw. abgebrochener TCP-Frames. Serverprotokoll des Containers ansehen. |
| Anmeldung liefert HTTP 429 | [Anmeldelimit](#anmeldelimit) erreicht. Eine Minute warten. |
| Authenticator verloren | Mit Passwort und Wiederherstellungscode einen neuen zweiten Faktor einrichten, siehe [Anmeldung und Konten](#2-anmeldung-und-konten). Ohne Wiederherstellungscode kann ein anderer Administrator das Konto löschen und neu einladen. |
| OIDC: „Diese SSO-Identität ist noch nicht freigegeben“ | Ein Administrator gibt das angezeigte Subject unter System → Single Sign-on frei. |
| OIDC: „SSO-Anmeldung fehlgeschlagen (invalid_client …)“ oder „(invalid_grant …)“ | Client-ID, Client-Secret und Rücksprungadresse beim Anbieter mit den Angaben unter System → Single Sign-on vergleichen. |
| Benachrichtigungen kommen nicht an | Im Alarmverlauf den Zustellstatus prüfen; fehlgeschlagene Zustellungen lassen sich dort erneut senden. Mit „Test senden“ unter System → Benachrichtigung das Ziel prüfen. Ab fünf Fehlversuchen meldet LogPort zusätzlich das Betriebsproblem „Benachrichtigungen werden nicht zugestellt“. |
| Container startet nicht: `existing accounts require original data key` oder `invalid data key` | `/data/.logport-key` fehlt oder passt nicht zur Datenbank. Die Datei aus der Sicherung wiederherstellen, die zur Datenbank gehört. |
| Container startet nicht: `database schema version … is newer than this DS LogPort release supports` | Ein älteres Image wurde auf eine neuere Datenbank gestartet. Das neuere Image verwenden oder die Sicherung von vor dem Upgrade einspielen, siehe [Upgrades](#upgrades). |
| Wiederherstellung über die Oberfläche hängt | Der Container braucht eine Neustartregel wie `restart: unless-stopped`. Container manuell starten; die vorbereitete Wiederherstellung wird beim Start übernommen. |

## 9. Grenzen

- Kein vollständiger Syslog-Parser, sondern die unter [Formate](#formate) beschriebene Erkennung.
- SQLite unter /data. Stündliche Löschung nach standardmäßig 30 Tagen, einstellbar unter System (1–3650 Tage). Obergrenze von 524288 Seiten (typisch 2 GiB ohne WAL). LogPort meldet knappen Speicher selbst (siehe [Betriebsüberwachung](#betriebsüberwachung)). Bei voller Datenbank können Logs verloren gehen. Keine Verschlüsselung der Datenbank durch die App. Volume schützen.
- Für den Betrieb im privaten Netz gebaut, nicht für den direkten Zugriff aus dem Internet. Eine externe Sicherheitsprüfung liegt nicht vor. Kein Ersatz für revisionssichere Speicherung.
- UDP-Meldungen, die der Kernel bei Überlast verwirft, erreichen LogPort nicht und erscheinen deshalb nicht unter „verworfen“. Wer keine Verluste akzeptiert, sendet per TCP.
- Absenderadressen von UDP-Meldungen lassen sich fälschen. Die Liste erlaubter Absender filtert, ersetzt aber keine Authentisierung. Bei TCP und TLS verhindert der Verbindungsaufbau gefälschte Absenderadressen; der Ingest-Endpunkt verlangt einen Zugriffsschlüssel.

### Leistung

Gemessen mit `test/load/load.py` (siehe [Tests](#tests)) auf einem Mac mit Apple Silicon (arm64) unter Docker Desktop. LogPort lief mit den Grenzen aus `deploy/compose.yaml` (256 MiB RAM, 100 Prozesse) und zehn Alarmregeln; der Sender lief in einem eigenen Container im selben Docker-Netz. Während jeder Phase fragte ein Client laufend Ereignisliste, Textsuche und Statistik ab.

| CPU | Phase | Gesendet | Gespeichert | Verlust | API p95 | Speicher max. |
|---|---|---:|---:|---:|---:|---:|
| 2 | UDP 2.000/s, 20 s | 40.000 | 40.000 | 0 % | 32 ms | 31 MiB |
| 2 | TCP mit voller Geschwindigkeit, ≈ 7.500/s | 500.000 | 500.000 | 0 % | 189 ms | 34 MiB |
| 1 | UDP 4.000/s, 10 s | 40.000 | 40.000 | 0 % | 17 ms | 43 MiB |
| 1 | TCP mit voller Geschwindigkeit, ≈ 7.700/s | 50.000 | 50.000 | 0 % | 72 ms | 44 MiB |
| 1 | UDP 8.000/s, 10 s | 80.000 | 74.928 | 6,3 % | 62 ms | 44 MiB |

Mit einem Kern nahm LogPort 4.000 UDP-Meldungen pro Sekunde verlustfrei an, per TCP rund 7.700 pro Sekunde. Mit zwei Kernen liefen 500.000 Meldungen per TCP über gut eine Minute ohne Verlust. Heimnetze und kleine Firmennetze liegen meist weit darunter. Eine Meldung belegt mit Indizes etwa 250 Bytes, die Datenbankgrenze von 2 GiB reicht also für rund acht Millionen Meldungen. Die Statistik der Übersicht wird mit der Zahl der Meldungen der letzten 24 Stunden langsamer (189 ms bei 500.000). NAS-Prozessoren sind oft langsamer als der Testrechner; für belastbare Werte den Test auf der Zielhardware wiederholen.

## 10. Entwicklung und Tests

### Projektstruktur

| Pfad | Inhalt |
|---|---|
| `cmd/ds-logport/` | Startprogramm |
| `internal/app/` | Anwendung: Syslog-Empfang, Speicher, API, Anmeldung, Regeln, MCP |
| `web/` | Weboberfläche ohne Build-Schritt, wird ins Programm eingebettet |
| `assets.go` | Bettet `LICENSE` und `web/` ein |
| `deploy/` | Docker-Compose-Vorlage für die lokale Entwicklung |
| `scripts/` | Build-Hilfen: Drittanbieter-Lizenzen, SBOM und Lizenzprüfung |
| `test/integration/` | Integrationstests mit Docker und Browser |
| `test/load/` | Lasttest |
| `test/i18n/` | Prüfung der Übersetzungen |
| `docs/` | Handbuch auf Deutsch und Englisch, Bildschirmfotos |
| `.github/workflows/` | Build bei jedem Push, Veröffentlichung bei Versions-Tags |

### Tests

Das Dockerfile führt `go vet` und die Go-Tests aus. GitHub Actions baut AMD64 und ARM64, erzeugt je Architektur eine CycloneDX-SBOM und führt den Wiederherstellungstest auf beiden Plattformen aus. Transport-, Alarm-, Browser-Sprach- und Smoke-Tests laufen beim AMD64-Build. Für den lokalen Integrationstest mit Python, Playwright, Chrome und Docker

```sh
docker build -t ds-logport:dev .
python3 test/integration/smoke.py
```

Der Test nutzt temporäre Container und synthetische Daten. Er startet LogPort bewusst mit den älteren Variablen READ_TOKEN, MCP_WRITE_TOKEN und WEBHOOK_URL und prüft damit auch deren Übernahme. Abgedeckt sind MCP, UDP/TCP, Webhook, Ersteinrichtung, Textdarstellung und vier Fensterbreiten. WEBKIT=1 verwendet WebKit statt Chrome. GitHub Actions führt ihn beim AMD64-Build aus. Für TLS und Ingest gibt es `python3 test/integration/transports.py` mit OpenSSL. `python3 test/integration/restore.py` prüft Sicherung und Wiederherstellung mit echtem Container-Neustart und braucht nur Python und Docker. Restore läuft auf beiden Architekturen; Transport läuft bei AMD64. `node test/i18n/check.mjs` prüft, dass jeder Oberflächentext eine englische Übersetzung hat und jeder vom Server gespeicherte Text (Betriebs- und Gerätemeldungen, Administrationsprotokoll) auf Englisch genauso erscheint wie in der Benachrichtigung. `python3 test/integration/language.py` prüft das im Browser: Er erzeugt diese Meldungen, SSO- und API-Fehler und liest sie auf Englisch und Deutsch aus der Oberfläche. Er braucht nur Python und Docker, dauert etwa vier Minuten und läuft bei AMD64.

Der Lasttest `LOGPORT_IMAGE=ds-logport:dev python3 test/load/load.py` braucht ebenfalls nur Python und Docker. Er startet LogPort mit den Compose-Grenzen, legt Regeln an, sendet synthetische Meldungen aus einem zweiten Container und gibt je Phase gesendete und gespeicherte Meldungen, Verlust, API-Latenz und Speicherbedarf aus. Raten, Dauer, CPU-Grenze und Regelzahl lassen sich über Umgebungsvariablen einstellen (siehe Kopf der Datei).

Der isolierte Integrationstest `LOGPORT_IMAGE=ds-logport:dev python3 test/integration/incidents.py` verwendet ein lokal gebautes Image und einen temporären Python-Container als Empfänger. Er prüft die pausierte MCP-Regelerstellung und -aktivierung, die Vorlage, die MCP-Vorschau, die Zusammenfassung von Treffern und die Unterdrückung von Rohmeldungen. Er läuft in GitHub Actions bei AMD64.

### Veröffentlichung

Ein Tag `vX.Y.Z` startet `.github/workflows/release.yml`. Der Workflow bricht ab, wenn der Tag nicht zur Konstante `version` in `internal/app/writer.go` passt oder im CHANGELOG kein Abschnitt `## [X.Y.Z]` steht. Danach baut und testet er auf nativen amd64- und arm64-Runnern, veröffentlicht ein Multi-Arch-Image unter `ghcr.io/ds-solutionlab/ds-logport` mit den Tags `X.Y.Z`, `X.Y`, `X` und `latest` und legt ein GitHub-Release mit den SBOMs und dem CHANGELOG-Abschnitt an. Vorabversionen wie `1.1.0-rc.1` erhalten nur ihren eigenen Tag und werden als Vorabversion markiert. Es werden keine zusätzlichen Secrets benötigt; das Paket muss einmalig in den Paketeinstellungen der Organisation auf öffentlich gestellt werden.

### Lizenzprüfung und Drittkomponenten

LICENSE, LICENSE.sha256 und der vollständige Lizenztext im Programm und unter /LICENSE im Image gehören zusammen. GitHub Actions und Docker prüfen die SHA-256-Summe. Geänderte Bedingungen nur nach bewusster Prüfung mit neuer Prüfsumme übernehmen. Alte Commits sind dadurch nicht nachträglich geschützt. Vor einer Veröffentlichung auch die Historie und die Rechte an Fremdkomponenten prüfen.

Die Datenbankdatei heißt aus Kompatibilitätsgründen weiter `logpulse.db`. Das Image enthält unter `/THIRD_PARTY.txt` die Lizenztexte der Go-Laufzeit, der Go-Module, der statisch gelinkten musl-Bibliothek, des CA-Zertifikatsbundles, von SQLite und der Schriftart Inter. `scripts/sbom.py` ergänzt die SBOM um diese Bestandteile und bricht den CI-Build ab, wenn eine Komponente keine oder eine nicht freigegebene Lizenz hat. Lizenzmodell: siehe [LICENSING.md](../../LICENSING.md).
