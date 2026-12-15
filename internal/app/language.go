package app

import (
	"fmt"
	"strings"
)

// German texts are canonical: they are stored in the database and translated by the web UI.
// Webhook notifications are rendered in the language chosen in the settings.
var englishText = map[string]string{
	"Wenig Speicherplatz":                                     "Low disk space",
	"Datenbank fast voll":                                     "Database almost full",
	"Meldungen werden verworfen":                              "Messages are being dropped",
	"Benachrichtigungen werden nicht zugestellt":              "Notifications are not being delivered",
	"Sicherung fehlt oder fehlgeschlagen":                     "Backup missing or failed",
	"Noch %.1f GiB frei":                                      "%.1f GiB free",
	"%d %% der maximalen Größe belegt":                        "%d %% of the maximum size used",
	"%d seit Start, z. B. unbekannter Absender oder Überlast": "%d since start, e.g. unknown sender or overload",
	"%d Benachrichtigungen warten auf Zustellung":             "%d notifications waiting for delivery",
	"Die letzte automatische Sicherung ist fehlgeschlagen":    "The last automatic backup failed",
	"Seit über 26 Stunden keine neue Sicherung":               "No new backup for more than 26 hours",
	"Betrieb: %s":                          "Operations: %s",
	"%s · behoben":                         "%s · resolved",
	"Wieder im Normalbereich":              "Back to normal",
	"Keine Meldungen":                      "No messages",
	"Keine Meldung im erwarteten Zeitraum": "No message within the expected period",
	"Wieder aktiv":                         "Active again",
	"Gerät sendet wieder Meldungen":        "Device is sending messages again",
	"Testbenachrichtigung":                 "Test notification",
}

type phrase struct {
	format string
	args   []any
}

func say(format string, args ...any) phrase { return phrase{format, args} }

func (m phrase) in(lang string) string {
	format := m.format
	if lang == "en" {
		if english, ok := englishText[format]; ok {
			format = english
		}
	}
	if len(m.args) == 0 {
		return format
	}
	args := make([]any, len(m.args))
	for i, arg := range m.args {
		switch v := arg.(type) {
		case phrase:
			arg = v.in(lang)
		case float64:
			if lang != "en" {
				arg = decimalComma(v)
			}
		}
		args[i] = arg
	}
	return fmt.Sprintf(format, args...)
}

// decimalComma prints a float like the given verb, with a German decimal comma.
type decimalComma float64

func (d decimalComma) Format(f fmt.State, verb rune) {
	fmt.Fprint(f, strings.Replace(fmt.Sprintf(fmt.FormatString(f, verb), float64(d)), ".", ",", 1))
}

func validLanguage(lang string) bool { return lang == "de" || lang == "en" }

func notifyLanguage() string {
	cfg.RLock()
	defer cfg.RUnlock()
	return cfg.lang
}
