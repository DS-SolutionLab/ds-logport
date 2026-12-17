package app

import (
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
)

// Runtime settings live in the database and are edited in the web UI.
// Legacy environment variables are imported once when no stored value exists.
var cfg struct {
	sync.RWMutex
	box     cipher.AEAD
	webhook string
	redact  bool
	lang    string
	senders []netip.Prefix
}

// Serializes database updates without holding cfg while waiting for SQLite.
var settingsWrite sync.Mutex

func webhookURL() string {
	cfg.RLock()
	defer cfg.RUnlock()
	return cfg.webhook
}
func redactMessages() bool {
	cfg.RLock()
	defer cfg.RUnlock()
	return cfg.redact
}
func allowedSender(addr net.Addr) bool {
	cfg.RLock()
	nets := cfg.senders
	cfg.RUnlock()
	if len(nets) == 0 {
		return true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func parseSenders(value string) ([]netip.Prefix, error) {
	var nets []netip.Prefix
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			ip, ipErr := netip.ParseAddr(item)
			if ipErr != nil {
				return nil, errors.New("invalid sender range " + item)
			}
			p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		nets = append(nets, p.Masked())
	}
	if len(nets) > 100 {
		return nil, errors.New("too many sender ranges")
	}
	return nets, nil
}
func formatSenders(nets []netip.Prefix) string {
	parts := make([]string, len(nets))
	for i, n := range nets {
		parts[i] = n.String()
	}
	return strings.Join(parts, ", ")
}

func checkWebhook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid webhook URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && os.Getenv("ALLOW_HTTP_WEBHOOK") == "1") {
		return errors.New("HTTPS webhook required")
	}
	return nil
}

// describeWebhook never returns path or query, which commonly carry the secret.
func describeWebhook(raw string) map[string]string {
	u, err := url.Parse(raw)
	if raw == "" || err != nil {
		return map[string]string{"kind": ""}
	}
	kind := "custom"
	if strings.HasPrefix(u.Path, "/api/webhook/") && u.RawQuery == "" {
		kind = "ha"
	}
	return map[string]string{"kind": kind, "origin": u.Scheme + "://" + u.Host}
}

func legacyWebhook(box cipher.AEAD) (string, error) {
	if hook := secret("WEBHOOK_URL"); hook != "" {
		return hook, nil
	}
	origin := homeOrigin()
	if origin == "" {
		return "", nil
	}
	var sealed []byte
	if err := db.QueryRow("SELECT coalesce((SELECT value FROM settings WHERE key='hook'),x'')").Scan(&sealed); err != nil || len(sealed) == 0 {
		return "", err
	}
	id, err := box.Open(nil, nil, sealed, []byte("hook:"+origin))
	if err != nil || !haID.Match(id) {
		return "", errors.New("invalid webhook configuration or changed origin")
	}
	return origin + "/api/webhook/" + string(id), nil
}
func homeOrigin() string {
	u, err := url.Parse(os.Getenv("HA_ORIGIN"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return ""
	}
	return "https://" + u.Host
}

func storedSetting(key string) ([]byte, bool, error) {
	var v []byte
	err := db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

func loadConfig(box cipher.AEAD) error {
	cfg.Lock()
	defer cfg.Unlock()
	cfg.box = box
	var legacy []string
	note := func(names ...string) {
		for _, n := range names {
			if os.Getenv(n) != "" || os.Getenv(n+"_FILE") != "" {
				legacy = append(legacy, n)
			}
		}
	}

	sealed, ok, err := storedSetting("webhook")
	if err != nil {
		return err
	}
	if !ok {
		hook, err := legacyWebhook(box)
		if err != nil {
			return err
		}
		if hook != "" {
			if err = checkWebhook(hook); err != nil {
				return err
			}
			sealed = box.Seal(nil, nil, []byte(hook), []byte("webhook"))
			if _, err = db.Exec("INSERT INTO settings VALUES('webhook',?)", sealed); err != nil {
				return err
			}
		}
	}
	cfg.webhook = ""
	if len(sealed) > 0 {
		plain, err := box.Open(nil, nil, sealed, []byte("webhook"))
		if err != nil {
			return errors.New("stored webhook cannot be decrypted with the current data key")
		}
		cfg.webhook = string(plain)
	}
	note("WEBHOOK_URL", "HA_ORIGIN")

	redact, ok, err := storedSetting("redact")
	if err != nil {
		return err
	}
	if !ok && os.Getenv("WEBHOOK_REDACT") == "1" {
		redact = []byte("1")
		if _, err = db.Exec("INSERT INTO settings VALUES('redact',1)"); err != nil {
			return err
		}
	}
	cfg.redact = string(redact) == "1"
	note("WEBHOOK_REDACT")

	lang, _, err := storedSetting("notify_lang")
	if err != nil {
		return err
	}
	cfg.lang = "de"
	if validLanguage(string(lang)) {
		cfg.lang = string(lang)
	}

	senders, ok, err := storedSetting("senders")
	if err != nil {
		return err
	}
	if !ok && os.Getenv("SYSLOG_CIDRS") != "" {
		nets, err := parseSenders(os.Getenv("SYSLOG_CIDRS"))
		if err != nil {
			return errors.New("invalid SYSLOG_CIDRS")
		}
		senders = []byte(formatSenders(nets))
		if _, err = db.Exec("INSERT INTO settings VALUES('senders',?)", string(senders)); err != nil {
			return err
		}
	}
	if cfg.senders, err = parseSenders(string(senders)); err != nil {
		return err
	}
	note("SYSLOG_CIDRS")

	if s := os.Getenv("DEVICE_MAP"); s != "" {
		var names map[string]string
		if json.Unmarshal([]byte(s), &names) != nil {
			return errors.New("invalid DEVICE_MAP")
		}
		_, done, err := storedSetting("device_map")
		if err != nil {
			return err
		}
		for ip, name := range names {
			if net.ParseIP(ip) == nil || strings.TrimSpace(name) == "" || len(name) > 80 {
				return errors.New("invalid DEVICE_MAP")
			}
			if done {
				continue
			}
			if _, err = db.Exec("INSERT INTO names VALUES(?,?) ON CONFLICT(source) DO UPDATE SET alias=excluded.alias WHERE names.alias=''", ip, strings.TrimSpace(name)); err != nil {
				return err
			}
		}
		if _, err = db.Exec("INSERT OR IGNORE INTO settings VALUES('device_map',1)"); err != nil {
			return err
		}
		note("DEVICE_MAP")
	}
	note("READ_TOKEN", "MCP_WRITE_TOKEN", "INGEST_TOKEN")
	if len(legacy) > 0 {
		log.Printf("Imported or replaced by settings in the web UI, can be removed from the container configuration: %s", strings.Join(legacy, ", "))
	}
	return nil
}

// storeWebhook must be called with cfg locked; disabling drops undelivered notifications.
func storeWebhook(tx *sql.Tx, box cipher.AEAD, hook string) error {
	var value []byte
	if hook != "" {
		value = box.Seal(nil, nil, []byte(hook), []byte("webhook"))
	} else {
		if _, err := tx.Exec("UPDATE incidents SET status='local' WHERE delivery IN (SELECT id FROM queue)"); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM queue"); err != nil {
			return err
		}
	}
	_, err := tx.Exec("INSERT OR REPLACE INTO settings VALUES('webhook',?)", value)
	return err
}
