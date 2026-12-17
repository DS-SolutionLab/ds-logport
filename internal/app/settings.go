package app

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var dropped atomic.Int64
var haID = regexp.MustCompile("^[A-Za-z0-9_-]{16,200}$")

func settingsAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("GET /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(`SELECT e.source,e.device,MAX(e.ts),count(*),sum(CASE WHEN e.level BETWEEN 0 AND 3 THEN 1 ELSE 0 END),coalesce(n.alias,'') FROM events e LEFT JOIN names n ON e.source=n.source GROUP BY e.source,e.device ORDER BY MAX(e.ts) DESC LIMIT 1000`)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var ip, d, alias string
			var ts, n, critical int64
			if err := rows.Scan(&ip, &d, &ts, &n, &critical, &alias); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"device": d, "source": ip, "last": ts, "count": n, "errors": critical, "alias": alias})
		}
		reply(w, list, rows.Err())
	})
	api.HandleFunc("POST /api/v1/alias", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Source, Alias string }
		if json.NewDecoder(r.Body).Decode(&a) != nil || net.ParseIP(a.Source) == nil || len(a.Alias) > 80 {
			http.Error(w, "invalid", 400)
			return
		}
		var err error
		if alias := strings.TrimSpace(a.Alias); alias == "" {
			_, err = db.Exec("DELETE FROM names WHERE source=?", a.Source)
		} else {
			_, err = db.Exec("INSERT OR REPLACE INTO names VALUES(?,?)", a.Source, alias)
		}
		reply(w, true, err)
	})
	api.HandleFunc("GET /api/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		var days, size, all, queued, sessionMinutes int64
		err := db.QueryRow(`SELECT coalesce((SELECT value FROM settings WHERE key='days'),30),(SELECT page_count FROM pragma_page_count)*(SELECT page_size FROM pragma_page_size),(SELECT count(*) FROM events),(SELECT count(*) FROM queue),coalesce((SELECT value FROM settings WHERE key='session_minutes'),480)`).Scan(&days, &size, &all, &queued, &sessionMinutes)
		cfg.RLock()
		senders := formatSenders(cfg.senders)
		cfg.RUnlock()
		reply(w, map[string]any{"days": days, "size": size, "events": all, "pending": queued, "dropped": dropped.Load(), "webhook": describeWebhook(webhookURL()), "redact": redactMessages(), "notifyLang": notifyLanguage(), "senders": senders, "sessionMinutes": sessionMinutes, "insecure": os.Getenv("ALLOW_HTTP_WEBHOOK") == "1", "syslog": bindAddress("SYSLOG_ADDR", ":5514"), "tls": os.Getenv("SYSLOG_TLS_ADDR"), "version": version}, err)
	})
	api.HandleFunc("POST /api/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		var a struct {
			Days           *int
			Webhook        *string
			Redact         *bool
			Senders        *string
			SessionMinutes *int
			NotifyLang     *string
		}
		if json.NewDecoder(r.Body).Decode(&a) != nil || a.Days != nil && (*a.Days < 1 || *a.Days > 3650) || a.SessionMinutes != nil && (*a.SessionMinutes < 1 || *a.SessionMinutes > 10080) || a.NotifyLang != nil && !validLanguage(*a.NotifyLang) {
			http.Error(w, "invalid", 400)
			return
		}
		if a.Webhook != nil {
			*a.Webhook = strings.TrimSpace(*a.Webhook)
			if *a.Webhook != "" && checkWebhook(*a.Webhook) != nil {
				http.Error(w, "invalid destination", 400)
				return
			}
		}
		senders := ""
		if a.Senders != nil {
			nets, err := parseSenders(*a.Senders)
			if err != nil {
				http.Error(w, "invalid sender range", 400)
				return
			}
			senders = formatSenders(nets)
		}
		settingsWrite.Lock()
		defer settingsWrite.Unlock()
		cfg.RLock()
		box := cfg.box
		cfg.RUnlock()
		tx, err := db.Begin()
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		if a.Days != nil {
			_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('days',?)", *a.Days)
		}
		if err == nil && a.Webhook != nil {
			err = storeWebhook(tx, box, *a.Webhook)
		}
		if err == nil && a.Redact != nil {
			_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('redact',?)", map[bool]int{true: 1}[*a.Redact])
		}
		if err == nil && a.Senders != nil {
			_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('senders',?)", senders)
		}
		if err == nil && a.SessionMinutes != nil {
			_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('session_minutes',?)", *a.SessionMinutes)
		}
		if err == nil && a.NotifyLang != nil {
			_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('notify_lang',?)", *a.NotifyLang)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err == nil {
			cfg.Lock()
			if a.Webhook != nil {
				cfg.webhook = *a.Webhook
			}
			if a.Redact != nil {
				cfg.redact = *a.Redact
			}
			if a.NotifyLang != nil {
				cfg.lang = *a.NotifyLang
			}
			if a.Senders != nil {
				cfg.senders, _ = parseSenders(senders)
			}
			cfg.Unlock()
		}
		reply(w, true, err)
	})
	api.HandleFunc("POST /api/v1/test", func(w http.ResponseWriter, r *http.Request) {
		if webhookURL() == "" {
			http.Error(w, "missing", 409)
			return
		}
		body, _ := json.Marshal(map[string]any{"event": "test", "rule": "DS LogPort", "device": "LogPort", "message": say("Testbenachrichtigung").in(notifyLanguage()), "timestamp": time.Now().UTC()})
		res, err := db.Exec("INSERT INTO queue(body,due) SELECT ?,unixepoch() WHERE (SELECT count(*) FROM queue)<10000", string(body))
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				err = errors.New("queue full")
			}
		}
		reply(w, true, err)
	})
}
