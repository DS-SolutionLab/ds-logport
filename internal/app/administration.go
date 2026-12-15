package app

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func initAdministration() error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS incident_ack(incident INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE);
	CREATE TABLE IF NOT EXISTS rule_mutes(rule INTEGER PRIMARY KEY REFERENCES rules(id) ON DELETE CASCADE,until INTEGER NOT NULL);
	CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,user TEXT NOT NULL,action TEXT NOT NULL)`)
	return err
}

func administrationAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("POST /api/v1/incidents/{id}/ack", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			http.Error(w, "invalid incident", 400)
			return
		}
		res, err := db.ExecContext(r.Context(), "INSERT OR IGNORE INTO incident_ack SELECT id FROM incidents WHERE id=?", id)
		if err != nil {
			reply(w, nil, err)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if n == 0 {
			var exists int
			if err = db.QueryRow("SELECT count(*) FROM incidents WHERE id=?", id).Scan(&exists); err != nil {
				reply(w, nil, err)
				return
			}
			if exists == 0 {
				http.NotFound(w, r)
				return
			}
		}
		reply(w, true, nil)
	})
	api.HandleFunc("POST /api/v1/rules/{id}/mute", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		var input struct {
			Minutes int `json:"minutes"`
		}
		if err != nil || id < 1 || json.NewDecoder(r.Body).Decode(&input) != nil || input.Minutes < 0 || input.Minutes > 10080 {
			http.Error(w, "invalid mute", 400)
			return
		}
		res, err := db.ExecContext(r.Context(), "INSERT INTO rule_mutes(rule,until) SELECT id,? FROM rules WHERE id=? ON CONFLICT(rule) DO UPDATE SET until=excluded.until", time.Now().Unix()+int64(input.Minutes)*60, id)
		if err != nil {
			reply(w, nil, err)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if n == 0 {
			http.NotFound(w, r)
			return
		}
		reply(w, true, nil)
	})
	api.HandleFunc("POST /api/v1/incidents/{id}/retry", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			http.Error(w, "invalid incident", 400)
			return
		}
		if webhookURL() == "" {
			http.Error(w, "webhook disabled", 409)
			return
		}
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		var name, device, source, raw string
		var ts, event int64
		var level, count int
		err = tx.QueryRow(`SELECT i.rule,i.device,i.ts,i.event,i.count,e.source,e.level,e.raw
			FROM incidents i JOIN events e ON e.id=i.event
			WHERE i.id=? AND i.status='failed'`, id).Scan(&name, &device, &ts, &event, &count, &source, &level, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "failed incident with original event required", 409)
			return
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		var pending int
		if err = tx.QueryRow("SELECT count(*) FROM queue").Scan(&pending); err != nil {
			reply(w, nil, err)
			return
		}
		if pending >= 10000 {
			http.Error(w, "queue full", 409)
			return
		}
		message := raw
		if redactMessages() {
			message = name
		}
		payload, err := json.Marshal(map[string]any{"event": "alert", "rule": name, "device": device, "source": source, "message": message, "severity": level, "timestamp": time.Unix(ts, 0).UTC(), "id": event, "count": count})
		if err != nil {
			reply(w, nil, err)
			return
		}
		res, err := tx.Exec("INSERT INTO queue(body,due) VALUES(?,unixepoch())", payload)
		if err != nil {
			reply(w, nil, err)
			return
		}
		delivery, err := res.LastInsertId()
		if err != nil {
			reply(w, nil, err)
			return
		}
		_, err = tx.Exec("UPDATE incidents SET status='pending',delivery=? WHERE id=?", delivery, id)
		if err == nil {
			err = tx.Commit()
		}
		reply(w, true, err)
	})
	api.HandleFunc("GET /api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		timeout, err := sessionTimeout()
		if err != nil {
			reply(w, nil, err)
			return
		}
		rows, err := db.Query("SELECT hex(hash),user,role,activity,oidc FROM web_sessions WHERE activity>unixepoch()-? ORDER BY activity DESC LIMIT 200", timeout)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var id, user, role string
			var activity int64
			var oidc int
			if err = rows.Scan(&id, &user, &role, &activity, &oidc); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"id": id, "user": user, "role": role, "activity": activity, "oidc": oidc == 1})
		}
		reply(w, list, rows.Err())
	})
	api.HandleFunc("DELETE /api/v1/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		hash, err := hex.DecodeString(id)
		if err != nil || len(hash) != 32 {
			http.Error(w, "invalid session id", 400)
			return
		}
		res, err := db.ExecContext(r.Context(), "DELETE FROM web_sessions WHERE hash=?", hash)
		if err != nil {
			reply(w, nil, err)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if n == 0 {
			http.NotFound(w, r)
			return
		}
		reply(w, true, nil)
	})
	api.HandleFunc("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT ts,user,action FROM audit_events ORDER BY id DESC LIMIT 100")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var ts int64
			var user, action string
			if err = rows.Scan(&ts, &user, &action); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"time": ts, "user": user, "action": action})
		}
		reply(w, list, rows.Err())
	})
}

type auditResponse struct {
	http.ResponseWriter
	status int
}

func (w *auditResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditResponse) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *auditResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(p)
}

func auditAction(w http.ResponseWriter, r *http.Request, user string, handler http.Handler) {
	if r.Method == "GET" || r.Method == "HEAD" {
		handler.ServeHTTP(w, r)
		return
	}
	record := &auditResponse{ResponseWriter: w}
	handler.ServeHTTP(record, r)
	if record.status != 0 && record.status >= 300 {
		return
	}
	action := r.Method + " " + r.URL.Path
	if strings.HasPrefix(r.URL.Path, "/api/v1/backups/restore") {
		action = "POST /api/v1/backups/restore"
	}
	recordAudit(user, action)
}

func recordAudit(user, action string) {
	if _, err := db.Exec("INSERT INTO audit_events(ts,user,action) VALUES(unixepoch(),?,?)", user, action); err != nil {
		// Failure is visible in the service log; the successful operation cannot be undone.
		log.Print("audit write failed: ", err)
	}
}
