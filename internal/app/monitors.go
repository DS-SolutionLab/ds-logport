package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

// Monitor device names explicitly opted into a heartbeat check.
func checkSilence(now int64) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT device,minutes,silent,coalesce((SELECT max(ts) FROM events WHERE device=w.device),0) FROM watches w")
	if err != nil {
		return err
	}
	type change struct {
		device  string
		minutes int
		silent  bool
		last    int64
	}
	var changes []change
	for rows.Next() {
		var c change
		if err := rows.Scan(&c.device, &c.minutes, &c.silent, &c.last); err != nil {
			rows.Close()
			return err
		}
		if c.silent != (now-c.last >= int64(c.minutes)*60) {
			changes = append(changes, c)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, c := range changes {
		kind, name, msg := "silent", say("Keine Meldungen"), say("Keine Meldung im erwarteten Zeitraum")
		if c.silent {
			kind, name, msg = "recovered", say("Wieder aktiv"), say("Gerät sendet wieder Meldungen")
		}
		lang := notifyLanguage()
		if _, err = tx.Exec("UPDATE watches SET silent=? WHERE device=?", !c.silent, c.device); err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]any{"device": c.device, "rule": name.in(lang), "event": kind, "message": msg.in(lang), "minutes": c.minutes, "timestamp": time.Unix(now, 0).UTC()})
		if err = enqueue(tx, now, name.in("de"), c.device, 0, 0, body); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func enqueue(tx *sql.Tx, ts int64, name, device string, event int64, count int, body []byte) error {
	status := "local"
	var delivery any
	if webhookURL() != "" {
		res, err := tx.Exec("INSERT INTO queue(body,due) SELECT ?,? WHERE (SELECT count(*) FROM queue)<10000", string(body), ts)
		if err != nil {
			return err
		}
		status = "full"
		if n, _ := res.RowsAffected(); n == 1 {
			delivery, _ = res.LastInsertId()
			status = "pending"
		}
	}
	_, err := tx.Exec("INSERT INTO incidents(ts,rule,device,event,count,status,delivery) VALUES(?,?,?,?,?,?,?)", ts, name, device, event, count, status, delivery)
	return err
}
func watchAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("POST /api/v1/watch", func(w http.ResponseWriter, r *http.Request) {
		var a struct {
			Device  string
			Minutes int
		}
		if json.NewDecoder(r.Body).Decode(&a) != nil || a.Device == "" || len(a.Device) > 255 || a.Minutes < 0 || a.Minutes > 10080 {
			http.Error(w, "invalid", 400)
			return
		}
		var err error
		if a.Minutes == 0 {
			_, err = db.Exec("DELETE FROM watches WHERE device=?", a.Device)
		} else {
			var res sql.Result
			res, err = db.ExecContext(r.Context(), "INSERT INTO watches(device,minutes,silent) SELECT ?,?,0 WHERE EXISTS(SELECT 1 FROM events WHERE device=?) ON CONFLICT(device) DO UPDATE SET minutes=excluded.minutes", a.Device, a.Minutes, a.Device)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 0 {
					http.Error(w, "not found", 404)
					return
				}
			}
		}
		reply(w, true, err)
	})
	api.HandleFunc("GET /api/v1/watch", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		rows, err := db.QueryContext(ctx, "SELECT device,minutes,silent FROM watches ORDER BY device")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var d string
			var m int
			var s bool
			if err := rows.Scan(&d, &m, &s); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"device": d, "minutes": m, "silent": s})
		}
		reply(w, list, rows.Err())
	})
}
