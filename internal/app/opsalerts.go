package app

import (
	"database/sql"
	"encoding/json"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Operational self-checks. They run every minute, need no configuration and
// report only state changes: once when a problem starts, once when it ends.

const opsDevice = "DS LogPort"

var backupFailed atomic.Bool
var startedAt = time.Now()

var opsDrops struct {
	sync.Mutex
	seen int64
	last int64
}

type opsProblem struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Since  int64  `json:"since"`
}

var opsTitles = map[string]string{
	"disk":     "Wenig Speicherplatz",
	"database": "Datenbank fast voll",
	"drops":    "Meldungen werden verworfen",
	"delivery": "Benachrichtigungen werden nicht zugestellt",
	"backup":   "Sicherung fehlt oder fehlgeschlagen",
}

func opsProblems(now int64) (map[string]phrase, error) {
	found := map[string]phrase{}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(backupDataDir, &disk); err == nil {
		free, total := disk.Bavail*uint64(disk.Bsize), disk.Blocks*uint64(disk.Bsize)
		if free < 1<<30 || free*20 < total {
			found["disk"] = say("Noch %.1f GiB frei", float64(free)/(1<<30))
		}
	}
	var pages, maxPages int64
	if err := db.QueryRow("SELECT (SELECT page_count FROM pragma_page_count),(SELECT max_page_count FROM pragma_max_page_count)").Scan(&pages, &maxPages); err != nil {
		return nil, err
	}
	if maxPages > 0 && pages*10 >= maxPages*9 {
		found["database"] = say("%d %% der maximalen Größe belegt", pages*100/maxPages)
	}
	opsDrops.Lock()
	if d := dropped.Load(); d > opsDrops.seen {
		opsDrops.seen, opsDrops.last = d, now
	}
	if opsDrops.last > 0 && now-opsDrops.last < 900 {
		found["drops"] = say("%d seit Start, z. B. unbekannter Absender oder Überlast", opsDrops.seen)
	}
	opsDrops.Unlock()
	var failing, queued int
	if err := db.QueryRow("SELECT count(*) FILTER (WHERE tries>=5),count(*) FROM queue").Scan(&failing, &queued); err != nil {
		return nil, err
	}
	if failing > 0 || queued >= 1000 {
		found["delivery"] = say("%d Benachrichtigungen warten auf Zustellung", queued)
	}
	if backupFailed.Load() {
		found["backup"] = say("Die letzte automatische Sicherung ist fehlgeschlagen")
	} else if time.Since(startedAt) > 26*time.Hour {
		list, err := listBackups()
		if err != nil {
			return nil, err
		}
		newest := time.Time{}
		if len(list) > 0 {
			newest, _ = time.Parse("20060102T150405", list[0].Name[8:23])
		}
		if now-newest.Unix() > 26*3600 {
			found["backup"] = say("Seit über 26 Stunden keine neue Sicherung")
		}
	}
	return found, nil
}

func checkOperations(now int64) error {
	found, err := opsProblems(now)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	active := map[string]bool{}
	rows, err := tx.Query("SELECT key FROM ops_alerts")
	if err != nil {
		return err
	}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return err
		}
		active[key] = true
	}
	rows.Close()
	for key, problem := range found {
		detail := problem.in("de")
		if active[key] {
			if _, err := tx.Exec("UPDATE ops_alerts SET detail=? WHERE key=?", detail, key); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec("INSERT INTO ops_alerts(key,detail,since) VALUES(?,?,?)", key, detail, now); err != nil {
			return err
		}
		if err := opsNotify(tx, now, say(opsTitles[key]), problem, "ops_problem"); err != nil {
			return err
		}
	}
	for key := range active {
		if _, ok := found[key]; ok {
			continue
		}
		if _, err := tx.Exec("DELETE FROM ops_alerts WHERE key=?", key); err != nil {
			return err
		}
		if err := opsNotify(tx, now, say("%s · behoben", say(opsTitles[key])), say("Wieder im Normalbereich"), "ops_recovered"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func opsNotify(tx *sql.Tx, now int64, title, detail phrase, kind string) error {
	lang := notifyLanguage()
	body, _ := json.Marshal(map[string]any{"device": opsDevice, "rule": say("Betrieb: %s", title).in(lang), "event": kind, "message": detail.in(lang), "timestamp": time.Unix(now, 0).UTC()})
	return enqueue(tx, now, say("Betrieb: %s", title).in("de")+" · "+detail.in("de"), opsDevice, 0, 0, body)
}

func activeOpsProblems() ([]opsProblem, error) {
	rows, err := db.Query("SELECT key,detail,since FROM ops_alerts ORDER BY since")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []opsProblem{}
	for rows.Next() {
		var p opsProblem
		if err := rows.Scan(&p.Key, &p.Detail, &p.Since); err != nil {
			return nil, err
		}
		p.Title = opsTitles[p.Key]
		list = append(list, p)
	}
	return list, rows.Err()
}
