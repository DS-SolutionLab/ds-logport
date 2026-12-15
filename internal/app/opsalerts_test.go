package app

import (
	"strings"
	"testing"
)

func TestOperationalAlertsReportTransitionsOnce(t *testing.T) {
	old := backupDataDir
	backupDataDir = t.TempDir()
	t.Cleanup(func() { backupDataDir = old; backupFailed.Store(false) })
	initDB(backupDataDir + "/ops.db")
	t.Cleanup(func() { db.Close() })
	opsDrops.seen, opsDrops.last = dropped.Load(), 0
	dropped.Add(1)
	backupFailed.Store(true)
	if _, err := db.Exec("INSERT INTO queue(body,due,tries) VALUES('{}',0,5)"); err != nil {
		t.Fatal(err)
	}
	const now = 1_800_000_000
	incidents := func() []string {
		t.Helper()
		rows, err := db.Query("SELECT rule FROM incidents WHERE device=? ORDER BY id", opsDevice)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var list []string
		for rows.Next() {
			var rule string
			if err := rows.Scan(&rule); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(rule, "Speicherplatz") {
				list = append(list, rule)
			}
		}
		return list
	}
	for range 2 {
		if err := checkOperations(now); err != nil {
			t.Fatal(err)
		}
	}
	if got := incidents(); len(got) != 3 {
		t.Fatalf("expected one alert each for drops, delivery and backup, got %q", got)
	}
	problems, err := activeOpsProblems()
	if err != nil || len(problems) < 3 || problems[0].Title == "" {
		t.Fatal("active problems", problems, err)
	}
	backupFailed.Store(false)
	if _, err := db.Exec("DELETE FROM queue"); err != nil {
		t.Fatal(err)
	}
	if err := checkOperations(now + 901); err != nil {
		t.Fatal(err)
	}
	got := incidents()
	if len(got) != 6 || !strings.HasSuffix(got[5], "behoben · Wieder im Normalbereich") {
		t.Fatalf("expected three recoveries, got %q", got)
	}
}

func TestNotificationsUseChosenLanguage(t *testing.T) {
	initDB(t.TempDir() + "/lang.db")
	t.Cleanup(func() { db.Close() })
	cfg.Lock()
	oldHook, oldLang := cfg.webhook, cfg.lang
	cfg.webhook, cfg.lang = "https://hook.example/x", "en"
	cfg.Unlock()
	t.Cleanup(func() { cfg.Lock(); cfg.webhook, cfg.lang = oldHook, oldLang; cfg.Unlock() })
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := opsNotify(tx, 1_800_000_000, say("%s · behoben", say("Wenig Speicherplatz")), say("Noch %.1f GiB frei", 2.5), "ops_recovered"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var body, rule string
	if err := db.QueryRow("SELECT body FROM queue").Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"rule":"Operations: Low disk space · resolved"`) || !strings.Contains(body, `"message":"2.5 GiB free"`) {
		t.Fatalf("webhook not in English: %s", body)
	}
	if err := db.QueryRow("SELECT rule FROM incidents").Scan(&rule); err != nil || rule != "Betrieb: Wenig Speicherplatz · behoben · Noch 2.5 GiB frei" {
		t.Fatalf("incident must stay canonical German: %q %v", rule, err)
	}
}
