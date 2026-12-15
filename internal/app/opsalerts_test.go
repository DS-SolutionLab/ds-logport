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
