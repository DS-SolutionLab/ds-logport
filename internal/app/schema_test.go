package app

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func openRawDB(t *testing.T, path string) {
	t.Helper()
	var err error
	db, err = sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
}

func userVersion(t *testing.T) int {
	t.Helper()
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSchemaVersioning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	initDB(path)
	if v := userVersion(t); v != schemaVersion {
		t.Fatalf("fresh database version %d", v)
	}
	if _, err := db.Exec("PRAGMA user_version=99"); err != nil {
		t.Fatal(err)
	}
	if err := migrateSchema(); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatal("newer schema accepted", err)
	}
	db.Close()

	openRawDB(t, filepath.Join(t.TempDir(), "legacy.db"))
	if _, err := db.Exec("CREATE TABLE events(id INTEGER PRIMARY KEY,raw TEXT); INSERT INTO events(raw) VALUES('x')"); err != nil {
		t.Fatal(err)
	}
	backups := 0
	oldBackup, oldMigrations := preMigrationBackup, migrations
	t.Cleanup(func() { preMigrationBackup, migrations = oldBackup, oldMigrations })
	preMigrationBackup = func() error { backups++; return nil }
	migrations = []func(*sql.Tx) error{
		func(tx *sql.Tx) error {
			if ok, err := tableExists(tx, "events"); !ok || err != nil {
				return err
			}
			_, err := tx.Exec("ALTER TABLE events ADD COLUMN note TEXT DEFAULT 'migrated'")
			return err
		},
		func(tx *sql.Tx) error {
			if _, err := tx.Exec("UPDATE events SET note='half'"); err != nil {
				return err
			}
			return errors.New("broken step")
		},
	}
	if err := migrateTo(3); err == nil || !strings.Contains(err.Error(), "2 -> 3") {
		t.Fatal("failing migration not reported", err)
	}
	var note string
	if err := db.QueryRow("SELECT note FROM events").Scan(&note); err != nil || note != "migrated" {
		t.Fatal("step 1 missing or step 2 not rolled back", note, err)
	}
	if v := userVersion(t); v != 2 || backups != 1 {
		t.Fatalf("version %d, backups %d", v, backups)
	}
	migrations = migrations[:1]
	if err := migrateTo(2); err != nil || backups != 1 {
		t.Fatal("current schema migrated again", err, backups)
	}
}

func TestRestoreRejectsNewerSchema(t *testing.T) {
	h := backupFixture(t)
	restoreShutdown = func() {}
	if _, err := db.Exec("PRAGMA user_version=99"); err != nil {
		t.Fatal(err)
	}
	w := backupRequest(t, h, "POST", "/api/v1/backups", "", 201)
	name := strings.Split(strings.Split(w.Body.String(), `"name":"`)[1], `"`)[0]
	w = backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"`+name+`"}`, 422)
	if !strings.Contains(w.Body.String(), "newer release") {
		t.Fatal(w.Body.String())
	}
}
