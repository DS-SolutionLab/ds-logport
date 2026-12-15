package app

import (
	"archive/zip"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func backupFixture(t *testing.T) *http.ServeMux {
	t.Helper()
	old := backupDataDir
	backupDataDir = t.TempDir()
	t.Cleanup(func() { backupDataDir = old })
	oldShutdown := restoreShutdown
	restoreShutdown = nil
	t.Cleanup(func() { restoreShutdown = oldShutdown })
	t.Setenv("ADMIN_TOKEN", "")
	t.Setenv("ADMIN_TOKEN_FILE", "")
	initDB(filepath.Join(backupDataDir, "logpulse.db"))
	t.Cleanup(func() { db.Close() })
	if err := writeKey(filepath.Join(backupDataDir, ".logport-key"), strings.Repeat("k", 32)); err != nil {
		t.Fatal(err)
	}
	newAccounts(strings.Repeat("k", 32))
	mux := http.NewServeMux()
	backupHealthAPI(mux, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, "storage error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(v); err != nil {
			t.Error(err)
		}
	})
	return mux
}

func backupRequest(t *testing.T, h http.Handler, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s: got %d: %s", method, path, w.Code, w.Body.String())
	}
	return w
}

func TestBackupSnapshotDownloadAndStagedRestore(t *testing.T) {
	h := backupFixture(t)
	if _, err := db.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(1,'dev','src',3,'WAL record')"); err != nil {
		t.Fatal(err)
	}
	w := backupRequest(t, h, "POST", "/api/v1/backups", "", 201)
	var result struct{ Name string }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !backupName.MatchString(result.Name) {
		t.Fatalf("backup response: %s: %v", w.Body.String(), err)
	}
	if info, err := os.Stat(filepath.Join(backupDir(), result.Name)); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions: %v %v", info, err)
	}
	list := backupRequest(t, h, "GET", "/api/v1/backups", "", 200)
	if !strings.Contains(list.Body.String(), result.Name) {
		t.Fatal(list.Body)
	}
	download := backupRequest(t, h, "GET", "/api/v1/backups/"+result.Name, "", 200)
	if download.Header().Get("Content-Type") != "application/zip" {
		t.Fatal(download.Header())
	}
	z, err := zip.NewReader(strings.NewReader(download.Body.String()), int64(download.Body.Len()))
	if err != nil || len(z.File) != 2 {
		t.Fatalf("downloaded archive: %v", err)
	}
	snapshot := filepath.Join(backupDataDir, "restore-check.db")
	for _, entry := range z.File {
		src, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(src)
		src.Close()
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name == ".logport-key" && string(b) != strings.Repeat("k", 32) {
			t.Fatal("data key missing")
		}
		if entry.Name == "logpulse.db" {
			if err := os.WriteFile(snapshot, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	check, err := sql.Open("sqlite3", snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var raw string
	if err := check.QueryRow("SELECT raw FROM events").Scan(&raw); err != nil || raw != "WAL record" {
		t.Fatalf("snapshot contents: %q, %v", raw, err)
	}
	if _, err := db.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(2,'dev','src',3,'later')"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{}, 1)
	restoreShutdown = func() { stop <- struct{}{} }
	restore := backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"`+result.Name+`"}`, 202)
	if !strings.Contains(restore.Body.String(), `"restart_required":true`) {
		t.Fatal(restore.Body)
	}
	<-stop
	var count int
	if err := db.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 2 {
		t.Fatal("live DB changed", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := applyStagedRestore(); err != nil {
		t.Fatal(err)
	}
	initDB(filepath.Join(backupDataDir, "logpulse.db"))
	if err := db.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 1 {
		t.Fatal("restore did not replace database", count, err)
	}
	if _, err := os.Stat(filepath.Join(backupDataDir, ".restore-pending.zip")); !os.IsNotExist(err) {
		t.Fatal("pending archive not cleared", err)
	}
}

func TestBackupRejectsUnsafeInputAndKeyMismatch(t *testing.T) {
	h := backupFixture(t)
	backupRequest(t, h, "GET", "/api/v1/backups/..%2f.logport-key", "", 400)
	backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"../logpulse.db"}`, 400)
	backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"logport-20260101T010101000000000Z.zip"}`, 404)
	t.Setenv("ADMIN_TOKEN", strings.Repeat("x", 32))
	backupRequest(t, h, "POST", "/api/v1/backups", "", 500)
	backups, err := listBackups()
	if err != nil || len(backups) != 0 {
		t.Fatalf("mismatched key created backup: %v, %v", backups, err)
	}
}

func TestBackupHealth(t *testing.T) {
	h := backupFixture(t)
	if _, err := db.Exec("INSERT INTO queue(body,due) VALUES('test',1)"); err != nil {
		t.Fatal(err)
	}
	got := backupRequest(t, h, "GET", "/api/v1/health", "", 200)
	var status struct {
		Database bool  `json:"database"`
		Storage  bool  `json:"storage"`
		Pending  int64 `json:"pending"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &status); err != nil || !status.Database || !status.Storage || status.Pending != 1 {
		t.Fatalf("health: %s: %v", got.Body, err)
	}
	db.Close()
	failed := backupRequest(t, h, "GET", "/api/v1/health", "", 200)
	if !strings.Contains(failed.Body.String(), `"ok":false`) {
		t.Fatal(failed.Body)
	}
}

func TestRestoreRejectsCorruptArchiveAndRecoversInterruptedSwap(t *testing.T) {
	h := backupFixture(t)
	restoreShutdown = func() {}
	name := "logport-20260101T010101000000000Z.zip"
	if err := os.Mkdir(backupDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir(), name), []byte("not zip"), 0600); err != nil {
		t.Fatal(err)
	}
	backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"`+name+`"}`, 422)
	if _, err := os.Stat(filepath.Join(backupDataDir, ".restore-pending.zip")); !os.IsNotExist(err) {
		t.Fatal("corrupt restore staged", err)
	}
	if err := os.Remove(filepath.Join(backupDir(), name)); err != nil {
		t.Fatal(err)
	}
	w := backupRequest(t, h, "POST", "/api/v1/backups", "", 201)
	var result struct{ Name string }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	backupRequest(t, h, "POST", "/api/v1/backups/restore", `{"name":"`+result.Name+`"}`, 202)
	db.Close()
	rollback := filepath.Join(backupDataDir, ".restore-rollback")
	if err := os.Mkdir(rollback, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(backupDataDir, "logpulse.db"), filepath.Join(rollback, "logpulse.db")); err != nil {
		t.Fatal(err)
	}
	if err := applyStagedRestore(); err != nil {
		t.Fatal("interrupted restore recovery", err)
	}
	initDB(filepath.Join(backupDataDir, "logpulse.db"))
	var integrity string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatal("restored database invalid", err, integrity)
	}
}
