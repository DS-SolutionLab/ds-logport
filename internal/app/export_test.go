package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExportFiltersPaginationAndCSV(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	for i := 0; i < 105; i++ {
		if err := save(parse("127.0.0.1", "Login failed")); err != nil {
			t.Fatal(err)
		}
	}
	if err := save(parse("127.0.0.1", "  =1+1")); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	exportAPI(mux)
	req := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	w := req("/api/v1/events/export?format=json&category=security&order=oldest")
	var events []Event
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &events) != nil || len(events) != 105 || events[0].ID >= events[104].ID {
		t.Fatalf("export: %d %d %s", w.Code, len(events), w.Body.String())
	}
	w = req("/api/v1/events/export?format=csv&q=%3D1%2B1")
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff")))
	reader.Comma = ';'
	rows, err := reader.ReadAll()
	if w.Code != 200 || err != nil || len(rows) != 2 || rows[1][6] != "'  =1+1" {
		t.Fatalf("CSV: %d %v %v", w.Code, err, rows)
	}
	for _, path := range []string{"?format=xml", "?format=json&category=unknown", "?format=json&since=bad"} {
		if w := req("/api/v1/events/export" + path); w.Code != 400 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	if _, err := collectExport(context.Background(), Filter{Limit: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestExportRejectsOverflowWithoutPartialResponse(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxExportEvents; i++ {
		if _, err := tx.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(1,'dev','src',3,'log')"); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	exportAPI(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/events/export?format=json", nil))
	if w.Code != 413 || strings.Contains(w.Body.String(), `"raw"`) {
		t.Fatalf("overflow: %d %s", w.Code, w.Body.String())
	}
}

func TestExportRejectsOversizedPayload(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Repeat("x", 65535)
	for i := 0; i < 257; i++ {
		if _, err := tx.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(1,'dev','src',3,?)", raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := collectExport(context.Background(), Filter{}); err != errExportSize {
		t.Fatalf("oversized export: %v", err)
	}
}
