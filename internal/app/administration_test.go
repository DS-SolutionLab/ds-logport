package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestMuteAcknowledgeAndRetry(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	useWebhook(t, "")
	id, err := putRule(context.Background(), 0, Proposal{Name: "Login", Match: "Login", Cooldown: 10})
	if err != nil {
		t.Fatal(err)
	}
	call := testMux(t, administrationAPI)
	path := "/api/v1/rules/" + strconv.FormatInt(id, 10) + "/mute"
	if w := call("POST", path, `{"minutes":60}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if err := save(parse("127.0.0.1", "Login one")); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM incidents").Scan(&n); err != nil || n != 0 {
		t.Fatal("muted rule fired", n, err)
	}
	if w := call("POST", path, `{"minutes":0}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if err := save(parse("127.0.0.1", "Login two")); err != nil {
		t.Fatal(err)
	}
	if w := call("POST", "/api/v1/incidents/1/ack", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err := db.QueryRow("SELECT count(*) FROM incident_ack").Scan(&n); err != nil || n != 1 {
		t.Fatal("ack not recorded", n, err)
	}
	if w := call("POST", "/api/v1/incidents/1/retry", ""); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	useWebhook(t, "https://example.invalid")
	if _, err := db.Exec("UPDATE incidents SET status='failed' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if w := call("POST", "/api/v1/incidents/1/retry", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var status string
	if err := db.QueryRow("SELECT status FROM incidents WHERE id=1").Scan(&status); err != nil || status != "pending" {
		t.Fatal("retry not queued", status, err)
	}
	if err := db.QueryRow("SELECT count(*) FROM queue WHERE body LIKE '%Login two%'").Scan(&n); err != nil || n != 1 {
		t.Fatal("retry payload", n, err)
	}
	if w := call("POST", "/api/v1/incidents/1/retry", ""); w.Code != 409 {
		t.Fatal("duplicate retry", w.Code, w.Body)
	}
}

func TestAuditOnlySuccessfulMutations(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "invalid") {
			http.Error(w, "bad", 400)
			return
		}
		w.WriteHeader(201)
	})
	for _, path := range []string{"/api/v1/rules", "/api/v1/rules/invalid"} {
		w := httptest.NewRecorder()
		auditAction(w, httptest.NewRequest("POST", path, nil), "admin", handler)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM audit_events WHERE user='admin'").Scan(&n); err != nil || n != 1 {
		t.Fatal("audit count", n, err)
	}
}
