package app

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func useWebhook(t *testing.T, url string) {
	t.Helper()
	cfg.Lock()
	old := cfg.webhook
	cfg.webhook = url
	cfg.Unlock()
	t.Cleanup(func() { cfg.Lock(); cfg.webhook = old; cfg.Unlock() })
}

func testMux(t *testing.T, register func(*http.ServeMux, func(http.ResponseWriter, any, error))) func(method, path, body string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	register(mux, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(w).Encode(v)
	})
	return func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
}

func TestSettingsReplaceLegacyEnvironment(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	useWebhook(t, "")
	box := newAccounts(ticket()).box
	id := ticket()
	if _, err := db.Exec("INSERT INTO settings VALUES('hook',?)", box.Seal(nil, nil, []byte(id), []byte("hook:https://ha.example.invalid"))); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HA_ORIGIN", "https://ha.example.invalid")
	t.Setenv("WEBHOOK_REDACT", "1")
	t.Setenv("SYSLOG_CIDRS", "192.0.2.0/24")
	t.Setenv("DEVICE_MAP", `{"192.0.2.9":"Router"}`)
	if err := loadConfig(box); err != nil {
		t.Fatal(err)
	}
	if webhookURL() != "https://ha.example.invalid/api/webhook/"+id || !redactMessages() || allowedSender(&net.UDPAddr{IP: net.ParseIP("198.51.100.1")}) {
		t.Fatal("legacy import")
	}
	var sealed, alias string
	if err := db.QueryRow("SELECT value FROM settings WHERE key='webhook'").Scan(&sealed); err != nil || strings.Contains(sealed, id) {
		t.Fatal("webhook not encrypted", err)
	}
	if err := db.QueryRow("SELECT alias FROM names WHERE source='192.0.2.9'").Scan(&alias); err != nil || alias != "Router" {
		t.Fatal("device map", err)
	}

	call := testMux(t, settingsAPI)
	for _, body := range []string{`{"days":0}`, `{"webhook":"http://example.invalid/hook"}`, `{"webhook":"https://user@example.invalid/hook"}`, `{"senders":"nonsense"}`} {
		if w := call("POST", "/api/v1/settings", body); w.Code != 400 {
			t.Fatal(body, w.Code)
		}
	}
	if w := call("POST", "/api/v1/settings", `{"webhook":"https://hooks.example.invalid/secret-path?token=secret","redact":false,"senders":"192.0.2.0/24 198.51.100.7"}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if !allowedSender(&net.UDPAddr{IP: net.ParseIP("198.51.100.7")}) || redactMessages() {
		t.Fatal("settings not applied")
	}
	if w := call("GET", "/api/v1/settings", ""); strings.Contains(w.Body.String(), "secret") || !strings.Contains(w.Body.String(), `"kind":"custom"`) {
		t.Fatal(w.Body.String())
	}

	if _, err := db.Exec("INSERT INTO queue(id,body,due) VALUES(7,'{}',0); INSERT INTO incidents(ts,rule,device,event,count,status,delivery) VALUES(1,'r','d',0,1,'pending',7)"); err != nil {
		t.Fatal(err)
	}
	if w := call("POST", "/api/v1/settings", `{"webhook":"","senders":""}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	var queued int
	var status string
	if err := db.QueryRow("SELECT (SELECT count(*) FROM queue),(SELECT status FROM incidents)").Scan(&queued, &status); err != nil || queued != 0 || status != "local" {
		t.Fatal("disabled webhook keeps queue", queued, status, err)
	}
	if _, err := db.Exec("DELETE FROM names"); err != nil {
		t.Fatal(err)
	}

	if err := loadConfig(box); err != nil {
		t.Fatal(err)
	}
	if webhookURL() != "" || redactMessages() || !allowedSender(&net.UDPAddr{IP: net.ParseIP("198.51.100.1")}) {
		t.Fatal("legacy environment overrides UI settings")
	}
	if err := db.QueryRow("SELECT count(*) FROM names").Scan(&queued); err != nil || queued != 0 {
		t.Fatal("device map imported twice", err)
	}
}

func TestSettingsDoNotLockConfigWhileWaitingForDatabase(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	if err := loadConfig(newAccounts(ticket()).box); err != nil {
		t.Fatal(err)
	}
	call := testMux(t, settingsAPI)
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		call("POST", "/api/v1/settings", `{"days":42}`)
	}()

	time.Sleep(25 * time.Millisecond)
	read := make(chan struct{})
	go func() {
		cfg.RLock()
		cfg.RUnlock()
		close(read)
	}()

	blocked := false
	select {
	case <-read:
	case <-time.After(100 * time.Millisecond):
		blocked = true
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	<-done
	if blocked {
		t.Fatal("settings held the config lock while waiting for SQLite")
	}
}

func TestAPIKeys(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	admin, reader := strings.Repeat("a", 32), strings.Repeat("r", 32)
	t.Setenv("READ_TOKEN", admin)
	if _, err := loadKeys(admin); err == nil {
		t.Fatal("reused admin token accepted")
	}
	t.Setenv("READ_TOKEN", reader)
	keys, err := loadKeys(admin)
	if err != nil {
		t.Fatal(err)
	}
	scope := func(token string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return keys.scope(r)
	}
	call := testMux(t, keys.serve)
	if w := call("POST", "/api/v1/keys", `{"name":"HA","scope":"admin"}`); w.Code != 400 {
		t.Fatal(w.Code)
	}
	var created struct{ Key string }
	if err := json.NewDecoder(call("POST", "/api/v1/keys", `{"name":"HA","scope":"ingest"}`).Body).Decode(&created); err != nil || !strings.HasPrefix(created.Key, "lp_") {
		t.Fatal(created, err)
	}
	if scope(created.Key) != "ingest" || scope(reader) != "read" || scope(admin) != "" {
		t.Fatal("scopes")
	}
	digest := sha256.Sum256([]byte(created.Key))
	list := call("GET", "/api/v1/keys", "").Body.String()
	if strings.Contains(list, created.Key) || strings.Contains(list, string(digest[:])) || !strings.Contains(list, "READ_TOKEN (Container)") {
		t.Fatal(list)
	}
	var legacy int
	if err := db.QueryRow("SELECT id FROM api_keys WHERE scope='read'").Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	call("DELETE", "/api/v1/keys/"+strconv.Itoa(legacy), "")
	if scope(reader) != "" {
		t.Fatal("revoked key still valid")
	}
	if keys, err = loadKeys(admin); err != nil || scope(reader) != "" || scope(created.Key) != "ingest" {
		t.Fatal("restart restored a revoked key", err)
	}
}
