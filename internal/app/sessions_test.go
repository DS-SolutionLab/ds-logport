package app

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPersistentSessionAndInactivity(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	master := ticket()
	h := handler(master)
	a := newAccounts(master)
	login := httptest.NewRecorder()
	id, err := a.issueSession(login, httptest.NewRequest("POST", "https://log.example/", nil), "daniel", "admin", false)
	if err != nil {
		t.Fatal(err)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("session cookie is not protected")
	}
	call := func(handler http.Handler, method, path string, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://log.example"+path, strings.NewReader(body))
		r.AddCookie(cookies[0])
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	h = handler(master)
	if got := call(h, "GET", "/api/v1/stats", "").Code; got != 200 {
		t.Fatalf("session after restart: %d", got)
	}
	hash := sha256.Sum256([]byte(id))
	old := time.Now().Unix() - 300
	if _, err := db.Exec("UPDATE web_sessions SET activity=? WHERE hash=?", old, hash[:]); err != nil {
		t.Fatal(err)
	}
	call(h, "GET", "/api/v1/stats", "")
	var activity int64
	if err := db.QueryRow("SELECT activity FROM web_sessions WHERE hash=?", hash[:]).Scan(&activity); err != nil || activity != old {
		t.Fatalf("background read extended inactivity: %d, %v", activity, err)
	}
	if got := call(h, "POST", "/api/v1/auth/activity", "{}").Code; got != 200 {
		t.Fatalf("activity: %d", got)
	}
	if err := db.QueryRow("SELECT activity FROM web_sessions WHERE hash=?", hash[:]).Scan(&activity); err != nil || activity <= old {
		t.Fatalf("activity was not extended: %d, %v", activity, err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO settings VALUES('session_minutes',1); UPDATE web_sessions SET activity=unixepoch()-61 WHERE hash=?", hash[:]); err != nil {
		t.Fatal(err)
	}
	if got := call(h, "GET", "/api/v1/stats", "").Code; got != 401 {
		t.Fatalf("expired session accepted: %d", got)
	}
}

func TestSessionLogoutAndCrossOrigin(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	master := ticket()
	h := handler(master)
	a := newAccounts(master)
	login := httptest.NewRecorder()
	if _, err := a.issueSession(login, httptest.NewRequest("POST", "https://log.example/", nil), "daniel", "admin", false); err != nil {
		t.Fatal(err)
	}
	cookie := login.Result().Cookies()[0]
	if cookie.Name != "__Host-logport_session" || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("HTTPS session cookie lacks __Host- prefix: %+v", cookie)
	}
	post := func(origin string, auth ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://log.example/api/v1/auth/logout", strings.NewReader("{}"))
		r.Header.Set("Origin", origin)
		for _, v := range auth {
			r.Header.Set("Authorization", v)
		}
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := post("https://evil.example").Code; got != 403 {
		t.Fatalf("cross-origin POST: %d", got)
	}
	if got := post("https://evil.example", "Basic eDp5").Code; got != 403 {
		t.Fatalf("cross-origin POST with non-Bearer Authorization: %d", got)
	}
	w := post("https://log.example")
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("HTTPS response without HSTS")
	}
	if w.Code != 200 || len(w.Result().Cookies()) == 0 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("logout did not remove cookie")
	}
	r := httptest.NewRequest("GET", "https://log.example/api/v1/stats", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	handler(master).ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("revoked session survived restart: %d", w.Code)
	}
}

func TestSessionTimeoutSettingsValidation(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	master := ticket()
	h := handler(master)
	a := newAccounts(master)
	w := httptest.NewRecorder()
	id, err := a.issueSession(w, httptest.NewRequest("POST", "https://log.example/", nil), "daniel", "admin", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		minutes int
		want    int
	}{{0, 400}, {1, 200}, {10080, 200}, {10081, 400}} {
		body, _ := json.Marshal(map[string]int{"sessionMinutes": tc.minutes})
		r := httptest.NewRequest("POST", "/api/v1/settings", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+id)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("minutes %d: got %d want %d", tc.minutes, w.Code, tc.want)
		}
	}
}

func TestLocalHTTPBehindDockerPortForward(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	r := httptest.NewRequest("POST", "http://127.0.0.1:18083/api/v1/auth/status", strings.NewReader("{}"))
	r.RemoteAddr = "172.17.0.1:1234"
	r.Header.Set("Origin", "http://127.0.0.1:18083")
	w := httptest.NewRecorder()
	handler(ticket()).ServeHTTP(w, r)
	if w.Code != 200 || secureRequest(r) || w.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("local Docker access rejected: %d", w.Code)
	}
}
