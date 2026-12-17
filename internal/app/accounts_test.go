package app

import (
	"encoding/base32"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLogin(t *testing.T) {
	if otp([]byte("12345678901234567890"), 1) != "287082" {
		t.Fatal("RFC vector")
	}
	initDB(t.TempDir() + "/auth.db")
	defer db.Close()
	t.Setenv("SETUP_CIDRS", "")
	admin := ticket()
	h := handler(admin)
	call := func(k, action string, p map[string]string, status int) map[string]string {
		b, _ := json.Marshal(p)
		req := httptest.NewRequest("POST", "/api/v1/auth/"+action, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+k)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %d expected %d", action, w.Code, status)
		}
		var result map[string]string
		json.Unmarshal(w.Body.Bytes(), &result)
		for _, cookie := range w.Result().Cookies() {
			if strings.HasSuffix(cookie.Name, sessionCookie) && cookie.MaxAge >= 0 {
				result["session"] = cookie.Value
			}
		}
		return result
	}
	canRead := func(k string) bool {
		r := httptest.NewRequest("GET", "/api/v1/stats", nil)
		r.Header.Set("Authorization", "Bearer "+k)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code == 200
	}
	if canRead(admin) {
		t.Fatal("bootstrap grants direct access")
	}
	p := map[string]string{"name": "daniel", "password": "test-password-123"}
	other := map[string]string{"name": "other", "password": "test-password-123"}
	otherInfo := call("", "begin", other, 200)
	other["ticket"] = otherInfo["ticket"]
	osd, _ := base32.StdEncoding.DecodeString(otherInfo["secret"])
	other["code"] = otp(osd, time.Now().Unix()/30)
	info := call("", "begin", p, 200)
	p["ticket"] = info["ticket"]
	seed, _ := base32.StdEncoding.DecodeString(info["secret"])
	p["code"] = otp(seed, time.Now().Unix()/30-1)
	result := call("", "finish", p, 200)
	session := result["session"]
	call("", "finish", other, 401)
	if !canRead(session) || canRead(admin) {
		t.Fatal("access")
	}
	call("", "begin", p, 401)
	call("", "login", p, 401)
	invite := call(session, "invite", map[string]string{"name": "guest", "role": "reader"}, 200)
	guest := map[string]string{"name": "guest", "invitation": invite["invitation"], "password": p["password"]}
	data := call("", "begin", guest, 200)
	gseed, _ := base32.StdEncoding.DecodeString(data["secret"])
	guest["ticket"] = data["ticket"]
	guest["code"] = otp(gseed, time.Now().Unix()/30)
	read := call("", "finish", guest, 200)["session"]
	if !canRead(read) {
		t.Fatal("reader denied")
	}
	call(read, "users", guest, 401)
	call(session, "delete", guest, 200)
	if canRead(read) {
		t.Fatal("deleted user")
	}
	var audited int
	if db.QueryRow("SELECT count(*) FROM audit_events WHERE user='daniel' AND action IN ('Benutzer eingeladen: guest (Lesezugriff)','Benutzer gelöscht: guest')").Scan(&audited); audited != 2 {
		t.Fatalf("user administration audited %d times", audited)
	}
	call(session, "logout", nil, 200)
	if canRead(session) {
		t.Fatal("logout")
	}
	h = handler(admin)
	p["code"] = otp(seed, time.Now().Unix()/30)
	session = call("", "login", p, 200)["session"]
	call("", "login", p, 401)
	p["code"] = result["recovery"]
	call("", "login", p, 401)
	p["code"] = otp(seed, time.Now().Unix()/30+1)
	p["newPassword"] = "changed-password-123"
	call("", "forgot", p, 401)
	p["recovery"] = result["recovery"]
	p["code"] = "wrong"
	call("", "forgot", p, 401)
	p["code"] = otp(seed, time.Now().Unix()/30+1)
	changed := call("", "forgot", p, 200)
	if changed["recovery"] == "" || changed["recovery"] == result["recovery"] || canRead(session) {
		t.Fatal("reset failed to rotate or invalidate")
	}
	p["password"] = p["newPassword"]
	call("", "replace-authenticator", p, 401)
	p["recovery"] = changed["recovery"]
	p["invitation"] = call("", "replace-authenticator", p, 200)["reset"]
	data = call("", "begin", p, 200)
	seed, _ = base32.StdEncoding.DecodeString(data["secret"])
	p["ticket"] = data["ticket"]
	p["code"] = otp(seed, time.Now().Unix()/30)
	call("", "finish", p, 200)
	p["code"] = result["recovery"]
	call("", "login", p, 401)
	if canRead(session) {
		t.Fatal("old session")
	}
	h = handler(admin)
	p["code"] = "000000"
	for i := 0; i < 5; i++ {
		call("", "login", p, 401)
	}
	p["code"] = otp(seed, time.Now().Unix()/30+1)
	call("", "login", p, 429)
}

func TestAuthRateLimit(t *testing.T) {
	initDB(t.TempDir() + "/auth.db")
	defer db.Close()
	t.Setenv("SETUP_CIDRS", "")
	a := newAccounts("test")
	call := func(action, remote, forwarded string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/auth/"+action, strings.NewReader(`{"name":"daniel"}`))
		r.RemoteAddr = remote
		r.Header.Set("X-Real-IP", forwarded)
		w := httptest.NewRecorder()
		a.serve(w, r)
		if w.Code != want {
			t.Fatalf("%s from %s with %q: got %d, want %d", action, remote, forwarded, w.Code, want)
		}
	}

	call("begin", "192.0.2.1:1234", "", 200)
	for i := 0; i < 19; i++ {
		call("finish", "192.0.2.1:1234", "", 401)
	}
	call("finish", "[::ffff:192.0.2.1]:1234", "192.0.2.2", 429)
	call("finish", "192.0.2.2:1234", "", 401)
	ip := netip.MustParseAddr("192.0.2.1")
	a.attempts[ip] = authAttempts{until: time.Now().Unix() - 1, count: 20}
	call("finish", "192.0.2.1:1234", "", 401)

	for i := 0; i < 20; i++ {
		call("finish", "127.0.0.1:1234", "198.51.100.1", 401)
	}
	call("finish", "127.0.0.1:1234", "198.51.100.1", 429)
	call("finish", "127.0.0.1:1234", "198.51.100.2", 401)
	call("finish", "127.0.0.1:1234", "", 401)
	call("finish", "127.0.0.1:1234", "not-an-ip", 401)
	call("finish", "192.0.2.1:1234", "198.51.100.1", 401)

	a.overall = authAttempts{until: time.Now().Unix() + 60, count: 300}
	call("finish", "203.0.113.1:1234", "", 429)
}

func TestAuthRateLimitCapacity(t *testing.T) {
	initDB(t.TempDir() + "/auth.db")
	defer db.Close()
	a := newAccounts("test")
	for i := 0; i < 4096; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		a.attempts[ip] = authAttempts{until: time.Now().Unix() + 60, count: 1}
	}
	call := func(want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/auth/finish", strings.NewReader(`{"name":"daniel"}`))
		r.RemoteAddr = "192.0.2.1:1234"
		w := httptest.NewRecorder()
		a.serve(w, r)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
	}
	call(503)
	a.attempts[netip.MustParseAddr("10.0.0.0")] = authAttempts{until: time.Now().Unix() - 1, count: 1}
	call(401)
}

func TestDeletingAccountRemovesSavedViewsAndSessions(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	a := newAccounts(ticket())
	admin := httptest.NewRecorder()
	if _, err := a.issueSession(admin, httptest.NewRequest("POST", "https://log.example/", nil), "admin", "admin", false); err != nil {
		t.Fatal(err)
	}
	guest := httptest.NewRecorder()
	if _, err := a.issueSession(guest, httptest.NewRequest("POST", "https://log.example/", nil), "guest", "reader", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO accounts VALUES('guest','reader',x'01',x'02',x'03',0,x'04');
		INSERT INTO saved_views(user,name,query) VALUES('guest','Router','device=router')`); err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("POST", "/api/v1/auth/delete", strings.NewReader(`{"name":"guest"}`))
	r.AddCookie(admin.Result().Cookies()[0])
	w := httptest.NewRecorder()
	a.serve(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var accounts, sessions, views int
	if err := db.QueryRow("SELECT (SELECT count(*) FROM accounts WHERE name='guest'),(SELECT count(*) FROM web_sessions WHERE user='guest'),(SELECT count(*) FROM saved_views WHERE user='guest')").Scan(&accounts, &sessions, &views); err != nil {
		t.Fatal(err)
	}
	if accounts != 0 || sessions != 0 || views != 0 {
		t.Fatalf("deleted account state remains: accounts=%d sessions=%d views=%d", accounts, sessions, views)
	}
}

func TestFirstStart(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	t.Setenv("ADMIN_TOKEN_FILE", "")
	t.Setenv("ADMIN_TOKEN", "")
	path := t.TempDir() + "/key"
	k, err := masterKey(path)
	if err != nil || len(k) != 64 {
		t.Fatal(err)
	}
	k2, err := masterKey(path)
	if err != nil || k != k2 {
		t.Fatal("key changed")
	}
	legacy := strings.Repeat("k", 64)
	t.Setenv("ADMIN_TOKEN", legacy)
	imported := t.TempDir() + "/key"
	if k, err = masterKey(imported); err != nil || k != legacy {
		t.Fatal("legacy key", err)
	}
	t.Setenv("ADMIN_TOKEN", "")
	if k, err = masterKey(imported); err != nil || k != legacy {
		t.Fatal("legacy key not persisted", err)
	}
	t.Setenv("SETUP_CIDRS", "192.0.2.4/32")
	req := httptest.NewRequest("POST", "/", nil)
	req.Header.Set("X-Real-IP", "192.0.2.4")
	req.RemoteAddr = "192.0.2.3:1234"
	if allowFirst(req) {
		t.Fatal("untrusted header")
	}
	req.RemoteAddr = "127.0.0.1:1234"
	if !allowFirst(req) {
		t.Fatal("loopback proxy")
	}
	req.Header.Del("X-Real-IP")
	if allowFirst(req) {
		t.Fatal("missing source")
	}
}
