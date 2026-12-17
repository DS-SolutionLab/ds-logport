package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSavedViewsPerUserAndValidation(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	a := newAccounts(strings.Repeat("a", 32))
	mux := http.NewServeMux()
	savedViewsAPI(mux, a, func(w http.ResponseWriter, value any, err error) {
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(value)
	})
	user := func(name string) *http.Cookie {
		w := httptest.NewRecorder()
		if _, err := a.issueSession(w, httptest.NewRequest("GET", "/", nil), name, "reader", false); err != nil {
			t.Fatal(err)
		}
		return w.Result().Cookies()[0]
	}
	alice, bob := user("alice"), user("bob")
	call := func(cookie *http.Cookie, method, path, body string, status int) string {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	call(alice, "POST", "/api/v1/views", `{"name":"Netzwerk","query":"category=network&order=oldest"}`, 200)
	if !strings.Contains(call(alice, "GET", "/api/v1/views", "", 200), `"name":"Netzwerk"`) ||
		strings.Contains(call(bob, "GET", "/api/v1/views", "", 200), `"Netzwerk"`) {
		t.Fatal("saved view leaked across users")
	}
	call(alice, "POST", "/api/v1/views", `{"name":"Bad","query":"category=invalid"}`, 400)
	call(bob, "DELETE", "/api/v1/views/1", "", 404)
	call(alice, "DELETE", "/api/v1/views/1", "", 200)
	call(nil, "GET", "/api/v1/views", "", 401)

	for i := 0; i < maxSavedViews; i++ {
		body := fmt.Sprintf(`{"name":"View %d","query":"q=test"}`, i)
		call(alice, "POST", "/api/v1/views", body, 200)
	}
	call(alice, "POST", "/api/v1/views", `{"name":"One too many","query":"q=test"}`, 422)
}

func TestStartupRemovesOrphanedLocalSavedViews(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO saved_views(user,name,query) VALUES
		('deleted-user','Old filter','device=old'),
		('oidc:https%3A%2F%2Fissuer:subject','SSO filter','device=sso')`); err != nil {
		t.Fatal(err)
	}
	newAccounts(ticket())
	var local, oidc int
	if err := db.QueryRow("SELECT (SELECT count(*) FROM saved_views WHERE user='deleted-user'),(SELECT count(*) FROM saved_views WHERE user LIKE 'oidc:%')").Scan(&local, &oidc); err != nil {
		t.Fatal(err)
	}
	if local != 0 || oidc != 1 {
		t.Fatalf("orphan cleanup removed the wrong views: local=%d oidc=%d", local, oidc)
	}
}
