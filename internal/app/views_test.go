package app

import (
	"encoding/json"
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
}
