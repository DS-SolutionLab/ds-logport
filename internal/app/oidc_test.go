package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

func TestOIDCAuthorizationAndRevocation(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	a := newAccounts(ticket())
	s, err := newOIDC(a)
	if err != nil {
		t.Fatal(err)
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: private, KeyID: "test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, nonce, challenge, subject string
	wrongNonce := false
	wrongAudience := false
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &private.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				t.Error("PKCE verifier mismatch")
			}
			n := nonce
			if wrongNonce {
				n = "wrong"
			}
			audience := "client"
			if wrongAudience {
				audience = "different-client"
			}
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "nonce": n, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()})
			signed, err := signer.Sign(claims)
			if err != nil {
				t.Error(err)
			}
			raw, err := signed.CompactSerialize()
			if err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "test", "token_type": "Bearer", "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer, subject = provider.URL, "approved-subject"
	s.client = provider.Client()
	c := oidcConfig{Issuer: issuer, ClientID: "client", ClientSecret: "secret", RedirectURL: "https://log.example/api/v1/oidc/callback"}
	data, _ := json.Marshal(c)
	if _, err := db.Exec("INSERT INTO settings VALUES('oidc',?)", s.box.Seal(nil, nil, data, []byte("oidc"))); err != nil {
		t.Fatal(err)
	}
	configAPI := http.NewServeMux()
	s.endpoints(configAPI, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(v)
	})
	body := fmt.Sprintf(`{"issuer":%q,"clientId":"client","redirectUrl":%q}`, issuer+"/.well-known/openid-configuration", c.RedirectURL)
	configReply := httptest.NewRecorder()
	configAPI.ServeHTTP(configReply, httptest.NewRequest("POST", "/api/v1/oidc/config", strings.NewReader(body)))
	if configReply.Code != 200 {
		t.Fatalf("saving discovery URL: %d %s", configReply.Code, configReply.Body.String())
	}
	loaded, err := s.load()
	if err != nil || loaded != c {
		t.Fatalf("config or preserved secret: %+v %v", loaded, err)
	}
	configReply = httptest.NewRecorder()
	configAPI.ServeHTTP(configReply, httptest.NewRequest("GET", "/api/v1/oidc/config", nil))
	if configReply.Code != 200 || strings.Contains(configReply.Body.String(), "secret\"") {
		t.Fatal("OIDC config exposed the client secret")
	}
	if _, err := db.Exec("INSERT INTO oidc_users VALUES(?,?,?,?)", issuer, subject, "Daniel", "admin"); err != nil {
		t.Fatal(err)
	}
	begin := func() (*http.Cookie, url.Values) {
		t.Helper()
		w := httptest.NewRecorder()
		s.login(w, httptest.NewRequest("GET", "https://log.example/api/v1/oidc/login", nil))
		if w.Code != http.StatusFound {
			t.Fatalf("login: %d %s", w.Code, w.Body.String())
		}
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := location.Query()
		nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
		if nonce == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatal("nonce or PKCE missing")
		}
		return w.Result().Cookies()[0], q
	}
	callback := func(cookie *http.Cookie, q url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", "https://log.example/api/v1/oidc/callback?state="+url.QueryEscape(q.Get("state"))+"&code=test", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.callback(w, r)
		return w
	}
	failure := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		if w.Code != http.StatusSeeOther {
			return fmt.Sprint(w.Code)
		}
		target, _ := url.Parse(w.Header().Get("Location"))
		return target.Query().Get("sso")
	}
	cookie, q := begin()
	bad := *cookie
	bad.Value = "wrong"
	if got := failure(callback(&bad, q)); got != "state" {
		t.Fatalf("wrong state accepted: %s", got)
	}
	wrongNonce = true
	if got := failure(callback(cookie, q)); got != "verify" {
		t.Fatalf("wrong nonce accepted: %s", got)
	}
	if got := failure(callback(cookie, q)); got != "expired" {
		t.Fatalf("replayed state accepted: %s", got)
	}
	wrongNonce = false
	wrongAudience = true
	cookie, q = begin()
	if got := failure(callback(cookie, q)); got != "verify" {
		t.Fatalf("wrong audience accepted: %s", got)
	}
	wrongAudience = false
	subject = "not-approved"
	cookie, q = begin()
	w := callback(cookie, q)
	if got := failure(w); got != "unapproved" || !strings.Contains(w.Header().Get("Location"), "sub=not-approved") {
		t.Fatalf("unapproved user accepted: %s %s", got, w.Header().Get("Location"))
	}

	subject = "approved-subject"
	cookie, q = begin()
	w = callback(cookie, q)
	if w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Fatalf("approved login: %d %s", w.Code, w.Body.String())
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.HasSuffix(c.Name, sessionCookie) {
			session = c
		}
	}
	if session == nil {
		t.Fatal("OIDC session cookie missing")
	}
	req := httptest.NewRequest("GET", "https://log.example/api/v1/stats", nil)
	req.AddCookie(session)
	grant, _, err := a.storedSession(req)
	if err != nil || grant.Role != "admin" {
		t.Fatalf("session role: %+v %v", grant, err)
	}
	api := http.NewServeMux()
	s.endpoints(api, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprint(w, "ok")
	})
	revoke := httptest.NewRequest("DELETE", "/api/v1/oidc/users", strings.NewReader(`{"subject":"approved-subject"}`))
	w = httptest.NewRecorder()
	api.ServeHTTP(w, revoke)
	if w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	grant, _, err = a.storedSession(req)
	if err != nil || grant.Role != "" {
		t.Fatalf("revoked session still active: %+v %v", grant, err)
	}
}

func TestOIDCCrossSiteCallbackReachesStateValidation(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	r := httptest.NewRequest("GET", "https://log.example/api/v1/oidc/callback", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	handler(ticket()).ServeHTTP(w, r)
	if w.Code != 303 || w.Header().Get("Location") != "/?sso=state" {
		t.Fatalf("callback did not reach state validation: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestOIDCExchangeFailureRedactsProviderContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"client rejected", &oauth2.RetrieveError{
			Response: &http.Response{StatusCode: 401}, ErrorCode: "invalid_client",
			ErrorDescription: "secret-value", Body: []byte("secret-value"),
		}, "invalid_client (HTTP 401)"},
		{"untrusted error code", &oauth2.RetrieveError{
			Response: &http.Response{StatusCode: 400}, ErrorCode: "secret-value",
		}, "provider_error (HTTP 400)"},
		{"Synology error code", &oauth2.RetrieveError{
			Response: &http.Response{StatusCode: 400}, ErrorCode: "invalid client",
		}, "invalid_client (HTTP 400)"},
		{"connection error", &url.Error{
			Op: "Post", URL: "https://provider.example/?secret=secret-value",
			Err: errors.New("secret-value"),
		}, "provider_connection_failed"},
		{"missing token", errors.New("oauth2: server response missing access_token"), "access_token_missing"},
		{"untrusted error", errors.New("secret-value"), "invalid_token_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := oidcExchangeFailure(tc.err); got != tc.want {
				t.Fatalf("safe diagnostic: got %q, want %q", got, tc.want)
			}
		})
	}
}
