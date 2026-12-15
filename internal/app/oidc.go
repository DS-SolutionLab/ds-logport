package app

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type oidcConfig struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
}

type oidcAttempt struct {
	nonce, verifier string
	expires         time.Time
	config          oidcConfig
}

type oidcService struct {
	sync.Mutex
	box      cipher.AEAD
	accounts *accounts
	attempts map[string]oidcAttempt
	client   *http.Client
}

func newOIDC(a *accounts) (*oidcService, error) {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS oidc_users(
		issuer TEXT NOT NULL, subject TEXT NOT NULL, name TEXT NOT NULL,
		role TEXT NOT NULL, PRIMARY KEY(issuer,subject))`)
	if err != nil {
		return nil, err
	}
	return &oidcService{
		box: a.box, accounts: a, attempts: make(map[string]oidcAttempt),
		client: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (s *oidcService) load() (oidcConfig, error) {
	var c oidcConfig
	sealed, ok, err := storedSetting("oidc")
	if err != nil || !ok {
		return c, err
	}
	plain, err := s.box.Open(nil, nil, sealed, []byte("oidc"))
	if err != nil {
		return c, errors.New("OIDC settings cannot be decrypted")
	}
	err = json.Unmarshal(plain, &c)
	return c, err
}

func oidcURL(raw string, redirect bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("HTTPS URL without credentials, query or fragment required")
	}
	if redirect && u.Path != "/api/v1/oidc/callback" {
		return errors.New("invalid OIDC redirect path")
	}
	return nil
}

func (s *oidcService) context(ctx context.Context) context.Context {
	if s.client != nil {
		return oidc.ClientContext(ctx, s.client)
	}
	return ctx
}

func oidcProvider(ctx context.Context, c oidcConfig) (*oidc.Provider, error) {
	if err := oidcURL(c.Issuer, false); err != nil {
		return nil, err
	}
	p, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, err
	}
	var metadata struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err = p.Claims(&metadata); err != nil {
		return nil, err
	}
	if oidcURL(p.Endpoint().AuthURL, false) != nil || oidcURL(p.Endpoint().TokenURL, false) != nil || oidcURL(metadata.JWKSURL, false) != nil {
		return nil, errors.New("OIDC endpoints require HTTPS")
	}
	return p, nil
}

func (s *oidcService) endpoints(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("GET /api/v1/oidc/config", func(w http.ResponseWriter, r *http.Request) {
		c, err := s.load()
		reply(w, map[string]any{"issuer": c.Issuer, "clientId": c.ClientID, "redirectUrl": c.RedirectURL, "hasSecret": c.ClientSecret != ""}, err)
	})
	api.HandleFunc("POST /api/v1/oidc/config", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Issuer, ClientID, ClientSecret, RedirectURL string
			Disable                                     bool
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		s.Lock()
		defer s.Unlock()
		old, err := s.load()
		if err != nil {
			reply(w, nil, err)
			return
		}
		issuer := strings.TrimSpace(input.Issuer)
		issuer = strings.TrimSuffix(issuer, "/.well-known/openid-configuration")
		c := oidcConfig{Issuer: issuer, ClientID: strings.TrimSpace(input.ClientID),
			ClientSecret: input.ClientSecret, RedirectURL: strings.TrimSpace(input.RedirectURL)}
		if input.Disable {
			c = oidcConfig{}
		} else {
			if c.ClientSecret == "" && c.Issuer == old.Issuer && c.ClientID == old.ClientID {
				c.ClientSecret = old.ClientSecret
			}
			if c.ClientID == "" || len(c.ClientID) > 1024 || len(c.ClientSecret) > 4096 ||
				oidcURL(c.Issuer, false) != nil || oidcURL(c.RedirectURL, true) != nil {
				http.Error(w, "invalid OIDC configuration", 400)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			ctx = s.context(ctx)
			if _, err := oidcProvider(ctx, c); err != nil {
				log.Printf("OIDC discovery: %v", err)
				http.Error(w, "OIDC discovery failed", 502)
				return
			}
		}
		raw, err := json.Marshal(c)
		if err != nil {
			reply(w, nil, err)
			return
		}
		tx, err := db.Begin()
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		_, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES('oidc',?)", s.box.Seal(nil, nil, raw, []byte("oidc")))
		if err == nil && (input.Disable || c.Issuer != old.Issuer || c.ClientID != old.ClientID) {
			_, err = tx.Exec("DELETE FROM web_sessions WHERE oidc=1")
		}
		if err == nil {
			err = tx.Commit()
		}
		if err == nil {
			s.attempts = make(map[string]oidcAttempt)
		}
		reply(w, true, err)
	})
	api.HandleFunc("GET /api/v1/oidc/users", func(w http.ResponseWriter, r *http.Request) {
		c, err := s.load()
		if err != nil {
			reply(w, nil, err)
			return
		}
		rows, err := db.Query("SELECT subject,name,role FROM oidc_users WHERE issuer=? ORDER BY name", c.Issuer)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		users := []map[string]string{}
		for rows.Next() {
			var subject, name, role string
			if err := rows.Scan(&subject, &name, &role); err != nil {
				reply(w, nil, err)
				return
			}
			users = append(users, map[string]string{"subject": subject, "name": name, "role": role})
		}
		reply(w, users, rows.Err())
	})
	api.HandleFunc("POST /api/v1/oidc/users", func(w http.ResponseWriter, r *http.Request) {
		var u struct{ Subject, Name, Role string }
		if json.NewDecoder(r.Body).Decode(&u) != nil || strings.TrimSpace(u.Subject) != u.Subject ||
			u.Subject == "" || len(u.Subject) > 255 || strings.TrimSpace(u.Name) == "" ||
			len(u.Name) > 80 || u.Role != "reader" && u.Role != "admin" {
			http.Error(w, "invalid", 400)
			return
		}
		s.Lock()
		defer s.Unlock()
		c, err := s.load()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if c.Issuer == "" {
			http.Error(w, "OIDC not configured", 409)
			return
		}
		tx, err := db.Begin()
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		_, err = tx.Exec("INSERT OR REPLACE INTO oidc_users VALUES(?,?,?,?)", c.Issuer, u.Subject, strings.TrimSpace(u.Name), u.Role)
		if err == nil {
			_, err = tx.Exec("DELETE FROM web_sessions WHERE oidc=1 AND user=?", oidcUserID(c.Issuer, u.Subject))
		}
		if err == nil {
			err = tx.Commit()
		}
		reply(w, true, err)
	})
	api.HandleFunc("DELETE /api/v1/oidc/users", func(w http.ResponseWriter, r *http.Request) {
		var u struct{ Subject string }
		if json.NewDecoder(r.Body).Decode(&u) != nil || u.Subject == "" {
			http.Error(w, "invalid", 400)
			return
		}
		s.Lock()
		defer s.Unlock()
		c, err := s.load()
		if err != nil {
			reply(w, nil, err)
			return
		}
		tx, err := db.Begin()
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		_, err = tx.Exec("DELETE FROM oidc_users WHERE issuer=? AND subject=?", c.Issuer, u.Subject)
		if err == nil {
			_, err = tx.Exec("DELETE FROM web_sessions WHERE oidc=1 AND user=?", oidcUserID(c.Issuer, u.Subject))
		}
		if err == nil {
			err = tx.Commit()
		}
		reply(w, true, err)
	})
}

func oidcUserID(issuer, subject string) string {
	return "oidc:" + url.QueryEscape(issuer) + ":" + url.QueryEscape(subject)
}

func (s *oidcService) login(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil || c.Issuer == "" {
		http.Error(w, "OIDC not configured", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ctx = s.context(ctx)
	provider, err := oidcProvider(ctx, c)
	if err != nil {
		log.Printf("OIDC discovery: %v", err)
		http.Error(w, "OIDC provider unavailable", 502)
		return
	}
	state, nonce, verifier := ticket(), ticket(), oauth2.GenerateVerifier()
	s.Lock()
	for k, attempt := range s.attempts {
		if time.Now().After(attempt.expires) {
			delete(s.attempts, k)
		}
	}
	if len(s.attempts) >= 1024 {
		s.Unlock()
		http.Error(w, "too many OIDC requests", 503)
		return
	}
	s.attempts[state] = oidcAttempt{nonce: nonce, verifier: verifier, expires: time.Now().Add(5 * time.Minute), config: c}
	s.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName(r, "logport_oidc"), Value: state, Path: "/", HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: 300})
	oauth := oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.RedirectURL, Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}
	http.Redirect(w, r, oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (s *oidcService) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(cookieName(r, "logport_oidc"))
	if err != nil || cookie.Value == "" || cookie.Value != r.URL.Query().Get("state") {
		ssoFailed(w, r, "state")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(r, "logport_oidc"), Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteLaxMode})
	s.Lock()
	attempt, ok := s.attempts[cookie.Value]
	delete(s.attempts, cookie.Value)
	s.Unlock()
	if !ok || time.Now().After(attempt.expires) || r.URL.Query().Get("code") == "" {
		ssoFailed(w, r, "expired")
		return
	}
	c, err := s.load()
	if err != nil || c != attempt.config {
		ssoFailed(w, r, "changed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ctx = s.context(ctx)
	provider, err := oidcProvider(ctx, c)
	if err != nil {
		log.Printf("OIDC discovery: %v", err)
		ssoFailed(w, r, "unavailable")
		return
	}
	oauth := oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.RedirectURL, Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}
	token, err := oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(attempt.verifier))
	if err != nil {
		detail := oidcExchangeFailure(err)
		log.Printf("OIDC exchange failed: %s", detail)
		ssoFailed(w, r, "failed", "detail", detail)
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		ssoFailed(w, r, "token")
		return
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: c.ClientID}).Verify(ctx, raw)
	if err != nil || id.Nonce != attempt.nonce || id.Subject == "" {
		ssoFailed(w, r, "verify")
		return
	}
	s.Lock()
	defer s.Unlock()
	current, err := s.load()
	if err != nil || current != c {
		ssoFailed(w, r, "changed")
		return
	}
	var name, role string
	err = db.QueryRow("SELECT name,role FROM oidc_users WHERE issuer=? AND subject=?", c.Issuer, id.Subject).Scan(&name, &role)
	if errors.Is(err, sql.ErrNoRows) {
		ssoFailed(w, r, "unapproved", "sub", id.Subject)
		return
	}
	if err != nil {
		log.Print("OIDC user lookup: ", err)
		ssoFailed(w, r, "storage")
		return
	}
	if _, err = s.accounts.issueSession(w, r, oidcUserID(c.Issuer, id.Subject), role, true); err != nil {
		log.Print("OIDC session: ", err)
		ssoFailed(w, r, "storage")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ssoFailed sends the browser back to the login screen, which shows a translated message.
func ssoFailed(w http.ResponseWriter, r *http.Request, code string, extra ...string) {
	q := url.Values{"sso": {code}}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}

func oidcExchangeFailure(err error) string {
	var response *oauth2.RetrieveError
	if errors.As(err, &response) {
		code := "provider_error"
		providerCode := strings.ReplaceAll(response.ErrorCode, " ", "_")
		switch providerCode {
		case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
			"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable":
			code = providerCode
		}
		if response.Response != nil {
			return fmt.Sprintf("%s (HTTP %d)", code, response.Response.StatusCode)
		}
		return code
	}
	var request *url.Error
	if errors.As(err, &request) {
		if request.Timeout() {
			return "provider_timeout"
		}
		return "provider_connection_failed"
	}
	if err.Error() == "oauth2: server response missing access_token" {
		return "access_token_missing"
	}
	return "invalid_token_response"
}

func (s *oidcService) displayName(id string) (string, error) {
	issuer, subject, ok := strings.Cut(strings.TrimPrefix(id, "oidc:"), ":")
	if !ok {
		return "", errors.New("invalid OIDC user identifier")
	}
	issuer, err := url.QueryUnescape(issuer)
	if err != nil {
		return "", err
	}
	subject, err = url.QueryUnescape(subject)
	if err != nil {
		return "", err
	}
	var name string
	err = db.QueryRow("SELECT name FROM oidc_users WHERE issuer=? AND subject=?", issuer, subject).Scan(&name)
	return name, err
}
