package app

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const sessionCookie = "logport_session"

// Over HTTPS the __Host- prefix stops sibling subdomains from planting cookies.
func cookieName(r *http.Request, name string) string {
	if secureRequest(r) {
		return "__Host-" + name
	}
	return name
}

func initSessions() error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS web_sessions(
		hash BLOB PRIMARY KEY, user TEXT NOT NULL, role TEXT NOT NULL,
		activity INTEGER NOT NULL, oidc INTEGER NOT NULL DEFAULT 0
	)`)
	return err
}

func sessionTimeout() (int64, error) {
	var minutes int64
	err := db.QueryRow("SELECT coalesce((SELECT value FROM settings WHERE key='session_minutes'),480)").Scan(&minutes)
	if err != nil {
		return 0, err
	}
	if minutes < 1 || minutes > 10080 {
		return 0, errors.New("invalid session timeout")
	}
	return minutes * 60, nil
}

func secureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err == nil && addr.Addr().IsLoopback() && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return !strings.EqualFold(host, "localhost") && !(err == nil && ip.IsLoopback())
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(r, sessionCookie), Value: token, Path: "/", HttpOnly: true,
		Secure: secureRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
	})
}

func (a *accounts) issueSession(w http.ResponseWriter, r *http.Request, user, role string, oidc bool) (string, error) {
	id := ticket()
	hash := sha256.Sum256([]byte(id))
	now := time.Now().Unix()
	timeout, err := sessionTimeout()
	if err != nil {
		return "", err
	}
	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM web_sessions WHERE activity<=?", now-timeout); err != nil {
		return "", err
	}
	if _, err = tx.Exec("INSERT INTO web_sessions(hash,user,role,activity,oidc) VALUES(?,?,?,?,?)", hash[:], user, role, now, oidc); err != nil {
		return "", err
	}
	err = tx.Commit()
	if err != nil {
		return "", err
	}
	setSessionCookie(w, r, id, int(timeout))
	return id, nil
}

func (a *accounts) storedSession(r *http.Request) (grant, string, error) {
	k, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || k == "" {
		c, err := r.Cookie(cookieName(r, sessionCookie))
		if err != nil {
			return grant{}, "", nil
		}
		k = c.Value
	}
	if len(k) != 64 {
		return grant{}, "", nil
	}
	hash := sha256.Sum256([]byte(k))
	var g grant
	var last int64
	err := db.QueryRow("SELECT user,role,activity FROM web_sessions WHERE hash=?", hash[:]).Scan(&g.User, &g.Role, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return grant{}, "", nil
	}
	if err != nil {
		return grant{}, "", err
	}
	timeout, err := sessionTimeout()
	if err != nil {
		return grant{}, "", err
	}
	if last+timeout <= time.Now().Unix() {
		_, err = db.Exec("DELETE FROM web_sessions WHERE hash=?", hash[:])
		return grant{}, "", err
	}
	g.Until = last + timeout
	return g, k, nil
}

func refreshSession(w http.ResponseWriter, r *http.Request, token string) (int64, error) {
	hash := sha256.Sum256([]byte(token))
	timeout, err := sessionTimeout()
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	_, err = db.Exec("UPDATE web_sessions SET activity=? WHERE hash=?", now, hash[:])
	if err == nil {
		setSessionCookie(w, r, token, int(timeout))
	}
	return now + timeout, err
}

func deleteSession(token string) error {
	if token == "" {
		return nil
	}
	hash := sha256.Sum256([]byte(token))
	_, err := db.Exec("DELETE FROM web_sessions WHERE hash=?", hash[:])
	return err
}
