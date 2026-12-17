package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/argon2"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

type grant struct {
	User, Role, Seed, Invite string
	Until                    int64
}
type accounts struct {
	sync.Mutex
	box cipher.AEAD

	tokens   map[string]grant
	attempts map[netip.Addr]authAttempts
	overall  authAttempts
	// Codes are only checked after a valid password or recovery code, so this cannot lock out a user without that secret.
	otpFails map[string]authAttempts
	oidc     *oidcService
}
type authAttempts struct {
	until int64
	count int
}

func randomBytes(n int) []byte {
	v := make([]byte, n)
	if _, err := rand.Read(v); err != nil {
		panic(err)
	}
	return v
}
func ticket() string { return hex.EncodeToString(randomBytes(32)) }
func newAccounts(master string) *accounts {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY,role TEXT NOT NULL,salt BLOB NOT NULL,hash BLOB NOT NULL,seed BLOB NOT NULL,step INTEGER NOT NULL,backup BLOB NOT NULL)`); err != nil {
		panic(err)
	}
	if err := initSessions(); err != nil {
		panic(err)
	}
	if _, err := db.Exec(`DELETE FROM saved_views
		WHERE user NOT LIKE 'oidc:%'
		AND NOT EXISTS (SELECT 1 FROM accounts WHERE accounts.name=saved_views.user)`); err != nil {
		panic(err)
	}
	key := sha256.Sum256([]byte("DS LogPort TOTP v1:" + master))
	block, _ := aes.NewCipher(key[:])
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return &accounts{box: box, tokens: make(map[string]grant), attempts: make(map[netip.Addr]authAttempts), otpFails: make(map[string]authAttempts)}
}
func hashPassword(p string, salt []byte) []byte {
	return argon2.IDKey([]byte(p), salt, 2, 32*1024, 1, 32)
}
func otp(seed []byte, step int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(step))
	m := hmac.New(sha1.New, seed)
	m.Write(buf[:])
	v := m.Sum(nil)
	i := v[len(v)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(v[i:i+4])&0x7fffffff)%1000000)
}
func verifyOTP(seed []byte, code string, now, last int64) int64 {
	for _, step := range []int64{now / 30, now/30 - 1, now/30 + 1} {
		if step > last && hmac.Equal([]byte(code), []byte(otp(seed, step))) {
			return step
		}
	}
	return -1
}

var username = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{2,39}$")

func (a *accounts) issue(g grant, seconds int64) string {
	id := ticket()
	g.Until = time.Now().Unix() + seconds
	a.tokens[id] = g
	return id
}
func (a *accounts) discardTokens(name string) {
	for k, g := range a.tokens {
		if g.User == name {
			delete(a.tokens, k)
		}
	}
}
func (a *accounts) clear(name string) error {
	a.discardTokens(name)
	_, err := db.Exec("DELETE FROM web_sessions WHERE user=?", name)
	return err
}
func (a *accounts) role(r *http.Request) (string, error) {
	a.Lock()
	defer a.Unlock()
	g, _, err := a.storedSession(r)
	return g.Role, err
}

func (a *accounts) currentUser(r *http.Request) string {
	a.Lock()
	defer a.Unlock()
	g, _, err := a.storedSession(r)
	if err != nil {
		log.Print("audit identity lookup failed: ", err)
		return ""
	}
	return g.User
}

// clientIP trusts X-Real-IP only from a reverse proxy on the same host.
func clientIP(r *http.Request) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() {
		if forwarded, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
			return forwarded.Unmap(), nil
		}
	}
	return ip, nil
}
func (a *accounts) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	bad := func() { http.Error(w, "invalid credentials or request", 401) }
	fail := func() { http.Error(w, "storage unavailable", 503) }
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	var p struct{ Name, Password, Code, Ticket, Invitation, Role, NewPassword, Recovery, Lang string }
	if json.NewDecoder(r.Body).Decode(&p) != nil || len(p.Password) > 256 || len(p.NewPassword) > 256 {
		bad()
		return
	}
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	a.Lock()
	defer a.Unlock()
	now := time.Now().Unix()
	for id, g := range a.tokens {
		if g.Until <= now {
			delete(a.tokens, id)
		}
	}
	me, key, err := a.storedSession(r)
	if err != nil {
		fail()
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/auth/")
	if path == "status" {
		var n int
		if db.QueryRow("SELECT count(*) FROM accounts").Scan(&n) != nil {
			fail()
			return
		}
		isOIDC := strings.HasPrefix(me.User, "oidc:")
		name := me.User
		if isOIDC {
			name, err = a.oidc.displayName(me.User)
			if err != nil {
				fail()
				return
			}
		}
		enabled := false
		if a.oidc != nil {
			config, err := a.oidc.load()
			if err != nil {
				fail()
				return
			}
			enabled = config.Issuer != ""
		}
		out(map[string]any{"first": n == 0, "allowed": n != 0 || allowFirst(r), "name": name, "role": me.Role, "oidc": enabled, "oidcSession": isOIDC, "expires": me.Until})
		return
	}
	if path == "logout" {
		if deleteSession(key) != nil {
			fail()
			return
		}
		setSessionCookie(w, r, "", -1)
		out(true)
		return
	}
	if path == "activity" {
		if me.User == "" {
			bad()
			return
		}
		expires, err := refreshSession(w, r, key)
		if err != nil {
			fail()
			return
		}
		out(map[string]int64{"expires": expires})
		return
	}
	if path == "users" && me.Role == "admin" {
		rows, err := db.Query("SELECT name,role FROM accounts ORDER BY name")
		if err != nil {
			fail()
			return
		}
		defer rows.Close()
		users := []map[string]string{}
		for rows.Next() {
			var name, role string
			if rows.Scan(&name, &role) != nil {
				fail()
				return
			}
			users = append(users, map[string]string{"name": name, "role": role})
		}
		out(users)
		return
	}
	if path == "invite" && me.Role == "admin" && username.MatchString(p.Name) && (p.Role == "admin" || p.Role == "reader") {
		var n int
		if db.QueryRow("SELECT count(*) FROM accounts WHERE name=?", p.Name).Scan(&n) != nil || n != 0 {
			http.Error(w, "name unavailable", 409)
			return
		}
		if a.clear(p.Name) != nil {
			fail()
			return
		}
		recordAudit(me.User, "Benutzer eingeladen: "+p.Name+" ("+map[string]string{"admin": "Administrator", "reader": "Lesezugriff"}[p.Role]+")")
		out(map[string]string{"invitation": a.issue(grant{User: p.Name, Role: p.Role, Invite: "invite"}, 900)})
		return
	}
	if path == "delete" && me.Role == "admin" && p.Name != me.User && username.MatchString(p.Name) {
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			fail()
			return
		}
		defer tx.Rollback()
		for _, query := range []string{
			"DELETE FROM accounts WHERE name=?",
			"DELETE FROM web_sessions WHERE user=?",
			"DELETE FROM saved_views WHERE user=?",
		} {
			if _, err = tx.Exec(query, p.Name); err != nil {
				fail()
				return
			}
		}
		if err = tx.Commit(); err != nil {
			fail()
			return
		}
		a.discardTokens(p.Name)
		recordAudit(me.User, "Benutzer gelöscht: "+p.Name)
		out(true)
		return
	}
	if path == "password" {
		if me.User == "" {
			bad()
			return
		}
		p.Name = me.User
	}
	if !username.MatchString(p.Name) {
		bad()
		return
	}
	ip, err := clientIP(r)
	if err != nil {
		http.Error(w, "invalid client address", 400)
		return
	}
	attempts, exists := a.attempts[ip]
	if !exists && len(a.attempts) >= 4096 {
		for addr, entry := range a.attempts {
			if now >= entry.until {
				delete(a.attempts, addr)
			}
		}
		if len(a.attempts) >= 4096 {
			http.Error(w, "authentication rate limit capacity exhausted", 503)
			return
		}
	}
	if now >= attempts.until {
		attempts = authAttempts{until: now + 60}
	}
	if now >= a.overall.until {
		a.overall = authAttempts{until: now + 60}
	}
	if attempts.count >= 20 || a.overall.count >= 300 {
		http.Error(w, "retry later", 429)
		return
	}
	attempts.count++
	a.overall.count++
	a.attempts[ip] = attempts
	var role string
	var seed []byte
	var step int64
	recovery := ""
	switch path {
	case "begin":
		var n int
		if db.QueryRow("SELECT count(*) FROM accounts").Scan(&n) != nil {
			fail()
			return
		}
		inv := a.tokens[p.Invitation]
		if n == 0 && p.Invitation == "" && allowFirst(r) {
			role = "admin"
			p.Invitation = "first"
		} else if (inv.Invite == "invite" || inv.Invite == "reset") && inv.Seed == "" && inv.User == p.Name {
			role = inv.Role
		} else {
			bad()
			return
		}
		seed = randomBytes(20)
		s := base32.StdEncoding.EncodeToString(seed)
		uri := "otpauth://totp/DS%20LogPort:" + p.Name + "?secret=" + s + "&issuer=DS%20LogPort&algorithm=SHA1&digits=6&period=30"
		png, err := qrcode.Encode(uri, qrcode.Medium, 256)
		if err != nil {
			fail()
			return
		}
		out(map[string]string{"secret": s, "qr": base64.StdEncoding.EncodeToString(png), "ticket": a.issue(grant{User: p.Name, Role: role, Seed: s, Invite: p.Invitation}, 300)})
		return
	case "finish":
		g := a.tokens[p.Ticket]
		if g.Seed == "" || g.User != p.Name || len([]rune(p.Password)) < 12 {
			bad()
			return
		}
		if g.Invite == "first" {
			if !allowFirst(r) {
				bad()
				return
			}
			var count int
			if db.QueryRow("SELECT count(*) FROM accounts").Scan(&count) != nil || count != 0 {
				bad()
				return
			}
		} else if a.tokens[g.Invite].Invite != "invite" && a.tokens[g.Invite].Invite != "reset" {
			bad()
			return
		}
		seed, _ = base32.StdEncoding.DecodeString(g.Seed)
		step = verifyOTP(seed, p.Code, now, -1)
		if step < 0 {
			bad()
			return
		}
		role = g.Role
		salt := randomBytes(16)
		recovery = ticket()
		digest := sha256.Sum256([]byte(recovery))
		query := "INSERT INTO accounts VALUES(?,?,?,?,?,?,?)"
		if g.Invite == "first" {
			query = "INSERT INTO accounts SELECT ?,?,?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM accounts)"
		}
		if a.tokens[g.Invite].Invite == "reset" {
			query += " ON CONFLICT(name) DO UPDATE SET salt=excluded.salt,hash=excluded.hash,seed=excluded.seed,step=excluded.step,backup=excluded.backup"
		}
		res, err := db.Exec(query, p.Name, role, salt, hashPassword(p.Password, salt), a.box.Seal(nil, nil, seed, []byte(p.Name)), step, digest[:])
		if err != nil {
			fail()
			return
		}
		if changed, _ := res.RowsAffected(); changed != 1 {
			bad()
			return
		}
		if a.clear(p.Name) != nil {
			fail()
			return
		}
		if g.Invite == "first" && validLanguage(p.Lang) {
			if _, err = db.Exec("INSERT OR IGNORE INTO settings VALUES('notify_lang',?)", p.Lang); err == nil {
				cfg.Lock()
				cfg.lang = p.Lang
				cfg.Unlock()
			}
		}
	case "login", "password", "forgot", "replace-authenticator":
		var salt, hash, encrypted, backup []byte
		var last int64
		err := db.QueryRow("SELECT role,salt,hash,seed,step,backup FROM accounts WHERE name=?", p.Name).Scan(&role, &salt, &hash, &encrypted, &last, &backup)
		if err != nil {
			salt = make([]byte, 16)
		}
		computed := hashPassword(p.Password, salt)
		digest := sha256.Sum256([]byte(strings.TrimSpace(p.Recovery)))
		passwordOK := hmac.Equal(hash, computed)
		recoveryOK := hmac.Equal(backup, digest[:])
		if err != nil {
			bad()
			return
		}
		if path == "replace-authenticator" {
			if !passwordOK || !recoveryOK {
				bad()
				return
			}
			if a.clear(p.Name) != nil {
				fail()
				return
			}
			out(map[string]string{"reset": a.issue(grant{User: p.Name, Role: role, Invite: "reset"}, 900)})
			return
		}
		if path == "forgot" {
			if !recoveryOK {
				bad()
				return
			}
		} else if !passwordOK {
			bad()
			return
		}
		misses := a.otpFails[p.Name]
		if now >= misses.until {
			misses = authAttempts{until: now + 900}
		}
		if misses.count >= 5 {
			http.Error(w, "retry later", 429)
			return
		}
		seed, err = a.box.Open(nil, nil, encrypted, []byte(p.Name))
		if err != nil {
			fail()
			return
		}
		step = verifyOTP(seed, p.Code, now, last)
		if step < 0 {
			misses.count++
			a.otpFails[p.Name] = misses
			bad()
			return
		}
		delete(a.otpFails, p.Name)
		if path == "password" || path == "forgot" {
			if len([]rune(p.NewPassword)) < 12 {
				bad()
				return
			}
			salt = randomBytes(16)
			hash = hashPassword(p.NewPassword, salt)
		}
		original := backup
		if path == "forgot" {
			recovery = ticket()
			next := sha256.Sum256([]byte(recovery))
			backup = next[:]
		}
		result, err := db.Exec("UPDATE accounts SET step=?,salt=?,hash=?,backup=? WHERE name=? AND step=? AND backup=?", step, salt, hash, backup, p.Name, last, original)
		if err != nil {
			fail()
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			bad()
			return
		}
		if path == "password" || path == "forgot" {
			if a.clear(p.Name) != nil {
				fail()
				return
			}
		}
	default:
		bad()
		return
	}
	_, err = a.issueSession(w, r, p.Name, role, false)
	if err != nil {
		fail()
		return
	}
	out(map[string]string{"name": p.Name, "role": role, "recovery": recovery})
}
