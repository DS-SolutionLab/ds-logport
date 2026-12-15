package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

var scopes = map[string]bool{"read": true, "write": true, "ingest": true}

type apiKey struct {
	id    int64
	scope string
	used  int64
}

// Keys are stored as SHA-256 digests. They carry 256 random bits, so a slow hash adds nothing.
type apiKeys struct {
	sync.Mutex
	active map[[32]byte]apiKey
}

func loadKeys(admin string) (*apiKeys, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,scope TEXT NOT NULL,hash BLOB NOT NULL UNIQUE,created INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0)`); err != nil {
		return nil, err
	}
	seen := map[string]string{admin: "ADMIN_TOKEN"}
	for _, legacy := range []struct{ env, scope string }{{"READ_TOKEN", "read"}, {"MCP_WRITE_TOKEN", "write"}, {"INGEST_TOKEN", "ingest"}} {
		token := secret(legacy.env)
		if token == "" {
			continue
		}
		if len(token) < 32 || seen[token] != "" {
			return nil, errors.New("invalid " + legacy.env + ": use independent tokens of at least 32 characters")
		}
		seen[token] = legacy.env
		digest := sha256.Sum256([]byte(token))
		if _, err := db.Exec("INSERT OR IGNORE INTO api_keys(name,scope,hash,created) VALUES(?,?,?,unixepoch())", legacy.env+" (Container)", legacy.scope, digest[:]); err != nil {
			return nil, err
		}
	}
	k := &apiKeys{}
	return k, k.reload()
}
func (k *apiKeys) reload() error {
	rows, err := db.Query("SELECT id,scope,hash,used FROM api_keys WHERE revoked=0")
	if err != nil {
		return err
	}
	defer rows.Close()
	active := map[[32]byte]apiKey{}
	for rows.Next() {
		var key apiKey
		var hash []byte
		if err := rows.Scan(&key.id, &key.scope, &hash, &key.used); err != nil {
			return err
		}
		active[[32]byte(hash)] = key
	}
	k.Lock()
	k.active = active
	k.Unlock()
	return rows.Err()
}
func (k *apiKeys) scope(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 32 {
		return ""
	}
	digest := sha256.Sum256([]byte(token))
	now := time.Now().Unix()
	k.Lock()
	key, ok := k.active[digest]
	stale := ok && now-key.used >= 300
	if stale {
		key.used = now
		k.active[digest] = key
	}
	k.Unlock()
	if stale {
		db.Exec("UPDATE api_keys SET used=? WHERE id=?", now, key.id)
	}
	return key.scope
}
func (k *apiKeys) serve(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("GET /api/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT id,name,scope,created,used FROM api_keys WHERE revoked=0 ORDER BY id")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var id, created, used int64
			var name, scope string
			if err := rows.Scan(&id, &name, &scope, &created, &used); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"id": id, "name": name, "scope": scope, "created": created, "used": used})
		}
		reply(w, list, rows.Err())
	})
	api.HandleFunc("POST /api/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Name, Scope string }
		if json.NewDecoder(r.Body).Decode(&a) != nil || !scopes[a.Scope] || strings.TrimSpace(a.Name) == "" || len(a.Name) > 80 {
			http.Error(w, "invalid", 400)
			return
		}
		token := "lp_" + ticket()
		digest := sha256.Sum256([]byte(token))
		res, err := db.Exec("INSERT INTO api_keys(name,scope,hash,created) SELECT ?,?,?,unixepoch() WHERE (SELECT count(*) FROM api_keys WHERE revoked=0)<50", strings.TrimSpace(a.Name), a.Scope, digest[:])
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				http.Error(w, "limit", 422)
				return
			}
			err = k.reload()
		}
		reply(w, map[string]string{"key": token}, err)
	})
	api.HandleFunc("DELETE /api/v1/keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		_, err := db.Exec("UPDATE api_keys SET revoked=1 WHERE id=?", id)
		if err == nil {
			err = k.reload()
		}
		reply(w, true, err)
	})
}
