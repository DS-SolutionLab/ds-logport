package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type savedView struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Query string `json:"query"`
}

const maxSavedViews = 50

func initSavedViews() error {
	_, err := db.Exec("CREATE TABLE IF NOT EXISTS saved_views(id INTEGER PRIMARY KEY,user TEXT NOT NULL,name TEXT NOT NULL,query TEXT NOT NULL,UNIQUE(user,name))")
	return err
}

func savedViewsAPI(api *http.ServeMux, accountsStore *accounts, reply func(http.ResponseWriter, any, error)) {
	user := func(r *http.Request) (string, error) {
		g, _, err := accountsStore.storedSession(r)
		if err != nil {
			return "", err
		}
		if g.User == "" {
			return "", errors.New("session required")
		}
		return g.User, nil
	}
	api.HandleFunc("GET /api/v1/views", func(w http.ResponseWriter, r *http.Request) {
		name, err := user(r)
		if err != nil {
			http.Error(w, "session required", 401)
			return
		}
		rows, err := db.Query("SELECT id,name,query FROM saved_views WHERE user=? ORDER BY name", name)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		out := []savedView{}
		for rows.Next() {
			var v savedView
			if err := rows.Scan(&v.ID, &v.Name, &v.Query); err != nil {
				reply(w, nil, err)
				return
			}
			out = append(out, v)
		}
		reply(w, out, rows.Err())
	})
	api.HandleFunc("POST /api/v1/views", func(w http.ResponseWriter, r *http.Request) {
		name, err := user(r)
		if err != nil {
			http.Error(w, "session required", 401)
			return
		}
		var v savedView
		if json.NewDecoder(r.Body).Decode(&v) != nil || strings.TrimSpace(v.Name) != v.Name || len(v.Name) < 1 || len(v.Name) > 80 || !validViewQuery(v.Query) {
			http.Error(w, "invalid view", 400)
			return
		}
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		var count int
		if err = tx.QueryRow("SELECT count(*) FROM saved_views WHERE user=?", name).Scan(&count); err != nil {
			reply(w, nil, err)
			return
		}
		if count >= maxSavedViews {
			http.Error(w, "view limit reached", 422)
			return
		}
		var taken bool
		if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM saved_views WHERE user=? AND name=?)", name, v.Name).Scan(&taken); err != nil {
			reply(w, nil, err)
			return
		}
		if taken {
			http.Error(w, "view name taken", 422)
			return
		}
		_, err = tx.Exec("INSERT INTO saved_views(user,name,query) VALUES(?,?,?)", name, v.Name, v.Query)
		if err == nil {
			err = tx.Commit()
		}
		reply(w, true, err)
	})
	api.HandleFunc("DELETE /api/v1/views/{id}", func(w http.ResponseWriter, r *http.Request) {
		name, err := user(r)
		if err != nil {
			http.Error(w, "session required", 401)
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			http.Error(w, "invalid view id", 400)
			return
		}
		res, err := db.ExecContext(r.Context(), "DELETE FROM saved_views WHERE id=? AND user=?", id, name)
		if err != nil {
			reply(w, nil, err)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if n == 0 {
			http.NotFound(w, r)
			return
		}
		reply(w, true, nil)
	})
}

func validViewQuery(raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return false
	}
	for key, vals := range q {
		if len(vals) != 1 {
			return false
		}
		switch key {
		case "q", "device", "source":
			if len(vals[0]) > 256 {
				return false
			}
		case "category":
			if vals[0] != "" && !validCategory(vals[0]) {
				return false
			}
		case "level":
			if vals[0] != "" {
				n, e := strconv.Atoi(vals[0])
				if e != nil || n < -1 || n > 7 {
					return false
				}
			}
		case "since", "until":
			n, e := strconv.ParseInt(vals[0], 10, 64)
			if e != nil || n < 0 {
				return false
			}
		case "order":
			if vals[0] != "oldest" && vals[0] != "newest" {
				return false
			}
		case "period":
			n, e := strconv.Atoi(vals[0])
			if e != nil || n < 0 || n > 604800 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
