package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var categoryColors = map[string]bool{"amber": true, "sky": true, "violet": true, "green": true, "red": true, "pink": true, "teal": true, "gray": true}
var categoryKey = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)

const maxCategoryGroups = 50
const maxCategoryRules = 200

// Built-in groups keep their keys so saved views and exports stay stable; an empty label means the UI's translated default.
var builtinGroups = []categoryGroup{
	{Key: "security", Color: "amber", Position: 1},
	{Key: "network", Color: "sky", Position: 2},
	{Key: "system", Color: "violet", Position: 3},
	{Key: "application", Color: "green", Position: 4},
	{Key: "other", Color: "gray", Position: 1000},
}

type categoryGroup struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Color    string `json:"color"`
	Position int    `json:"position"`
	Rules    int    `json:"rules"`
}

type categoryRule struct {
	ID       int64  `json:"id"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
}

func validCategory(s string) bool {
	var ok bool
	return categoryKey.MatchString(s) && db.QueryRow("SELECT EXISTS(SELECT 1 FROM category_groups WHERE key=?)", s).Scan(&ok) == nil && ok
}

func initCategories() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS category_rules(id INTEGER PRIMARY KEY,category TEXT NOT NULL,pattern TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS event_categories(event INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,category TEXT NOT NULL);
		CREATE INDEX IF NOT EXISTS event_category ON event_categories(category,event);
		CREATE TABLE IF NOT EXISTS category_groups(key TEXT PRIMARY KEY,label TEXT NOT NULL,color TEXT NOT NULL,position INTEGER NOT NULL)`); err != nil {
		return err
	}
	for _, g := range builtinGroups {
		if _, err := db.Exec("INSERT OR IGNORE INTO category_groups(key,label,color,position) VALUES(?,?,?,?)", g.Key, g.Label, g.Color, g.Position); err != nil {
			return err
		}
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM settings WHERE key='categories_seeded'").Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		// The initial rules are deliberately editable; first match wins.
		for _, rule := range []categoryRule{
			{Category: "security", Pattern: "login"},
			{Category: "security", Pattern: "authentication"},
			{Category: "security", Pattern: "password"},
			{Category: "security", Pattern: "firewall"},
			{Category: "security", Pattern: "connection refused"},
			{Category: "network", Pattern: "port "},
			{Category: "network", Pattern: "link "},
			{Category: "network", Pattern: "interface "},
			{Category: "network", Pattern: "dhcp"},
			{Category: "network", Pattern: "wlan"},
			{Category: "network", Pattern: "vpn"},
			{Category: "system", Pattern: "disk"},
			{Category: "system", Pattern: "cpu"},
			{Category: "system", Pattern: "memory"},
			{Category: "application", Pattern: "container"},
			{Category: "application", Pattern: "service"},
		} {
			if _, err := db.Exec("INSERT INTO category_rules(category,pattern) VALUES(?,?)", rule.Category, rule.Pattern); err != nil {
				return err
			}
		}
		if _, err := db.Exec("INSERT INTO settings(key,value) VALUES('categories_seeded',1)"); err != nil {
			return err
		}
	}
	return recategorize(context.Background(), true)
}

func categoryFor(tx interface{ QueryRow(string, ...any) *sql.Row }, raw string) (string, error) {
	var category string
	err := tx.QueryRow("SELECT category FROM category_rules WHERE instr(lower(?),lower(pattern))>0 ORDER BY id LIMIT 1", raw).Scan(&category)
	if errors.Is(err, sql.ErrNoRows) {
		return "other", nil
	}
	return category, err
}

func recategorize(ctx context.Context, missingOnly bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := reclassify(tx, missingOnly); err != nil {
		return err
	}
	return tx.Commit()
}

func reclassify(tx *sql.Tx, missingOnly bool) error {
	query := `INSERT INTO event_categories(event,category)
		SELECT e.id,coalesce((SELECT r.category FROM category_rules r WHERE instr(lower(e.raw||' '||e.device),lower(r.pattern))>0 ORDER BY r.id LIMIT 1),'other')
		FROM events e WHERE 1`
	if missingOnly {
		query += ` AND NOT EXISTS (SELECT 1 FROM event_categories ec WHERE ec.event=e.id)`
	}
	query += ` ON CONFLICT(event) DO UPDATE SET category=excluded.category`
	_, err := tx.Exec(query)
	return err
}

func validGroup(g categoryGroup) bool {
	label := strings.TrimSpace(g.Label)
	return categoryColors[g.Color] && label == g.Label && utf8.RuneCountInString(label) <= 40 && !strings.ContainsAny(label, "\r\n\t")
}

func groupAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("GET /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT g.key,g.label,g.color,g.position,(SELECT count(*) FROM category_rules r WHERE r.category=g.key) FROM category_groups g ORDER BY g.position,g.rowid")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []categoryGroup{}
		for rows.Next() {
			var g categoryGroup
			if err := rows.Scan(&g.Key, &g.Label, &g.Color, &g.Position, &g.Rules); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, g)
		}
		reply(w, list, rows.Err())
	})
	api.HandleFunc("POST /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		var g categoryGroup
		if json.NewDecoder(r.Body).Decode(&g) != nil || !validGroup(g) || g.Label == "" {
			http.Error(w, "invalid group", 400)
			return
		}
		var n, taken int
		if err := db.QueryRow("SELECT count(*),coalesce(sum(lower(label)=lower(?)),0) FROM category_groups", g.Label).Scan(&n, &taken); err != nil {
			reply(w, nil, err)
			return
		}
		if n >= maxCategoryGroups {
			http.Error(w, "group limit reached", 422)
			return
		}
		if taken > 0 {
			http.Error(w, "group name taken", 422)
			return
		}
		g.Key = fmt.Sprintf("g%x", time.Now().UnixNano())
		_, err := db.Exec("INSERT INTO category_groups(key,label,color,position) VALUES(?,?,?,(SELECT coalesce(max(position),0)+1 FROM category_groups WHERE key<>'other'))", g.Key, g.Label, g.Color)
		reply(w, g, err)
	})
	api.HandleFunc("PUT /api/v1/groups/{key}", func(w http.ResponseWriter, r *http.Request) {
		var g categoryGroup
		builtin := false
		for _, b := range builtinGroups {
			builtin = builtin || b.Key == r.PathValue("key")
		}
		if json.NewDecoder(r.Body).Decode(&g) != nil || !validGroup(g) || g.Label == "" && !builtin {
			http.Error(w, "invalid group", 400)
			return
		}
		var taken bool
		if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM category_groups WHERE key<>? AND label<>'' AND lower(label)=lower(?))", r.PathValue("key"), g.Label).Scan(&taken); err != nil {
			reply(w, nil, err)
			return
		}
		if taken {
			http.Error(w, "group name taken", 422)
			return
		}
		res, err := db.Exec("UPDATE category_groups SET label=?,color=? WHERE key=?", g.Label, g.Color, r.PathValue("key"))
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				http.Error(w, "group not found", 404)
				return
			}
		}
		reply(w, true, err)
	})
	api.HandleFunc("DELETE /api/v1/groups/{key}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		if key == "other" {
			http.Error(w, "fallback group cannot be deleted", 422)
			return
		}
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		res, err := tx.Exec("DELETE FROM category_groups WHERE key=?", key)
		if err != nil {
			reply(w, nil, err)
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			http.Error(w, "group not found", 404)
			return
		}
		if _, err = tx.Exec("DELETE FROM category_rules WHERE category=?", key); err == nil {
			if err = reclassify(tx, false); err == nil {
				err = tx.Commit()
			}
		}
		reply(w, true, err)
	})
}

func categoryAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	groupAPI(api, reply)
	api.HandleFunc("GET /api/v1/categories", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT id,category,pattern FROM category_rules ORDER BY id")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []categoryRule{}
		for rows.Next() {
			var rule categoryRule
			if err := rows.Scan(&rule.ID, &rule.Category, &rule.Pattern); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, rule)
		}
		reply(w, list, rows.Err())
	})
	saveRule := func(w http.ResponseWriter, r *http.Request) {
		var rule categoryRule
		if json.NewDecoder(r.Body).Decode(&rule) != nil || !validCategory(rule.Category) || strings.TrimSpace(rule.Pattern) == "" || strings.TrimLeft(rule.Pattern, " \t") != rule.Pattern || len(rule.Pattern) < 2 || len(rule.Pattern) > 120 {
			http.Error(w, "invalid category rule", 400)
			return
		}
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		var n int
		err = tx.QueryRow("SELECT count(*) FROM category_rules").Scan(&n)
		if err == nil && r.Method == "POST" && n >= maxCategoryRules {
			http.Error(w, "category rule limit", 422)
			return
		}
		if err == nil {
			if r.Method == "POST" {
				_, err = tx.Exec("INSERT INTO category_rules(category,pattern) VALUES(?,?)", rule.Category, rule.Pattern)
			} else {
				var res sql.Result
				res, err = tx.Exec("UPDATE category_rules SET category=?,pattern=? WHERE id=?", rule.Category, rule.Pattern, r.PathValue("id"))
				if err == nil {
					var changed int64
					changed, err = res.RowsAffected()
					if err == nil && changed == 0 {
						http.Error(w, "category rule not found", 404)
						return
					}
				}
			}
		}
		if err == nil {
			err = reclassify(tx, false)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, true, nil)
	}
	api.HandleFunc("POST /api/v1/categories", saveRule)
	api.HandleFunc("PUT /api/v1/categories/{id}", saveRule)
	api.HandleFunc("DELETE /api/v1/categories/{id}", func(w http.ResponseWriter, r *http.Request) {
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer tx.Rollback()
		res, err := tx.Exec("DELETE FROM category_rules WHERE id=?", r.PathValue("id"))
		if err != nil {
			reply(w, nil, err)
			return
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			http.Error(w, "category rule not found", 404)
			return
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		if err := reclassify(tx, false); err == nil {
			err = tx.Commit()
		}
		reply(w, true, err)
	})
}
