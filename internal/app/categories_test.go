package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestCategoryRulesReclassifyAndFilter(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	for _, raw := range []string{"Login failed", "Port down", "Unmatched event"} {
		if err := save(parse("127.0.0.1", raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ category, raw string }{
		{"security", "Login failed"}, {"network", "Port down"}, {"other", "Unmatched event"},
	} {
		list, err := search(context.Background(), Filter{Category: tc.category, Limit: 10})
		if err != nil || len(list) != 1 || list[0].Raw != tc.raw {
			t.Fatalf("category %s: %+v, %v", tc.category, list, err)
		}
	}
	api := http.NewServeMux()
	categoryAPI(api, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(v)
	})
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/categories", strings.NewReader(`{"category":"application","pattern":"Unmatched"}`)))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	list, err := search(context.Background(), Filter{Category: "application", Limit: 10})
	if err != nil || len(list) != 1 || list[0].Raw != "Unmatched event" {
		t.Fatalf("reclassified event: %+v, %v", list, err)
	}
	if _, err := search(context.Background(), Filter{Category: "invalid"}); err == nil {
		t.Fatal("invalid category accepted")
	}
	oldest, err := search(context.Background(), Filter{Limit: 2, OldestFirst: true})
	if err != nil || len(oldest) != 2 || oldest[0].Raw != "Login failed" {
		t.Fatalf("oldest order: %+v, %v", oldest, err)
	}
	next, err := search(context.Background(), Filter{Limit: 2, OldestFirst: true, After: oldest[1].ID})
	if err != nil || len(next) != 1 || next[0].Raw != "Unmatched event" {
		t.Fatalf("ascending pagination: %+v, %v", next, err)
	}
}

func TestCustomCategoryGroups(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	api := http.NewServeMux()
	categoryAPI(api, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(v)
	})
	call := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w
	}
	var group categoryGroup
	json.NewDecoder(call("POST", "/api/v1/groups", `{"label":"Backup","color":"teal"}`, 200).Body).Decode(&group)
	call("POST", "/api/v1/groups", `{"label":"backup","color":"teal"}`, 422)
	call("POST", "/api/v1/groups", `{"label":"Bad","color":"#fff"}`, 400)
	call("POST", "/api/v1/categories", `{"category":"`+group.Key+`","pattern":"hyper backup"}`, 200)
	if err := save(parse("127.0.0.1", "Hyper Backup task finished")); err != nil {
		t.Fatal(err)
	}
	if list, err := search(context.Background(), Filter{Category: group.Key, Limit: 10}); err != nil || len(list) != 1 {
		t.Fatalf("custom group filter: %+v, %v", list, err)
	}
	call("PUT", "/api/v1/groups/"+group.Key, `{"label":"Sicherungen","color":"pink"}`, 200)
	call("PUT", "/api/v1/groups/"+group.Key, `{"label":"","color":"pink"}`, 400)
	call("PUT", "/api/v1/groups/security", `{"label":"","color":"red"}`, 200)
	call("DELETE", "/api/v1/groups/other", "", 422)
	call("DELETE", "/api/v1/groups/"+group.Key, "", 200)
	if validCategory(group.Key) {
		t.Fatal("deleted group still valid")
	}
	if list, err := search(context.Background(), Filter{Category: "other", Limit: 10}); err != nil || len(list) != 1 {
		t.Fatalf("events of deleted group not moved to other: %+v, %v", list, err)
	}
	var rules int
	if db.QueryRow("SELECT count(*) FROM category_rules WHERE category=?", group.Key).Scan(&rules); rules != 0 {
		t.Fatal("rules of deleted group remain")
	}
}

func TestCategoryLimits(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	api := http.NewServeMux()
	categoryAPI(api, func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(w).Encode(v)
	})
	call := func(path, body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s: got %d, want %d: %s", path, w.Code, status, w.Body.String())
		}
	}
	for i := len(builtinGroups); i < maxCategoryGroups; i++ {
		call("/api/v1/groups", `{"label":"Limit group `+strconv.Itoa(i)+`","color":"teal"}`, 200)
	}
	call("/api/v1/groups", `{"label":"One too many","color":"teal"}`, 422)

	var existing int
	if err := db.QueryRow("SELECT count(*) FROM category_rules").Scan(&existing); err != nil {
		t.Fatal(err)
	}
	for i := existing; i < maxCategoryRules; i++ {
		call("/api/v1/categories", `{"category":"security","pattern":"limit-rule-`+strconv.Itoa(i)+`"}`, 200)
	}
	call("/api/v1/categories", `{"category":"security","pattern":"limit-rule-overflow"}`, 422)
}
