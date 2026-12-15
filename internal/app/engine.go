package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const schema = `
CREATE TABLE IF NOT EXISTS grouping_options(
 rule INTEGER PRIMARY KEY REFERENCES rules(id) ON DELETE CASCADE,
 device_regex INTEGER NOT NULL, shared INTEGER NOT NULL, quiet INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS active_groups(
 rule INTEGER REFERENCES rules(id) ON DELETE CASCADE, device TEXT,
 last_hit INTEGER NOT NULL, notified INTEGER NOT NULL, PRIMARY KEY(rule,device));
CREATE TABLE IF NOT EXISTS watches(device TEXT PRIMARY KEY,minutes INTEGER NOT NULL,silent INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS device_time ON events(device,ts);
CREATE TABLE IF NOT EXISTS conditions(
 rule INTEGER PRIMARY KEY REFERENCES rules(id) ON DELETE CASCADE,
 severity INTEGER NOT NULL, threshold INTEGER NOT NULL, span INTEGER NOT NULL,
 regex INTEGER NOT NULL, paused INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hits(rule INTEGER REFERENCES rules(id) ON DELETE CASCADE,device TEXT,ts INTEGER);
CREATE INDEX IF NOT EXISTS hit_window ON hits(rule,device,ts);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,rule TEXT,device TEXT,event INTEGER,count INTEGER,status TEXT,delivery INTEGER);
CREATE INDEX IF NOT EXISTS delivery_id ON incidents(delivery);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value BLOB);
CREATE TABLE IF NOT EXISTS names(source TEXT PRIMARY KEY,alias TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ops_alerts(key TEXT PRIMARY KEY,detail TEXT NOT NULL,since INTEGER NOT NULL);
`

type Proposal struct {
	DeviceRegex bool   `json:"device_regex,omitempty"`
	Shared      bool   `json:"shared,omitempty"`
	Quiet       bool   `json:"quiet,omitempty"`
	Name        string `json:"name"`
	Device      string `json:"device,omitempty"`
	Match       string `json:"match"`
	Cooldown    int    `json:"cooldown"`
	Severity    *int   `json:"severity,omitempty"`
	Threshold   int    `json:"threshold,omitempty"`
	Window      int    `json:"window,omitempty"`
	Regex       bool   `json:"regex,omitempty"`
	Paused      bool   `json:"paused,omitempty"`
}

func (p Proposal) level() int {
	if p.Severity == nil {
		return -1
	}
	return *p.Severity
}
func (p Proposal) normalized() Proposal {
	if p.Threshold == 0 {
		p.Threshold = 1
	}
	if p.Window == 0 {
		p.Window = 60
	}
	return p
}
func check(p Proposal) error {
	p = p.normalized()
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 100 || len(p.Match) > 256 || len(p.Device) > 255 || p.Cooldown < 10 || p.Cooldown > 86400 || p.level() < -1 || p.level() > 7 || p.Threshold < 1 || p.Threshold > 1000 || p.Window < 1 || p.Window > 86400 || strings.TrimSpace(p.Match) == "" && p.level() < 0 {
		return errors.New("invalid parameters")
	}
	if p.DeviceRegex {
		if p.Device == "" {
			return errors.New("missing device pattern")
		}
		if _, err := regexp.Compile(devicePattern(p.Device)); err != nil {
			return err
		}
	}
	if p.Quiet && p.Threshold != 1 {
		return errors.New("quiet mode requires threshold 1")
	}
	if p.Regex {
		_, err := regexp.Compile("(?i)" + p.Match)
		return err
	}
	return nil
}
func devicePattern(s string) string { return "^(?:" + s + ")$" }
func (p Proposal) group(device string) string {
	if p.Shared {
		return ""
	}
	return device
}

const reminder = 7 * 24 * 60 * 60

type groupState struct{ lastHit, notified int64 }

func (g *groupState) advance(ts int64, quiet int) bool {
	fire := g.notified == 0 || ts-g.lastHit >= int64(quiet) || ts-g.notified >= reminder
	g.lastHit = max(g.lastHit, ts)
	if fire {
		g.notified = ts
	}
	return fire
}
func (p Proposal) matcher() func(string, int, string) bool {
	var rx, dr *regexp.Regexp
	if p.DeviceRegex {
		dr, _ = regexp.Compile(devicePattern(p.Device))
	}
	if p.Regex {
		rx, _ = regexp.Compile("(?i)" + p.Match)
	}
	text := strings.ToLower(p.Match)
	return func(device string, level int, raw string) bool {
		if p.DeviceRegex && (dr == nil || !dr.MatchString(device)) {
			return false
		}
		if !p.DeviceRegex && p.Device != "" && p.Device != device || p.level() >= 0 && (level < 0 || level > p.level()) {
			return false
		}
		if p.Regex {
			return rx != nil && rx.MatchString(raw)
		}
		return strings.Contains(strings.ToLower(raw), text)
	}
}
func putRule(ctx context.Context, id int64, p Proposal) (int64, error) {
	if err := check(p); err != nil {
		return 0, err
	}
	p = p.normalized()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRow("SELECT count(*) FROM rules").Scan(&n); err != nil {
		return 0, err
	}
	if id == 0 && n >= 100 {
		return 0, errors.New("limit")
	}
	if err = tx.QueryRow("SELECT count(*) FROM rules WHERE name=? AND id<>?", p.Name, id).Scan(&n); err != nil {
		return 0, err
	}
	if n != 0 {
		return 0, errors.New("duplicate")
	}
	if id == 0 {
		res, err := tx.Exec("INSERT INTO rules(name,device,pattern,cooldown) VALUES(?,?,?,?)", p.Name, p.Device, p.Match, p.Cooldown)
		if err != nil {
			return 0, err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else {
		res, err := tx.Exec("UPDATE rules SET name=?,device=?,pattern=?,cooldown=? WHERE id=?", p.Name, p.Device, p.Match, p.Cooldown, id)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return 0, errors.New("not found")
		}
		if _, err = tx.Exec("DELETE FROM hits WHERE rule=?", id); err != nil {
			return 0, err
		}
		if _, err = tx.Exec("DELETE FROM fired WHERE rule=?", id); err != nil {
			return 0, err
		}
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO conditions VALUES(?,?,?,?,?,?)", id, p.level(), p.Threshold, p.Window, p.Regex, p.Paused); err != nil {
		return 0, err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO grouping_options VALUES(?,?,?,?)", id, p.DeviceRegex, p.Shared, p.Quiet); err != nil {
		return 0, err
	}
	if _, err = tx.Exec("DELETE FROM active_groups WHERE rule=?", id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// Cache only persisted rules. The ID and matching fields must agree after edits.
type cachedMatcher struct {
	device, pattern    string
	regex, deviceRegex bool
	level              int
	match              func(string, int, string) bool
}

var matcherCache = struct {
	sync.Mutex
	entries map[int64]cachedMatcher
}{entries: make(map[int64]cachedMatcher)}

func (r Rule) matchEvent(e Event) bool {
	matcherCache.Lock()
	c, ok := matcherCache.entries[r.ID]
	if !ok || c.device != r.Device || c.pattern != r.Match || c.regex != r.Regex || c.deviceRegex != r.DeviceRegex || c.level != r.level() {
		if len(matcherCache.entries) >= 200 {
			clear(matcherCache.entries)
		}
		c = cachedMatcher{r.Device, r.Match, r.Regex, r.DeviceRegex, r.level(), r.matcher()}
		matcherCache.entries[r.ID] = c
	}
	matcherCache.Unlock()
	return c.match(e.Device, e.Level, e.Raw)
}

func recordHit(tx *sql.Tx, r Rule, e Event) error {
	if r.Paused || r.MuteUntil > time.Now().Unix() || !r.matchEvent(e) {
		return nil
	}
	key := r.group(e.Device)
	count := 1
	if r.Threshold > 1 {
		if _, err := tx.Exec("DELETE FROM hits WHERE rule=? AND device=? AND ts<=?", r.ID, key, e.Time-int64(r.Window)); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO hits VALUES(?,?,?)", r.ID, key, e.Time); err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT count(*) FROM hits WHERE rule=? AND device=?", r.ID, key).Scan(&count); err != nil {
			return err
		}
		if count < r.Threshold {
			return nil
		}
	}
	if r.Quiet {
		var g groupState
		err := tx.QueryRow("SELECT last_hit,notified FROM active_groups WHERE rule=? AND device=?", r.ID, key).Scan(&g.lastHit, &g.notified)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		fire := g.advance(e.Time, r.Cooldown)
		if _, err = tx.Exec("INSERT OR REPLACE INTO active_groups VALUES(?,?,?,?)", r.ID, key, g.lastHit, g.notified); err != nil {
			return err
		}
		if !fire {
			return nil
		}
	} else {
		x, err := tx.Exec("INSERT INTO fired VALUES(?,?,?) ON CONFLICT(rule,device) DO UPDATE SET ts=excluded.ts WHERE excluded.ts-fired.ts>=?", r.ID, key, e.Time, r.Cooldown)
		if err != nil {
			return err
		}
		if n, _ := x.RowsAffected(); n == 0 {
			return nil
		}
	}
	message := e.Raw
	if redactMessages() {
		message = r.Name
	}
	body, _ := json.Marshal(map[string]any{"event": "alert", "rule": r.Name, "device": e.Device, "source": e.Source, "message": message, "severity": e.Level, "timestamp": time.Unix(e.Time, 0).UTC(), "id": e.ID, "count": count})
	return enqueue(tx, e.Time, r.Name, e.Device, e.ID, count, body)
}
func previewWindow(ctx context.Context, p Proposal) (map[string]any, error) {
	if err := check(p); err != nil {
		return nil, err
	}
	p = p.normalized()
	exact := p.Device
	if p.DeviceRegex {
		exact = ""
	}
	rows, err := db.QueryContext(ctx, "SELECT device,level,raw,ts FROM events WHERE ts>unixepoch()-86400 AND (?='' OR device=?) ORDER BY ts,id", exact, exact)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits, fires := 0, 0
	devices := map[string]int{}
	windows := map[string][]int64{}
	last := map[string]int64{}
	groups := map[string]groupState{}
	matches := p.matcher()
	for rows.Next() {
		var d, s string
		var l int
		var ts int64
		if err := rows.Scan(&d, &l, &s, &ts); err != nil {
			return nil, err
		}
		if !matches(d, l, s) {
			continue
		}
		hits++
		devices[d]++
		d = p.group(d)
		if p.Quiet {
			g := groups[d]
			if g.advance(ts, p.Cooldown) {
				fires++
			}
			groups[d] = g
			continue
		}
		times := append(windows[d], ts)
		for len(times) > 0 && (times[0] <= ts-int64(p.Window) || len(times) > p.Threshold) {
			times = times[1:]
		}
		windows[d] = times
		if len(times) >= p.Threshold && ts-last[d] >= int64(p.Cooldown) {
			fires++
			last[d] = ts
		}
	}
	return map[string]any{"hits_24h": hits, "alerts_24h": fires, "by_device": devices}, rows.Err()
}
func operationalAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("POST /api/v1/rules/preview", func(w http.ResponseWriter, r *http.Request) {
		var p Proposal
		if json.NewDecoder(r.Body).Decode(&p) != nil || check(p) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		a, err := previewWindow(ctx, p)
		reply(w, a, err)
	})
	saveRule := func(w http.ResponseWriter, r *http.Request) {
		var p Proposal
		var id int64
		if r.Method == "PUT" {
			id, _ = strconv.ParseInt(r.PathValue("id"), 10, 64)
			if id < 1 {
				http.Error(w, "id", 400)
				return
			}
		}
		if json.NewDecoder(r.Body).Decode(&p) != nil || check(p) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		id, err := putRule(r.Context(), id, p)
		if err != nil {
			http.Error(w, "duplicate or limit", 422)
			return
		}
		reply(w, Rule{ID: id, Proposal: p.normalized()}, nil)
	}
	api.HandleFunc("POST /api/v1/rules", saveRule)
	api.HandleFunc("PUT /api/v1/rules/{id}", saveRule)
	api.HandleFunc("GET /api/v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT i.id,i.ts,i.rule,i.device,i.count,i.status,coalesce(substr(e.raw,1,512),''),coalesce(q.tries,0),a.incident IS NOT NULL FROM incidents i LEFT JOIN events e ON i.event=e.id LEFT JOIN queue q ON i.delivery=q.id LEFT JOIN incident_ack a ON a.incident=i.id ORDER BY i.id DESC LIMIT 100")
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer rows.Close()
		list := []map[string]any{}
		for rows.Next() {
			var id, ts int64
			var rule, device, status, raw string
			var count, tries int
			var acknowledged bool
			if err := rows.Scan(&id, &ts, &rule, &device, &count, &status, &raw, &tries, &acknowledged); err != nil {
				reply(w, nil, err)
				return
			}
			list = append(list, map[string]any{"id": id, "time": ts, "rule": rule, "device": device, "count": count, "status": status, "raw": raw, "tries": tries, "acknowledged": acknowledged})
		}
		reply(w, list, rows.Err())
	})
}
