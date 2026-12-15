package app

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	dslogport "github.com/DS-SolutionLab/ds-logport"
	_ "github.com/mattn/go-sqlite3"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var assets = dslogport.Web
var db *sql.DB

type Event struct {
	ID       int64  `json:"id"`
	Time     int64  `json:"time"`
	Device   string `json:"device"`
	Source   string `json:"source"`
	Level    int    `json:"level"`
	Raw      string `json:"raw"`
	Category string `json:"category"`
}
type Filter struct {
	Q           string `json:"q,omitempty"`
	Device      string `json:"device,omitempty"`
	Before      int64  `json:"before,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Level       *int   `json:"level,omitempty"`
	Since       int64  `json:"since,omitempty"`
	Until       int64  `json:"until,omitempty"`
	Source      string `json:"source,omitempty"`
	Category    string `json:"category,omitempty"`
	After       int64  `json:"after,omitempty"`
	OldestFirst bool   `json:"oldest_first,omitempty"`
}
type Rule struct {
	ID        int64 `json:"id"`
	MuteUntil int64 `json:"mute_until,omitempty"`
	Proposal
}

var pri = regexp.MustCompile(`^<([0-9]{1,3})>`)

// RFC 5424: VERSION TIMESTAMP HOSTNAME; HOSTNAME may be NILVALUE or an IPv6 address.
var rfc5424 = regexp.MustCompile(`^[1-9][0-9]{0,2}\s+(?:-|\d{4}-\d\d-\d\dT\S+)\s+([!-~]{1,255})\s`)

// RFC 3164 with a BSD or an RFC 3339 timestamp (rsyslog). Without a hostname the
// tag follows directly; tags end in ':' or '[pid]:' and are therefore not taken as host.
var rfc3164 = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*)\s+([A-Za-z0-9][\w.-]{0,254})\s`)

// Vendor heuristic: LANCOM packet logs carry no header but name the router after Dst.
var packetHost = regexp.MustCompile(`^PACKET_INFO:\s+Dst:\s+\S+\s+\{([A-Za-z0-9][A-Za-z0-9_.-]{0,62})\},\s+Src:\s+`)

func parse(src, raw string) Event {
	e := Event{Time: time.Now().Unix(), Device: src, Source: src, Level: -1, Raw: strings.TrimRight(strings.ToValidUTF8(raw, "�"), "\r\n\x00")}
	s := strings.TrimSpace(e.Raw)
	if p := pri.FindStringSubmatch(s); p != nil {
		n, _ := strconv.Atoi(p[1])
		if n <= 191 {
			e.Level = n % 8
			s = strings.TrimSpace(s[len(p[0]):])
		}
	}
	if h := rfc5424.FindStringSubmatch(s); h != nil {
		if h[1] != "-" {
			e.Device = h[1]
		}
	} else if h := rfc3164.FindStringSubmatch(s); h != nil {
		e.Device = h[1]
	} else if m := packetHost.FindStringSubmatch(s); m != nil {
		e.Device = m[1]
	}
	return e
}

func initDB(path string) {
	var err error
	db, err = sql.Open("sqlite3", path+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA max_page_count=524288"); err != nil {
		log.Fatal(err)
	}
	if err = migrateSchema(); err != nil {
		log.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER, device TEXT, source TEXT, level INTEGER, raw TEXT);
 CREATE INDEX IF NOT EXISTS bydevice ON events(device,id);
 CREATE INDEX IF NOT EXISTS bytime ON events(ts);
 CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,device TEXT,pattern TEXT,cooldown INTEGER);
 CREATE TABLE IF NOT EXISTS fired(rule INTEGER REFERENCES rules ON DELETE CASCADE,device TEXT,ts INTEGER,PRIMARY KEY(rule,device));
 CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT,body TEXT,due INTEGER,tries INTEGER DEFAULT 0);` + schema)
	if err != nil {
		log.Fatal(err)
	}
	if err := initCategories(); err != nil {
		log.Fatal(err)
	}
	if err := initSavedViews(); err != nil {
		log.Fatal(err)
	}
	if err := initAdministration(); err != nil {
		log.Fatal(err)
	}
}
func rules(tx interface {
	Query(string, ...any) (*sql.Rows, error)
}) ([]Rule, error) {
	rows, err := tx.Query("SELECT r.id,r.name,r.device,r.pattern,r.cooldown,coalesce(c.severity,-1),coalesce(c.threshold,1),coalesce(c.span,60),coalesce(c.regex,0),coalesce(c.paused,0),coalesce(g.device_regex,0),coalesce(g.shared,0),coalesce(g.quiet,0),coalesce(m.until,0) FROM rules r LEFT JOIN grouping_options g ON g.rule=r.id LEFT JOIN conditions c ON c.rule=r.id LEFT JOIN rule_mutes m ON m.rule=r.id ORDER BY r.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	a := []Rule{}
	for rows.Next() {
		var r Rule
		if err = rows.Scan(&r.ID, &r.Name, &r.Device, &r.Match, &r.Cooldown, &r.Severity, &r.Threshold, &r.Window, &r.Regex, &r.Paused, &r.DeviceRegex, &r.Shared, &r.Quiet, &r.MuteUntil); err != nil {
			return nil, err
		}
		a = append(a, r)
	}
	return a, rows.Err()
}
func save(e Event) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var alias string
	if err := tx.QueryRow("SELECT coalesce((SELECT alias FROM names WHERE source=?),'')", e.Source).Scan(&alias); err != nil {
		return err
	}
	if alias != "" {
		e.Device = alias
	}
	e.Category, err = categoryFor(tx, e.Raw+" "+e.Device)
	if err != nil {
		return err
	}
	res, err := tx.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(?,?,?,?,?)", e.Time, e.Device, e.Source, e.Level, e.Raw)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	if _, err := tx.Exec("INSERT INTO event_categories(event,category) VALUES(?,?)", e.ID, e.Category); err != nil {
		return err
	}
	rr, err := rules(tx)
	if err != nil {
		return err
	}
	for _, r := range rr {
		if err := recordHit(tx, r, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func dispatch() {
	client := http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for range time.Tick(time.Second) {
		url := webhookURL()
		if url == "" {
			continue
		}
		var id, tries int
		var body string
		err := db.QueryRow("SELECT id,body,tries FROM queue WHERE due<=unixepoch() ORDER BY due,id LIMIT 1").Scan(&id, &body, &tries)
		if err != nil {
			continue
		}
		resp, err := client.Post(url, "application/json", bytes.NewBufferString(body))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode/100 == 2 {
				_, err = db.Exec("UPDATE incidents SET status='sent' WHERE delivery=?", id)
				if err == nil {
					_, err = db.Exec("DELETE FROM queue WHERE id=?", id)
				}
				if err != nil {
					log.Print(err)
				}
				continue
			}
		}
		_, err = db.Exec("UPDATE queue SET tries=tries+1,due=unixepoch()+? WHERE id=?", min(3600, 5<<min(tries, 10)), id)
		if err != nil {
			log.Print(err)
		}
	}
}
func search(ctx context.Context, f Filter) ([]Event, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 50
	}
	query := "SELECT e.id,e.ts,e.device,e.source,e.level,e.raw,coalesce(c.category,'other') FROM events e LEFT JOIN event_categories c ON c.event=e.id WHERE 1=1"
	args := []any{}
	if f.Before > 0 {
		query += " AND e.id<?"
		args = append(args, f.Before)
	}
	if f.After > 0 {
		query += " AND e.id>?"
		args = append(args, f.After)
	}
	if f.Device != "" {
		query += " AND e.device=?"
		args = append(args, f.Device)
	}
	if f.Since > 0 {
		query += " AND e.ts>=?"
		args = append(args, f.Since)
	}
	if f.Until > 0 {
		query += " AND e.ts<=?"
		args = append(args, f.Until)
	}
	if f.Level != nil {
		query += " AND e.level=?"
		args = append(args, *f.Level)
	}
	if f.Source != "" {
		query += " AND e.source=?"
		args = append(args, f.Source)
	}
	if f.Q != "" {
		query += " AND instr(lower(e.raw),lower(?))>0"
		args = append(args, f.Q)
	}
	if f.Category != "" {
		if !validCategory(f.Category) {
			return nil, errors.New("invalid category")
		}
		query += " AND c.category=?"
		args = append(args, f.Category)
	}
	order := "DESC"
	if f.OldestFirst {
		order = "ASC"
	}
	rows, err := db.QueryContext(ctx, query+" ORDER BY e.id "+order+" LIMIT ?", append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.Time, &e.Device, &e.Source, &e.Level, &e.Raw, &e.Category); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func stats() (map[string]any, error) {
	return statsAt(time.Now().Unix())
}
func statsAt(end int64) (map[string]any, error) {
	var total, pending int
	if err := db.QueryRow("SELECT count(*) FROM queue").Scan(&pending); err != nil {
		return nil, err
	}
	start := end - 86400
	rows, err := db.Query("SELECT device,(ts-?)/3600,level,count(*) FROM events WHERE ts>? AND ts<=? GROUP BY 1,2,3", start+1, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	devices := map[string]int{}
	var hours, errors [24]int
	var critical, unknown int
	for rows.Next() {
		var k string
		var n, h, l int
		if err = rows.Scan(&k, &h, &l, &n); err != nil {
			return nil, err
		}
		devices[k] += n
		total += n
		hours[h] += n
		if l < 0 {
			unknown += n
		} else if l <= 3 {
			critical += n
			errors[h] += n
		}
	}
	return map[string]any{"hours": hours, "hour_errors": errors, "window_end": end, "errors": critical, "unknown": unknown, "devices": devices, "total": total, "pending": pending, "webhook": webhookURL() != ""}, rows.Err()
}
func bindAddress(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
func listen() {
	syslogAddr := bindAddress("SYSLOG_ADDR", ":5514")
	u, err := net.ListenPacket("udp", syslogAddr)
	if err != nil {
		log.Fatal(err)
	}
	t, err := net.Listen("tcp", syslogAddr)
	if err != nil {
		log.Fatal(err)
	}
	ingest := func(a net.Addr, s string) {
		ip, _, _ := net.SplitHostPort(a.String())
		if err := save(parse(ip, s)); err != nil {
			dropped.Add(1)
			log.Print(err)
		}
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				log.Fatal(err)
			}
			if allowedSender(a) {
				ingest(a, string(b[:n]))
			}
		}
	}()
	slots := make(chan bool, 128)
	serve := func(t net.Listener) {
		for {
			c, err := t.Accept()
			if err != nil {
				log.Fatal(err)
			}
			if !allowedSender(c.RemoteAddr()) {
				c.Close()
				continue
			}
			select {
			case slots <- true:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { c.Close(); <-slots }()
				s := bufio.NewScanner(c)
				s.Buffer(make([]byte, 4096), 65542)
				s.Split(frames)
				for {
					c.SetReadDeadline(time.Now().Add(10 * time.Minute))
					if !s.Scan() {
						if s.Err() != nil {
							dropped.Add(1)
						}
						break
					}
					ingest(c.RemoteAddr(), s.Text())
				}
			}()
		}
	}
	extraTLS(serve)
	go serve(t)
}
func handler(admin string) http.Handler {
	accountsStore := newAccounts(admin)
	oidcStore, err := newOIDC(accountsStore)
	if err != nil {
		log.Fatal(err)
	}
	accountsStore.oidc = oidcStore
	if err := loadConfig(accountsStore.box); err != nil {
		log.Fatal(err)
	}
	keys, err := loadKeys(admin)
	if err != nil {
		log.Fatal(err)
	}
	api := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			log.Print("storage: ", err)
			http.Error(w, "storage error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	api.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		f, err := eventFilter(r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a, err := search(r.Context(), f)
		reply(w, a, err)
	})
	api.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, r *http.Request) { a, err := stats(); reply(w, a, err) })
	api.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) { a, err := rules(db); reply(w, a, err) })
	operationalAPI(api, reply)
	watchAPI(api, reply)
	settingsAPI(api, reply)
	backupHealthAPI(api, reply)
	keys.serve(api, reply)
	oidcStore.endpoints(api, reply)
	categoryAPI(api, reply)
	savedViewsAPI(api, accountsStore, reply)
	exportAPI(api)
	administrationAPI(api, reply)
	api.HandleFunc("DELETE /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, err := db.Exec("DELETE FROM rules WHERE id=?", r.PathValue("id"))
		reply(w, true, err)
	})
	readMCP, writeMCP := mcpEndpoint(false), mcpEndpoint(true)
	files, _ := fs.Sub(assets, "web")
	www := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if secureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")
		if r.URL.Path == "/license" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(licenseText))
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api") && !strings.HasPrefix(r.URL.Path, "/mcp") {
			www.ServeHTTP(w, r)
			return
		}
		oidcCallback := r.Method == "GET" && r.URL.Path == "/api/v1/oidc/callback"
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" && !oidcCallback || r.URL.Path == "/mcp" && r.Header.Get("Origin") != "" {
			http.Error(w, "origin", 403)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			if origin := r.Header.Get("Origin"); origin != "" {
				scheme := "http"
				if secureRequest(r) {
					scheme = "https"
				}
				if origin != scheme+"://"+r.Host {
					http.Error(w, "origin", 403)
					return
				}
			}
		}
		if r.URL.Path == "/api/v1/ingest" && r.Method == "POST" {
			r.Body = http.MaxBytesReader(w, r.Body, 65536)
			postEvent(w, r, keys.scope(r) == "ingest")
			return
		}
		if r.Method == "GET" && r.URL.Path == "/api/v1/oidc/login" {
			oidcStore.login(w, r)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/api/v1/oidc/callback" {
			oidcStore.callback(w, r)
			return
		}
		role, err := accountsStore.role(r)
		if err != nil {
			http.Error(w, "session storage unavailable", http.StatusServiceUnavailable)
			return
		}
		elevated := role == "admin"
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		if strings.HasPrefix(r.URL.Path, "/api/v1/auth/") {
			accountsStore.serve(w, r)
			return
		}
		scope := ""
		if role == "" {
			scope = keys.scope(r)
		}
		if r.URL.Path == "/mcp" && scope == "write" {
			writeMCP.ServeHTTP(w, r)
			return
		}
		if role == "" && scope != "read" {
			http.Error(w, "unauthorized", 401)
			return
		}
		viewRequest := role != "" && (r.URL.Path == "/api/v1/views" || strings.HasPrefix(r.URL.Path, "/api/v1/views/"))
		exportRequest := role != "" && r.Method == "GET" && r.URL.Path == "/api/v1/events/export"
		if !elevated && !viewRequest && !exportRequest && r.URL.Path != "/mcp" && (r.Method != "GET" || r.URL.Path != "/api/v1/events" && r.URL.Path != "/api/v1/stats" && r.URL.Path != "/api/v1/devices" && r.URL.Path != "/api/v1/groups") {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path == "/mcp" {
			readMCP.ServeHTTP(w, r)
			return
		}
		if elevated {
			auditAction(w, r, accountsStore.currentUser(r), api)
		} else {
			api.ServeHTTP(w, r)
		}
	})
}
func secret(k string) string {
	if path := os.Getenv(k + "_FILE"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			log.Fatal(k, " file unavailable")
		}
		return strings.TrimSpace(string(b))
	}
	return os.Getenv(k)
}
func Main() {
	// The root file system is read-only, so SQLite must spill large sorts into the data volume.
	tmp := filepath.Join(backupDataDir, ".tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		log.Fatal(err)
	}
	os.Setenv("SQLITE_TMPDIR", tmp)
	if err := applyStagedRestore(); err != nil {
		log.Fatal("restore failed: ", err)
	}
	initDB("/data/logpulse.db")
	startBackups()
	admin, err := masterKey("/data/.logport-key")
	if err != nil {
		log.Fatal(err)
	}
	if len(admin) < 32 {
		log.Fatal("ADMIN_TOKEN must have at least 32 characters")
	}
	go func() {
		for {
			_, err := db.Exec("DELETE FROM events WHERE ts<unixepoch()-86400*coalesce((SELECT value FROM settings WHERE key='days'),30); DELETE FROM incidents WHERE ts<unixepoch()-86400*coalesce((SELECT value FROM settings WHERE key='days'),30); DELETE FROM hits WHERE ts<unixepoch()-86400; DELETE FROM active_groups WHERE last_hit<unixepoch()-86400; DELETE FROM fired WHERE ts<unixepoch()-86400; DELETE FROM audit_events WHERE ts<unixepoch()-86400*90; UPDATE incidents SET status='failed' WHERE delivery IN (SELECT id FROM queue WHERE tries>=48); DELETE FROM queue WHERE tries>=48")
			if err != nil {
				log.Print(err)
			}
			time.Sleep(time.Hour)
		}
	}()
	web := handler(admin)
	go dispatch()
	go func() {
		for range time.Tick(time.Minute) {
			if err := checkSilence(time.Now().Unix()); err != nil {
				log.Print(err)
			}
			if err := checkOperations(time.Now().Unix()); err != nil {
				log.Print(err)
			}
		}
	}()
	listen()
	httpAddr := bindAddress("HTTP_ADDR", ":8080")
	log.Printf("DS LogPort HTTP %s, UDP/TCP %s", httpAddr, bindAddress("SYSLOG_ADDR", ":5514"))
	server := &http.Server{Addr: httpAddr, Handler: web, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	restoreShutdown = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Print("restore shutdown: ", err)
		}
		if err := db.Close(); err != nil {
			log.Print("restore database close: ", err)
		}
		os.Exit(0)
	}
	err = server.ListenAndServe()
	if err != http.ErrServerClosed {
		log.Fatal(err)
	}
	select {}
}
