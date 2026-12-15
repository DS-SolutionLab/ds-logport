package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPipeline(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	useWebhook(t, "")
	t.Setenv("WEBHOOK_URL", "https://example.invalid")
	t.Setenv("READ_TOKEN", strings.Repeat("r", 32))
	t.Setenv("MCP_WRITE_TOKEN", strings.Repeat("w", 32))
	h := handler(strings.Repeat("a", 32))
	call := func(k, path, body string, want int) string {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat(k, 32))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	call("x", "/mcp", "{}", 401)
	call("r", "/api/v1/rules", "{}", 403)
	call("w", "/api/v1/rules", "{}", 401)
	rpc := func(k, name string) string {
		return call(k, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":{"name":"VPN","match":"down","cooldown":60}}}`, 200)
	}
	if b := rpc("r", "create_rule"); !strings.Contains(b, "error") {
		t.Fatal(b)
	}
	if b := rpc("w", "create_rule"); !strings.Contains(b, `"active":false`) {
		t.Fatal(b)
	}
	// MCP rules wait for approval; activate it as an administrator would in the web UI.
	if res, err := db.Exec("UPDATE conditions SET paused=0 WHERE paused=1"); err != nil {
		t.Fatal(err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatal("MCP rule was not created paused")
	}
	for _, s := range []string{"<11>1 2026-01-01T10:00:00Z AP-Test syslog - - - DOWN", "Dec 15 04:32:10 AP-Test vpn: down"} {
		e := parse("localhost", s)
		if e.Device != "AP-Test" {
			t.Fatal(e)
		}
		if err := save(e); err != nil {
			t.Fatal(err)
		}
	}
	a, err := search(context.Background(), Filter{Q: "down"})
	if err != nil || len(a) != 2 || a[1].Level != 3 {
		t.Fatal(a, err)
	}
	if b := rpc("w", "preview_rule"); !json.Valid([]byte(b)) || !strings.Contains(b, `"hits_24h":2`) {
		t.Fatal(b)
	}
	st, err := stats()
	if err != nil || st["pending"] != 1 || st["errors"] != 1 || st["unknown"] != 1 || st["hours"].([24]int)[23] != 2 {
		t.Fatal(st, err)
	}
}

func TestStatsWindowBoundaries(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()

	const end int64 = 1800000000
	start := end - 86400
	for _, e := range []struct {
		ts    int64
		level int
	}{
		{start, 0},
		{start + 1, 3},
		{start + 3600, 6},
		{start + 3601, 2},
		{end - 1, -1},
		{end, 3},
		{end + 1, 0},
	} {
		if _, err := db.Exec("INSERT INTO events(ts,device,source,level,raw) VALUES(?,?,?,?,?)", e.ts, "test", "test", e.level, "test"); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		end             int64
		hours, errors   [24]int
		critical, total int
	}{
		{end, [24]int{0: 2, 1: 1, 23: 2}, [24]int{0: 1, 1: 1, 23: 1}, 3, 5},
		{end + 1, [24]int{0: 2, 23: 3}, [24]int{0: 1, 23: 2}, 3, 5},
	} {
		got, err := statsAt(tc.end)
		if err != nil {
			t.Fatal(err)
		}
		if got["window_end"] != tc.end || got["hours"] != tc.hours || got["hour_errors"] != tc.errors ||
			got["errors"] != tc.critical || got["unknown"] != 1 || got["total"] != tc.total ||
			got["devices"].(map[string]int)["test"] != tc.total {
			t.Errorf("statsAt(%d) = %v", tc.end, got)
		}
	}
}

func TestSources(t *testing.T) {
	nets, err := parseSenders("192.0.2.0/24, 2001:db8::/32\n198.51.100.7")
	if err != nil || formatSenders(nets) != "192.0.2.0/24, 2001:db8::/32, 198.51.100.7/32" {
		t.Fatal(nets, err)
	}
	cfg.Lock()
	old := cfg.senders
	cfg.senders = nets
	cfg.Unlock()
	t.Cleanup(func() { cfg.Lock(); cfg.senders = old; cfg.Unlock() })
	for addr, want := range map[net.Addr]bool{
		&net.UDPAddr{IP: net.ParseIP("192.0.2.1")}:        true,
		&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}: true,
		&net.TCPAddr{IP: net.ParseIP("198.51.100.1")}:     false,
		&net.TCPAddr{IP: net.ParseIP("198.51.100.7")}:     true,
		&net.TCPAddr{IP: net.ParseIP("2001:db8::2")}:      true,
	} {
		if allowedSender(addr) != want {
			t.Errorf("allowedSender(%s) != %v", addr, want)
		}
	}
	if _, err := parseSenders("192.0.2.0/24, nonsense"); err == nil {
		t.Fatal("invalid range accepted")
	}
}

func TestParseFormats(t *testing.T) {
	const src = "192.0.2.9"
	for _, tc := range []struct {
		raw, device string
		level       int
	}{
		{"<34>Oct 11 22:14:15 mymachine su: 'su root' failed", "mymachine", 2},
		{"<13>Dec  5 01:02:03 host-1.example.org app[42]: started", "host-1.example.org", 5},
		{"<13>Dec 15 19:41:14 sshd[42]: no hostname", src, 5},
		{"<13>Dec 15 19:41:14 kernel: no hostname", src, 5},
		{"<14>2026-12-15T19:41:14.123+01:00 rsyslog-host app: forwarded", "rsyslog-host", 6},
		{"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\"] \ufeffAn application event", "mymachine.example.com", 5},
		{"<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time", "192.0.2.1", 5},
		{"<14>1 2026-01-01T10:00:00Z 2001:db8::7 app - - - ipv6 host", "2001:db8::7", 6},
		{"<14>1 - - - - - - all nil", src, 6},
		{"<11>1 port flapped on eth0", src, 3},
		{"<11>AP-1 link down", src, 3},
		{"plain text without header", src, -1},
		{"<999>Oct 11 22:14:15 bogus pri", src, -1},
	} {
		got := parse(src, tc.raw)
		if got.Device != tc.device || got.Level != tc.level || got.Source != src || got.Raw != tc.raw {
			t.Errorf("parse(%q) = %+v, want device %q level %d", tc.raw, got, tc.device, tc.level)
		}
	}
	if got := parse(src, "<14>Dec 15 10:00:00 host bad \xff byte\r\n"); got.Raw != "<14>Dec 15 10:00:00 host bad � byte" || got.Device != "host" {
		t.Errorf("invalid UTF-8 or line ending kept: %q", got.Raw)
	}
}

func TestPacketHost(t *testing.T) {
	const packet = "PACKET_INFO: Dst: 192.0.2.1:123 {RO-KG-Treppe}, Src: 192.0.2.2:456 (UDP)"
	const src = "192.0.2.3"
	for _, tc := range []struct{ ip, raw, want string }{
		{src, "<158>" + packet, "RO-KG-Treppe"},
		{src, "<158>Dec 15 11:00:00 relay " + packet, "relay"},
		{src, "<158>other " + packet, src},
		{src, "<158>" + strings.Replace(packet, "RO-KG-Treppe", "bad name", 1), src},
	} {
		got := parse(tc.ip, tc.raw)
		if got.Device != tc.want || got.Source != tc.ip || got.Raw != tc.raw || got.Level != 6 {
			t.Errorf("parse(%q) = %+v, want device %q", tc.raw, got, tc.want)
		}
	}
}
