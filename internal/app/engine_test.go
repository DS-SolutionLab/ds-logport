package app

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWindow(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	useWebhook(t, "")
	ctx := context.Background()
	l := 4
	p := Proposal{Name: "Link", Match: "link (down|lost)", Regex: true, Threshold: 2, Window: 60, Cooldown: 300, Severity: &l}
	id, err := putRule(ctx, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Unix() - 400
	for i, s := range []string{"<11>AP-1 link down", "<11>AP-2 link down", "<14>AP-1 LINK DOWN", "<11>AP-1 link lost", "<11>AP-1 link down", "<11>AP-1 link down", "<11>AP-1 link lost"} {
		e := parse("192.0.2.1", strings.Replace(s, ">", ">Dec 15 10:00:00 ", 1))
		e.Time = start + int64([]int{0, 3, 7, 10, 20, 350, 380}[i])
		if err := save(e); err != nil {
			t.Fatal(err)
		}
	}
	res, err := previewWindow(ctx, p)
	if err != nil || res["alerts_24h"] != 2 || res["hits_24h"] != 6 {
		t.Fatal(res, err)
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM incidents WHERE status='local'").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	p.Paused = true
	if _, err = putRule(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	if a, err := rules(db); err != nil || !a[0].Paused {
		t.Fatal(a, err)
	}
	l = 6
	if a, err := search(ctx, Filter{Level: &l}); err != nil || len(a) != 1 {
		t.Fatal(a, err)
	}
}
func TestFrames(t *testing.T) {
	first := "<11>message\nsecond"
	s := bufio.NewScanner(strings.NewReader(fmt.Sprintf("%d %s1 2026-01-01T10:00:00Z AP-Test syslog - - - message\n", len(first), first)))
	s.Split(frames)
	if !s.Scan() || s.Text() != first || !s.Scan() || !strings.HasPrefix(s.Text(), "1 2026") || s.Scan() {
		t.Fatal("framing")
	}
}
func TestWatch(t *testing.T) {
	initDB(t.TempDir() + "/test.db")
	defer db.Close()
	useWebhook(t, "")
	e := parse("192.0.2.3", "<14>Dec 15 10:00:00 AP-Test hello")
	if err := save(e); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO watches VALUES('AP-Test',5,0)"); err != nil {
		t.Fatal(err)
	}
	for _, t1 := range []int64{0, 299, 300} {
		if err := checkSilence(e.Time + t1); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM incidents").Scan(&n); err != nil || n != 0 {
		t.Fatal("device went silent at the exact boundary", n, err)
	}
	if err := checkSilence(e.Time + 301); err != nil {
		t.Fatal(err)
	}
	e.Time += 420
	if err := save(e); err != nil {
		t.Fatal(err)
	}
	if err := checkSilence(e.Time + 300); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT count(*) FROM incidents").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
}

func TestSharedIncident(t *testing.T) {
	path := t.TempDir() + "/test.db"
	initDB(path)
	defer func() { db.Close() }()
	useWebhook(t, "https://example.invalid")
	ctx := context.Background()
	p := Proposal{Name: "Login", Device: "NAS|AP-.*|SW-.*", DeviceRegex: true, Match: "failed to sign in|bad password", Regex: true, Quiet: true, Shared: true, Cooldown: 300}
	id, err := putRule(ctx, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Unix() - 1000
	for i, v := range []struct {
		offset    int64
		host, msg string
	}{
		{0, "NAS", "Failed to sign in"}, {200, "AP-1", "bad password"}, {400, "SW-2", "Bad password"},
		{580, "wrongNAS", "bad password"}, {650, "NAS", "Failed to send email. authentication failed"},
		{700, "AP-2", "bad password"},
	} {
		if i == 2 {
			db.Close()
			initDB(path)
		}
		e := parse("192.0.2.1", v.msg)
		e.Time = start + v.offset
		e.Device = v.host
		if err := save(e); err != nil {
			t.Fatal(err)
		}
	}
	result, err := previewWindow(ctx, p)
	if err != nil || result["hits_24h"] != 4 || result["alerts_24h"] != 2 {
		t.Fatal(result, err)
	}
	var hosts string
	if err := db.QueryRow("SELECT group_concat(device) FROM (SELECT device FROM incidents ORDER BY id)").Scan(&hosts); err != nil || hosts != "NAS,AP-2" {
		t.Fatal(hosts, err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM queue").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	p.Paused = true
	if _, err := putRule(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT count(*) FROM active_groups").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	p.Threshold = 2
	if check(p) == nil {
		t.Fatal("invalid incident threshold accepted")
	}
	p.Threshold = 1
	p.Device = "["
	if check(p) == nil {
		t.Fatal("invalid device expression accepted")
	}
}
func TestWeeklyReminder(t *testing.T) {
	g := groupState{lastHit: reminder, notified: 10}
	if g.advance(reminder+9, 300) || !g.advance(reminder+10, 300) || g.advance(reminder+11, 300) {
		t.Fatal(g)
	}
}
