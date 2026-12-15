package app

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
)

func postEvent(w http.ResponseWriter, r *http.Request, authorized bool) {
	if !authorized {
		http.Error(w, "unauthorized", 401)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 || len(body) > 65535 {
		http.Error(w, "invalid body", 400)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	e := parse(ip, string(body))
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var p struct {
			Device   string
			Severity *int
			Message  string
		}
		if json.Unmarshal(body, &p) != nil || len(p.Device) > 255 || p.Severity != nil && (*p.Severity < 0 || *p.Severity > 7) {
			http.Error(w, "invalid JSON", 400)
			return
		}
		if p.Severity != nil {
			e.Level = *p.Severity
		}
		if p.Device != "" {
			e.Device = p.Device
		}
	}
	if err = save(e); err != nil {
		dropped.Add(1)
		http.Error(w, "storage", 503)
		return
	}
	w.WriteHeader(204)
}
