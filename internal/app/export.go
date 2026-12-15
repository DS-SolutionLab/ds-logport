package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

const maxExportEvents = 10000
const maxExportBytes = 16 << 20

var sheetFormula = regexp.MustCompile(`^\s*[=+@-]`)
var errExportLimit = errors.New("export limit exceeded")
var errExportSize = errors.New("export size exceeded")

func eventFilter(q url.Values) (Filter, error) {
	var f Filter
	f.Q, f.Device, f.Source, f.Category = q.Get("q"), q.Get("device"), q.Get("source"), q.Get("category")
	if f.Category != "" && !validCategory(f.Category) || len(f.Q) > 256 || len(f.Device) > 255 || len(f.Source) > 256 {
		return f, errors.New("invalid filters")
	}
	f.OldestFirst = q.Get("order") == "oldest"
	if order := q.Get("order"); order != "" && order != "newest" && order != "oldest" {
		return f, errors.New("invalid order")
	}
	var err error
	if q.Get("level") != "" {
		var level int
		level, err = strconv.Atoi(q.Get("level"))
		if err != nil || level < -1 || level > 7 {
			return f, errors.New("invalid level")
		}
		f.Level = &level
	}
	for _, field := range []struct {
		key  string
		dest *int64
	}{
		{"before", &f.Before}, {"after", &f.After}, {"since", &f.Since}, {"until", &f.Until},
	} {
		if value := q.Get(field.key); value != "" {
			*field.dest, err = strconv.ParseInt(value, 10, 64)
			if err != nil || *field.dest < 0 {
				return f, errors.New("invalid time or cursor")
			}
		}
	}
	if f.Since > 0 && f.Until > 0 && f.Since > f.Until {
		return f, errors.New("invalid time range")
	}
	f.Limit, err = strconv.Atoi(q.Get("limit"))
	if q.Get("limit") != "" && (err != nil || f.Limit < 1 || f.Limit > 100) {
		return f, errors.New("invalid limit")
	}
	return f, nil
}

func collectExport(ctx context.Context, f Filter) ([]Event, error) {
	out := make([]Event, 0)
	size := 0
	f.Limit = 100
	for {
		page, err := search(ctx, f)
		if err != nil {
			return nil, err
		}
		if len(out)+len(page) > maxExportEvents {
			return nil, errExportLimit
		}
		for _, e := range page {
			size += len(e.Raw) + len(e.Device) + len(e.Source) + 128
			if size > maxExportBytes {
				return nil, errExportSize
			}
		}
		out = append(out, page...)
		if len(page) < f.Limit {
			break
		}
		if f.OldestFirst {
			f.After = page[len(page)-1].ID
		} else {
			f.Before = page[len(page)-1].ID
		}
	}
	return out, nil
}

func exportAPI(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/events/export", func(w http.ResponseWriter, r *http.Request) {
		f, err := eventFilter(r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		format := r.URL.Query().Get("format")
		if format != "csv" && format != "json" {
			http.Error(w, "invalid format", 400)
			return
		}
		list, err := collectExport(r.Context(), f)
		if err != nil {
			if errors.Is(err, errExportLimit) || errors.Is(err, errExportSize) {
				http.Error(w, "Export zu gross. Zeitraum oder Filter eingrenzen (maximal 10000 Eintraege oder 16 MiB).", 413)
			} else {
				log.Print("export: ", err)
				http.Error(w, "storage error", 500)
			}
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="LogPort-export.`+format+`"`)
		if format == "json" {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(list); err != nil {
				log.Print("export JSON write: ", err)
				return
			}
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Write([]byte{0xef, 0xbb, 0xbf})
		writer := csv.NewWriter(w)
		writer.Comma = ';'
		if err := writer.Write([]string{"id", "time", "category", "device", "source", "level", "raw"}); err != nil {
			log.Print("export CSV header: ", err)
			return
		}
		for _, e := range list {
			row := []string{strconv.FormatInt(e.ID, 10), time.Unix(e.Time, 0).UTC().Format(time.RFC3339), e.Category, e.Device, e.Source, strconv.Itoa(e.Level), e.Raw}
			for i, value := range row {
				if sheetFormula.MatchString(value) {
					row[i] = "'" + value
				}
			}
			if err := writer.Write(row); err != nil {
				log.Print("export CSV write: ", err)
				return
			}
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			log.Print("export CSV flush: ", err)
		}
	})
}
