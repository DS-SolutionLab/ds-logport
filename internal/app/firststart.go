package app

import (
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

// Deployments with a legacy secret must continue to use it for decryption.
// It is copied into the data volume once, so the variable can be removed later.
func masterKey(path string) (string, error) {
	if k := secret("ADMIN_TOKEN"); k != "" {
		b, err := os.ReadFile(path)
		switch {
		case os.IsNotExist(err):
			if err = writeKey(path, k); err != nil {
				return "", err
			}
			log.Printf("ADMIN_TOKEN nach %s übernommen; die Variable kann entfernt werden", path)
		case err != nil:
			return "", err
		case string(b) != k:
			log.Printf("ADMIN_TOKEN weicht von %s ab; ADMIN_TOKEN bleibt maßgeblich und darf nicht entfernt werden", path)
		}
		return k, nil
	}
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) < 32 {
			return "", errors.New("invalid data key")
		}
		return string(b), nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='accounts'").Scan(&n); err != nil {
		return "", err
	}
	if n != 0 {
		if err = db.QueryRow("SELECT count(*) FROM accounts").Scan(&n); err != nil {
			return "", err
		}
		if n != 0 {
			return "", errors.New("existing accounts require original data key")
		}
	}
	key := ticket()
	return key, writeKey(path, key)
}
func writeKey(path, key string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.WriteString(key); err != nil {
		return err
	}
	return f.Sync()
}

func allowFirst(r *http.Request) bool {
	ranges := os.Getenv("SETUP_CIDRS")
	if ranges == "" {
		return true
	}
	ip, err := clientIP(r)
	if err != nil {
		return false
	}
	for _, rangeText := range strings.Split(ranges, ",") {
		network, err := netip.ParsePrefix(strings.TrimSpace(rangeText))
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}
