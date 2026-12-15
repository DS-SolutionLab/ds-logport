package app

import (
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const backupLimit = 14

var backupDataDir = "/data"
var backupName = regexp.MustCompile(`^logport-[0-9]{8}T[0-9]{15}Z\.zip$`)
var backupMu sync.Mutex
var errRestorePending = errors.New("restore already pending")
var errRestoreNewer = errors.New("backup from newer release")

// Set before serving HTTP; the callback must gracefully stop the server and
// exit the process so Docker's restart policy runs the pre-init restore.
var restoreShutdown func()

func backupDir() string { return filepath.Join(backupDataDir, "backups") }

func backupHealthAPI(api *http.ServeMux, reply func(http.ResponseWriter, any, error)) {
	api.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		result := map[string]any{"database": false, "storage": false, "pending": int64(0), "dropped": dropped.Load()}
		ok := true
		var pending int64
		if db == nil || db.QueryRowContext(ctx, "SELECT count(*) FROM queue").Scan(&pending) != nil {
			ok = false
		} else {
			result["database"] = true
			result["pending"] = pending
		}
		var disk syscall.Statfs_t
		if err := syscall.Statfs(backupDataDir, &disk); err != nil {
			ok = false
		} else {
			result["storage"] = true
			result["free_bytes"] = disk.Bavail * uint64(disk.Bsize)
		}
		problems, err := activeOpsProblems()
		if err != nil {
			ok = false
			problems = []opsProblem{}
		}
		result["problems"] = problems
		result["ok"] = ok && len(problems) == 0
		reply(w, result, nil)
	})
	api.HandleFunc("GET /api/v1/backups", func(w http.ResponseWriter, r *http.Request) {
		a, err := listBackups()
		reply(w, a, err)
	})
	api.HandleFunc("POST /api/v1/backups", func(w http.ResponseWriter, r *http.Request) {
		name, err := makeBackup(r.Context())
		if err != nil {
			reply(w, nil, err)
			return
		}
		backupFailed.Store(false)
		w.WriteHeader(http.StatusCreated)
		reply(w, map[string]string{"name": name}, nil)
	})
	api.HandleFunc("GET /api/v1/backups/{name}", func(w http.ResponseWriter, r *http.Request) {
		f, err := openBackup(r.PathValue("name"))
		if errors.Is(err, os.ErrInvalid) {
			http.Error(w, "invalid backup name", http.StatusBadRequest)
			return
		}
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, r.PathValue("name")))
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, r.PathValue("name"), time.Time{}, f)
	})
	api.HandleFunc("POST /api/v1/backups/restore", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Name string `json:"name"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || !backupName.MatchString(input.Name) {
			http.Error(w, "invalid backup name", http.StatusBadRequest)
			return
		}
		f, err := openBackup(input.Name)
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		defer f.Close()
		if restoreShutdown == nil {
			http.Error(w, "restart unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := stageRestore(f); err != nil {
			if errors.Is(err, errRestorePending) {
				http.Error(w, "restore already pending", http.StatusConflict)
				return
			}
			if errors.Is(err, errRestoreNewer) {
				http.Error(w, errRestoreNewer.Error(), http.StatusUnprocessableEntity)
				return
			}
			http.Error(w, "invalid backup archive", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"staged": true, "restart_required": true,
		})
		if err := http.NewResponseController(w).Flush(); err != nil {
			log.Printf("restore response flush: %v", err)
		}
		go restoreShutdown()
	})
}

type backupInfo struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func listBackups() ([]backupInfo, error) {
	entries, err := os.ReadDir(backupDir())
	if errors.Is(err, os.ErrNotExist) {
		return []backupInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	result := []backupInfo{}
	for _, entry := range entries {
		if !backupName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		result = append(result, backupInfo{entry.Name(), info.Size()})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name > result[j].Name })
	return result, nil
}

func openBackup(name string) (*os.File, error) {
	if !backupName.MatchString(name) {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(backupDir(), name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

// stageRestore publishes a validated archive in /data without touching the live DB.
func stageRestore(source *os.File) error {
	backupMu.Lock()
	defer backupMu.Unlock()
	pending := filepath.Join(backupDataDir, ".restore-pending.zip")
	if _, err := os.Stat(pending); err == nil {
		return errRestorePending
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir, err := os.MkdirTemp(backupDataDir, ".restore-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := extractRestore(source, dir); err != nil {
		return err
	}
	if err := checkRestoreFiles(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(backupDataDir, ".restore-archive-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = source.Seek(0, io.SeekStart); err == nil {
		_, err = io.Copy(tmp, source)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), pending); err != nil {
		return err
	}
	if err := syncDataDir(); err != nil {
		if removeErr := os.Remove(pending); removeErr != nil {
			return errors.Join(err, removeErr)
		}
		return err
	}
	return nil
}

func extractRestore(source *os.File, dir string) error {
	info, err := source.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(source, info.Size())
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, entry := range z.File {
		limit := uint64(1 << 31)
		if entry.Name == ".logport-key" {
			limit = 4096
		}
		if seen[entry.Name] || entry.Name != "logpulse.db" && entry.Name != ".logport-key" ||
			entry.UncompressedSize64 > limit || entry.FileInfo().Mode()&os.ModeSymlink != 0 {
			return errors.New("invalid restore archive")
		}
		seen[entry.Name] = true
		src, err := entry.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(filepath.Join(dir, entry.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			src.Close()
			return err
		}
		_, err = io.Copy(dst, io.LimitReader(src, int64(limit)+1))
		if err == nil {
			err = dst.Sync()
		}
		if closeErr := dst.Close(); err == nil {
			err = closeErr
		}
		if closeErr := src.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if len(seen) != 2 {
		return errors.New("incomplete restore archive")
	}
	return nil
}

func checkRestoreFiles(dir string) error {
	key, err := os.ReadFile(filepath.Join(dir, ".logport-key"))
	if err != nil {
		return err
	}
	if len(key) < 32 || len(key) > 4096 {
		return errors.New("invalid restore key")
	}
	if override := os.Getenv("ADMIN_TOKEN"); override != "" && override != string(key) {
		return errors.New("ADMIN_TOKEN does not match restore key")
	}
	if path := os.Getenv("ADMIN_TOKEN_FILE"); path != "" {
		override, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(override)) != string(key) {
			return errors.New("ADMIN_TOKEN_FILE does not match restore key")
		}
	}
	path := filepath.Join(dir, "logpulse.db")
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Size() > 1<<31 {
		return errors.New("invalid restore database")
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_query_only=1"}).String()
	check, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return err
	}
	defer check.Close()
	var integrity string
	if err := check.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return errors.New("restore database failed integrity check")
	}
	var version int
	if err := check.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return errors.New("invalid restore database")
	}
	if version > schemaVersion {
		return errRestoreNewer
	}
	var name string
	var sealed []byte
	err = check.QueryRow("SELECT name,seed FROM accounts LIMIT 1").Scan(&name, &sealed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return errors.New("restore accounts table missing or invalid")
	}
	if err == nil {
		digest := sha256.Sum256([]byte("DS LogPort TOTP v1:" + string(key)))
		block, err := aes.NewCipher(digest[:])
		if err != nil {
			return err
		}
		box, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return err
		}
		if _, err := box.Open(nil, nil, sealed, []byte(name)); err != nil {
			return errors.New("restore key does not decrypt accounts")
		}
	}
	return nil
}

func syncDataDir() error {
	dir, err := os.Open(backupDataDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// applyStagedRestore must run before initDB and before any listeners start.
// The rollback directory also recovers a process interruption mid-swap.
func applyStagedRestore() error {
	backupMu.Lock()
	defer backupMu.Unlock()
	if err := os.RemoveAll(filepath.Join(backupDataDir, ".restore-complete")); err != nil {
		return err
	}
	rollback := filepath.Join(backupDataDir, ".restore-rollback")
	if _, err := os.Stat(rollback); err == nil {
		if err := rollbackRestore(rollback); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending := filepath.Join(backupDataDir, ".restore-pending.zip")
	archive, err := os.Open(pending)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer archive.Close()
	stage, err := os.MkdirTemp(backupDataDir, ".restore-files-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := extractRestore(archive, stage); err != nil {
		return err
	}
	if err := checkRestoreFiles(stage); err != nil {
		return err
	}
	if err := os.Mkdir(rollback, 0700); err != nil {
		return err
	}
	originals := []string{"logpulse.db", ".logport-key", "logpulse.db-wal", "logpulse.db-shm"}
	for _, name := range originals {
		err := os.Rename(filepath.Join(backupDataDir, name), filepath.Join(rollback, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return withRollback(err, rollback)
		}
		if name == "logpulse.db" || name == ".logport-key" {
			if err != nil {
				return withRollback(errors.New("active database or key missing"), rollback)
			}
		}
	}
	if err := syncDataDir(); err != nil {
		return withRollback(err, rollback)
	}
	for _, name := range []string{"logpulse.db", ".logport-key"} {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(backupDataDir, name)); err != nil {
			return withRollback(err, rollback)
		}
	}
	if err := syncDataDir(); err != nil {
		return withRollback(err, rollback)
	}
	// Commit by renaming the rollback directory. If interrupted before this
	// rename startup rolls back; afterward it can safely re-apply the archive.
	complete := filepath.Join(backupDataDir, ".restore-complete")
	if err := os.Rename(rollback, complete); err != nil {
		return err
	}
	if err := syncDataDir(); err != nil {
		return err
	}
	if err := os.Remove(pending); err != nil {
		return err
	}
	if err := syncDataDir(); err != nil {
		return err
	}
	return os.RemoveAll(complete)
}

func withRollback(cause error, dir string) error {
	if err := rollbackRestore(dir); err != nil {
		return errors.Join(cause, fmt.Errorf("restore rollback failed: %w", err))
	}
	return cause
}

func rollbackRestore(dir string) error {
	for _, name := range []string{"logpulse.db", ".logport-key", "logpulse.db-wal", "logpulse.db-shm"} {
		err := os.Rename(filepath.Join(dir, name), filepath.Join(backupDataDir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(dir); err != nil {
		return err
	}
	return syncDataDir()
}

func effectiveKey() ([]byte, error) {
	key, err := os.ReadFile(filepath.Join(backupDataDir, ".logport-key"))
	if err != nil {
		return nil, err
	}
	override := os.Getenv("ADMIN_TOKEN")
	if path := os.Getenv("ADMIN_TOKEN_FILE"); path != "" {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		override = strings.TrimSpace(string(content))
	}
	if len(key) < 32 || override != "" && override != string(key) {
		return nil, errors.New("data key does not match effective ADMIN_TOKEN")
	}
	return key, nil
}

func makeBackup(ctx context.Context) (string, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	key, err := effectiveKey()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(backupDir(), 0700); err != nil {
		return "", err
	}
	snapshot, err := os.CreateTemp(backupDir(), ".snapshot-*.db")
	if err != nil {
		return "", err
	}
	path := snapshot.Name()
	if err := snapshot.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	defer os.Remove(path)
	if err := os.Remove(path); err != nil {
		return "", err
	}
	// VACUUM INTO creates a consistent SQLite image, including committed WAL data.
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+strings.ReplaceAll(path, "'", "''")+"'"); err != nil {
		return "", err
	}
	currentKey, err := effectiveKey()
	if err != nil || string(key) != string(currentKey) {
		return "", errors.New("data key changed during backup")
	}
	tmp, err := os.CreateTemp(backupDir(), ".backup-*.zip")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return "", err
	}
	z := zip.NewWriter(tmp)
	if err = addBackupEntry(z, "logpulse.db", path); err == nil {
		var dst io.Writer
		header := &zip.FileHeader{Name: ".logport-key", Method: zip.Store}
		header.SetMode(0600)
		dst, err = z.CreateHeader(header)
		if err == nil {
			_, err = dst.Write(key)
		}
	}
	if closeErr := z.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if currentKey, err = effectiveKey(); err != nil || string(key) != string(currentKey) {
		return "", errors.New("data key changed during backup")
	}
	now := time.Now().UTC()
	name := "logport-" + now.Format("20060102T150405") + fmt.Sprintf("%09dZ", now.Nanosecond()) + ".zip"
	if err := os.Rename(tmp.Name(), filepath.Join(backupDir(), name)); err != nil {
		return "", err
	}
	backups, err := listBackups()
	if err != nil {
		return name, err
	}
	if len(backups) > backupLimit {
		for _, old := range backups[backupLimit:] {
			if err := os.Remove(filepath.Join(backupDir(), old.Name)); err != nil {
				return name, err
			}
		}
	}
	return name, nil
}

func addBackupEntry(z *zip.Writer, name, path string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	header := &zip.FileHeader{Name: name, Method: zip.Store}
	header.SetMode(0600)
	dst, err := z.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	return err
}

func startBackups() {
	go func() {
		for {
			now := time.Now().UTC()
			next := time.Date(now.Year(), now.Month(), now.Day(), 2, 0, 0, 0, now.Location())
			if !next.After(now) {
				next = time.Date(now.Year(), now.Month(), now.Day()+1, 2, 0, 0, 0, now.Location())
			}
			time.Sleep(time.Until(next))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			_, err := makeBackup(ctx)
			cancel()
			backupFailed.Store(err != nil)
			if err != nil {
				log.Printf("automatic backup failed: %v", err)
			}
		}
	}()
}
