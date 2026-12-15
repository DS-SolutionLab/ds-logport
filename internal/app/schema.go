package app

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"
)

// schemaVersion is stored in PRAGMA user_version. Databases from releases
// before versioning count as version 1.
const schemaVersion = 1

// migrations[i] upgrades schema version i+1 to i+2. Only append entries.
// They run before the CREATE TABLE IF NOT EXISTS statements, so a step must
// skip tables that do not exist yet; those are created in their latest form.
var migrations []func(*sql.Tx) error

var preMigrationBackup = func() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	_, err := makeBackup(ctx)
	return err
}

func errNewerSchema(version int) error {
	return fmt.Errorf("database schema version %d is newer than this DS LogPort release supports (%d); install the newer release or restore a matching backup", version, schemaVersion)
}

func migrateSchema() error { return migrateTo(schemaVersion) }

func migrateTo(target int) error {
	var version, objects int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > target {
		return errNewerSchema(version)
	}
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&objects); err != nil {
		return err
	}
	if objects == 0 {
		return setSchemaVersion(target)
	}
	if version == 0 {
		version = 1
	}
	if version < target {
		if err := preMigrationBackup(); err != nil {
			return fmt.Errorf("backup before schema migration: %w", err)
		}
	}
	for ; version < target; version++ {
		log.Printf("migrating database schema %d -> %d", version, version+1)
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if err := migrations[version-1](tx); err != nil {
			tx.Rollback()
			return fmt.Errorf("schema migration %d -> %d: %w", version, version+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", version+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return setSchemaVersion(version)
}

func setSchemaVersion(version int) error {
	_, err := db.Exec(fmt.Sprintf("PRAGMA user_version=%d", version))
	return err
}

func tableExists(tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n)
	return n > 0, err
}
