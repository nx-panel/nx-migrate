package sqlitex

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)`,
		`INSERT INTO users (username) VALUES ('a'), ('b')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// Cancelling the read a handle was opened for stops its queries: the wizard
// being closed must not leave a long read of a large database running.
func TestQueriesStopWhenTheReadIsCancelled(t *testing.T) {
	path := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Select("users", []string{"id", "username", "not_there"}, "id")
	if err != nil || len(rows) != 2 || rows[1].Str("username") != "b" {
		t.Fatalf("before the cancel: %v, %v", rows, err)
	}

	cancel()
	if _, err := db.Query(`SELECT id FROM users`); !errors.Is(err, context.Canceled) {
		t.Errorf("Query after the cancel: %v, want context.Canceled", err)
	}
	// A cancelled read is the cancel, never a table or a column the file lacks.
	if ok, err := db.HasTable("users"); ok || !errors.Is(err, context.Canceled) {
		t.Errorf("HasTable after the cancel: %v, %v; want context.Canceled", ok, err)
	}
	if _, err := db.Columns("orders"); !errors.Is(err, context.Canceled) {
		t.Errorf("Columns after the cancel: %v, want context.Canceled", err)
	}
	if _, err := db.Select("users", []string{"id"}, "id"); !errors.Is(err, context.Canceled) {
		t.Errorf("Select after the cancel: %v, want context.Canceled", err)
	}
	if _, err := Open(ctx, path); !errors.Is(err, context.Canceled) {
		t.Errorf("Open under a cancelled read: %v, want context.Canceled", err)
	}
}
