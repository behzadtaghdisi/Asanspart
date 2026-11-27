package db_test

import (
	"context"
	"testing"

	"github.com/behzadtaghdisi/asanspart/internal/db"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
)

func TestMigrateIsIdempotent(t *testing.T) {
	pool := dbtest.New(t) // already migrated once
	ctx := context.Background()

	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 {
		t.Fatalf("second run applied %v", applied)
	}
	var groups int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM groups WHERE name = 'default'").Scan(&groups); err != nil {
		t.Fatal(err)
	}
	if groups != 1 {
		t.Fatalf("default group count = %d", groups)
	}
}
