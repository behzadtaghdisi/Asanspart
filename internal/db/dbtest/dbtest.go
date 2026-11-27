// Package dbtest gives tests a fresh, migrated PostgreSQL database.
//
// Tests that use it are skipped unless ASANSPART_TEST_DATABASE_URL points to
// a database whose role may create databases, for example:
//
//	ASANSPART_TEST_DATABASE_URL=postgres://asanspart:asanspart@127.0.0.1:5432/postgres?sslmode=disable
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/behzadtaghdisi/asanspart/internal/db"
)

// EnvVar names the base database URL for tests.
const EnvVar = "ASANSPART_TEST_DATABASE_URL"

// New creates a database for one test, migrates it, and drops it when the
// test ends.
func New(t testing.TB) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv(EnvVar)
	if base == "" {
		t.Skip(EnvVar + " is not set; skipping database test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect to %s: %v", EnvVar, err)
	}
	suffix := make([]byte, 6)
	rand.Read(suffix) //nolint:errcheck
	name := "asanspart_test_" + hex.EncodeToString(suffix)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close(ctx) //nolint:errcheck
		t.Fatalf("create test database: %v", err)
	}
	admin.Close(ctx) //nolint:errcheck

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := db.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, pool); err != nil {
		pool.Close()
		t.Fatalf("migrate: %v", err)
	}

	t.Cleanup(func() {
		pool.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Logf("drop test database: %v", err)
			return
		}
		defer conn.Close(ctx) //nolint:errcheck
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Logf("drop test database: %v", err)
		}
	})
	return pool
}
