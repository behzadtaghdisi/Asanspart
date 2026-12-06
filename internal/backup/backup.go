// Package backup writes the whole panel database to one file and puts it
// back, on this server or a new one.
//
// A backup is gzip-compressed JSON:
//
//	{"format": "asanspart-backup", "version": 1, "createdAt": "…",
//	 "schema": 10, "secretKey": "…", "tables": {"admins": [{…}, …], …}}
//
// Every table of the panel is in it, row by row, as PostgreSQL's own JSON of
// the row. secretKey is the panel key that encrypts node secrets, 2FA seeds
// and certificate keys in the database: a new server must use it, so the
// restore hands it back to be written into the panel's config.
package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Format names a backup file.
const Format = "asanspart-backup"

// Version is the version of the file layout.
const Version = 1

// Meta is what a backup says about itself.
type Meta struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	// Schema is the newest database migration the backup was made with.
	Schema int `json:"schema"`
	// SecretKey is the panel key of the server the backup came from.
	SecretKey string `json:"secretKey"`
	// PanelVersion is the panel's version, for information.
	PanelVersion string `json:"panelVersion,omitempty"`
	// Rows counts the rows of each table.
	Rows map[string]int `json:"rows,omitempty"`
}

// skip are tables a backup leaves out: migrations belong to the binary, and
// sessions would sign people in on another server.
var skip = map[string]bool{"schema_migrations": true, "sessions": true}

// Export writes a backup of the database to w.
func Export(ctx context.Context, pool *pgxpool.Pool, secretKey, panelVersion string, w io.Writer) (*Meta, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tables, err := tableOrder(ctx, tx)
	if err != nil {
		return nil, err
	}
	meta := &Meta{Format: Format, Version: Version, CreatedAt: time.Now().UTC(), SecretKey: secretKey,
		PanelVersion: panelVersion, Rows: map[string]int{}}
	if err := tx.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&meta.Schema); err != nil {
		return nil, fmt.Errorf("read the schema version: %w", err)
	}

	zw := gzip.NewWriter(w)
	bw := bufio.NewWriterSize(zw, 1<<20)
	head, _ := json.Marshal(meta)
	// The header goes first without its closing brace; tables follow.
	bw.Write(head[:len(head)-1])  //nolint:errcheck
	bw.WriteString(`,"tables":{`) //nolint:errcheck
	for i, t := range tables {
		cols, err := columns(ctx, tx, t)
		if err != nil {
			return nil, err
		}
		order := "1"
		if slices.Contains(cols, "id") {
			order = "t.id"
		}
		var n int
		var rows []byte
		q := fmt.Sprintf(`SELECT count(*), coalesce(json_agg(t ORDER BY %s), '[]'::json) FROM %s t`, order, pgx.Identifier{t}.Sanitize())
		if err := tx.QueryRow(ctx, q).Scan(&n, &rows); err != nil {
			return nil, fmt.Errorf("read %s: %w", t, err)
		}
		meta.Rows[t] = n
		if i > 0 {
			bw.WriteByte(',') //nolint:errcheck
		}
		name, _ := json.Marshal(t)
		bw.Write(name)    //nolint:errcheck
		bw.WriteByte(':') //nolint:errcheck
		bw.Write(rows)    //nolint:errcheck
	}
	counts, _ := json.Marshal(meta.Rows)
	bw.WriteString(`},"counts":`) //nolint:errcheck
	bw.Write(counts)              //nolint:errcheck
	bw.WriteString("}\n")         //nolint:errcheck
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return meta, tx.Commit(ctx)
}

// File is a backup as read back.
type File struct {
	Meta
	Tables map[string]json.RawMessage `json:"tables"`
	Counts map[string]int             `json:"counts"`
}

// Read reads a backup (gzip or plain JSON) without changing anything.
func Read(r io.Reader) (*File, error) {
	br := bufio.NewReader(r)
	var src io.Reader = br
	if b, err := br.Peek(2); err == nil && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("the backup is not a valid gzip file: %w", err)
		}
		defer zr.Close()
		src = zr
	}
	var f File
	if err := json.NewDecoder(src).Decode(&f); err != nil {
		return nil, fmt.Errorf("the backup is damaged: %w", err)
	}
	if f.Format != Format {
		return nil, errors.New("this is not an Asanspart backup (for Remnawave use the migration instead)")
	}
	if f.Version > Version {
		return nil, fmt.Errorf("the backup is from a newer panel (layout %d); update this panel first", f.Version)
	}
	f.Rows = f.Counts
	return &f, nil
}

// Restore replaces everything in the database with the backup. The database
// must already have every migration the backup was made with (the panel
// migrates itself when it starts). Tables the backup does not have are
// emptied; columns it does not have get their defaults. It returns the
// backup's metadata, whose SecretKey the panel must use from now on.
func Restore(ctx context.Context, pool *pgxpool.Pool, f *File) (*Meta, error) {
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var schema int
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&schema); err != nil {
			return err
		}
		if f.Schema > schema {
			return fmt.Errorf("the backup needs database version %d but this panel has %d; update this panel first", f.Schema, schema)
		}
		tables, err := tableOrder(ctx, tx)
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, t := range tables {
			known[t] = true
		}
		for name := range f.Tables {
			if !known[name] && !skip[name] {
				return fmt.Errorf("the backup has a table %q this panel does not know; update this panel first", name)
			}
		}
		ids := make([]string, len(tables))
		for i, t := range tables {
			ids[i] = pgx.Identifier{t}.Sanitize()
		}
		// Sessions go too: they belong to accounts that are replaced.
		if _, err := tx.Exec(ctx, "TRUNCATE "+strings.Join(append(ids, "sessions"), ", ")+" RESTART IDENTITY CASCADE"); err != nil {
			return fmt.Errorf("empty the database: %w", err)
		}
		for _, t := range tables {
			rows := f.Tables[t]
			if len(rows) == 0 || string(rows) == "[]" || string(rows) == "null" {
				continue
			}
			if err := insertRows(ctx, tx, t, rows); err != nil {
				return err
			}
		}
		return resetSequences(ctx, tx, tables)
	})
	if err != nil {
		return nil, err
	}
	m := f.Meta
	return &m, nil
}

// insertRows puts a table's rows back, only with the columns both the backup
// and the table have.
func insertRows(ctx context.Context, tx pgx.Tx, table string, rows json.RawMessage) error {
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(rows, &list); err != nil {
		return fmt.Errorf("table %s: %w", table, err)
	}
	have := map[string]bool{}
	for _, r := range list {
		for k := range r {
			have[k] = true
		}
	}
	cols, err := columnInfo(ctx, tx, table)
	if err != nil {
		return err
	}
	var use, sel []string
	for _, c := range cols {
		if !have[c.name] {
			continue
		}
		name := pgx.Identifier{c.name}.Sanitize()
		use = append(use, name)
		// JSON's null in a json column that cannot be NULL is the JSON
		// value null, which json_populate_recordset turns into SQL NULL.
		if (c.typ == "jsonb" || c.typ == "json") && !c.nullable {
			sel = append(sel, fmt.Sprintf("coalesce(%s, 'null'::%s)", name, c.typ))
		} else {
			sel = append(sel, name)
		}
	}
	if len(use) == 0 {
		return nil
	}
	id := pgx.Identifier{table}.Sanitize()
	q := fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM json_populate_recordset(NULL::%s, $1::json)",
		id, strings.Join(use, ", "), strings.Join(sel, ", "), id)
	if _, err := tx.Exec(ctx, q, string(rows)); err != nil {
		return fmt.Errorf("restore %s: %w", table, err)
	}
	return nil
}

// resetSequences moves every serial counter past the restored rows.
func resetSequences(ctx context.Context, tx pgx.Tx, tables []string) error {
	for _, t := range tables {
		rows, err := tx.Query(ctx, `SELECT a.attname, pg_get_serial_sequence($1, a.attname)
			FROM pg_attribute a WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped
			AND pg_get_serial_sequence($1, a.attname) IS NOT NULL`, t)
		if err != nil {
			return err
		}
		type seq struct{ col, name string }
		var list []seq
		for rows.Next() {
			var s seq
			if err := rows.Scan(&s.col, &s.name); err != nil {
				rows.Close()
				return err
			}
			list = append(list, s)
		}
		rows.Close()
		for _, s := range list {
			q := fmt.Sprintf("SELECT setval($1, coalesce(max(%s), 0) + 1, false) FROM %s",
				pgx.Identifier{s.col}.Sanitize(), pgx.Identifier{t}.Sanitize())
			if _, err := tx.Exec(ctx, q, s.name); err != nil {
				return fmt.Errorf("reset the counter of %s: %w", t, err)
			}
		}
	}
	return nil
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

type column struct {
	name, typ string
	nullable  bool
}

// columnInfo returns a table's writable columns with their types.
func columnInfo(ctx context.Context, q querier, table string) ([]column, error) {
	rows, err := q.Query(ctx, `SELECT column_name, data_type, is_nullable = 'YES' FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND is_generated = 'NEVER'
		ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.name, &c.typ, &c.nullable); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// columns returns a table's writable columns in order.
func columns(ctx context.Context, q querier, table string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND is_generated = 'NEVER'
		ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// tableOrder returns the panel's tables so that every table comes after the
// tables it references; a table that references itself (admins) keeps its
// rows in ID order, parents first.
func tableOrder(ctx context.Context, q querier) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return nil, err
		}
		if !skip[t] {
			tables = append(tables, t)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	deps := map[string][]string{}
	rows, err = q.Query(ctx, `SELECT c.conrelid::regclass::text, c.confrelid::regclass::text FROM pg_constraint c
		JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.contype = 'f' AND n.nspname = current_schema()`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var from, to string
		if err := rows.Scan(&from, &to); err != nil {
			rows.Close()
			return nil, err
		}
		from, to = strings.Trim(from, `"`), strings.Trim(to, `"`)
		if from != to {
			deps[from] = append(deps[from], to)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return topo(tables, deps)
}

// topo orders tables after their dependencies, alphabetically where free.
func topo(tables []string, deps map[string][]string) ([]string, error) {
	sort.Strings(tables)
	in := map[string]bool{}
	for _, t := range tables {
		in[t] = true
	}
	state := map[string]int{} // 1 visiting, 2 done
	var out []string
	var visit func(t string) error
	visit = func(t string) error {
		switch state[t] {
		case 1:
			return fmt.Errorf("tables reference each other in a cycle at %s", t)
		case 2:
			return nil
		}
		state[t] = 1
		d := append([]string{}, deps[t]...)
		sort.Strings(d)
		for _, x := range d {
			if in[x] {
				if err := visit(x); err != nil {
					return err
				}
			}
		}
		state[t] = 2
		out = append(out, t)
		return nil
	}
	for _, t := range tables {
		if err := visit(t); err != nil {
			return nil, err
		}
	}
	return out, nil
}
