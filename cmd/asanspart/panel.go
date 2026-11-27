package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/config"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db"
	"github.com/behzadtaghdisi/asanspart/internal/panel/api"
	"github.com/behzadtaghdisi/asanspart/internal/panel/syncer"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

func panelInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("panel init", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file to write")
	dbURL := fs.String("database-url", "", "PostgreSQL connection string")
	listen := fs.String("listen", "", `listen address, such as ":2053"`)
	force := fs.Bool("force", false, "overwrite an existing file (a new secret key disables existing 2FA)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*path); err == nil && !*force {
		return fmt.Errorf("%s exists; pass -force to replace it", *path)
	}
	c, err := config.Defaults()
	if err != nil {
		return err
	}
	if *dbURL != "" {
		c.DatabaseURL = *dbURL
	}
	if *listen != "" {
		c.Listen = *listen
	}
	if err := c.Save(*path); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s\nThe panel will answer at %s\n", *path, c.URL("SERVER-IP"))
	return nil
}

// openService loads the configuration and connects to the database.
func openService(ctx context.Context, path string) (*config.Panel, *pgxpool.Pool, *core.Service, error) {
	c, err := config.Load(path)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := c.Key()
	if err != nil {
		return nil, nil, nil, err
	}
	box, err := auth.NewSecretBox(key)
	if err != nil {
		return nil, nil, nil, err
	}
	pool, err := db.Open(ctx, c.DatabaseURL)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := db.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, nil, nil, err
	}
	svc := core.New(pool, box)
	svc.SessionIdle = c.SessionIdle()
	svc.Calendar = policy.Calendar{Loc: c.Location(), WeekStart: c.FirstWeekday()}
	if err := svc.EnsureBuiltinRoles(ctx); err != nil {
		pool.Close()
		return nil, nil, nil, err
	}
	return c, pool, svc, nil
}

func panelRun(args []string) error {
	fs := flag.NewFlagSet("panel run", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c, pool, svc, err := openService(ctx, *path)
	if err != nil {
		return err
	}
	defer pool.Close()
	if ok, err := svc.HasOwner(ctx); err == nil && !ok {
		log.Warn("no owner account yet; create one with: asanspart admin create-owner -username NAME")
	}

	srv := &http.Server{
		Addr: c.Listen,
		Handler: api.New(svc, api.Options{BasePath: c.BasePath, TrustProxy: c.TrustProxy, SubPath: c.SubPath,
			SubTitle: c.SubTitle, Logger: log}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go syncer.New(svc, log).Run(ctx)

	errc := make(chan error, 1)
	go func() {
		log.Info("panel listening", "version", buildinfo.Version, "addr", c.Listen, "tls", c.TLSCert != "")
		if c.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(c.TLSCert, c.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
	return nil
}

func dbMigrate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("db migrate", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, c.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "applied %d migrations %v\n", len(applied), applied)
	return nil
}

func adminCreateOwner(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("admin create-owner", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	username := fs.String("username", "", "owner name")
	password := fs.String("password", "", "password; empty generates one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" {
		return errors.New("-username is required")
	}
	ctx := context.Background()
	_, pool, svc, err := openService(ctx, *path)
	if err != nil {
		return err
	}
	defer pool.Close()
	pw, err := svc.CreateOwner(ctx, *username, *password)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Owner %s created.\nPassword: %s\n", *username, pw)
	return nil
}

func adminResetPassword(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	username := fs.String("username", "", "account name")
	password := fs.String("password", "", "new password; empty generates one")
	disable2FA := fs.Bool("disable-2fa", false, "also turn off two-factor sign-in")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" {
		return errors.New("-username is required")
	}
	ctx := context.Background()
	_, pool, svc, err := openService(ctx, *path)
	if err != nil {
		return err
	}
	defer pool.Close()
	pw, err := svc.ResetPassword(ctx, *username, *password, *disable2FA)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "New password for %s: %s\n", *username, pw)
	return nil
}
