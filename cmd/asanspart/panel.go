package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/backup"
	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/config"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db"
	"github.com/behzadtaghdisi/asanspart/internal/panel/api"
	"github.com/behzadtaghdisi/asanspart/internal/panel/certman"
	"github.com/behzadtaghdisi/asanspart/internal/panel/syncer"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"
	"github.com/behzadtaghdisi/asanspart/internal/tlsutil"
)

func panelInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("panel init", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file to write")
	dbURL := fs.String("database-url", "", "PostgreSQL connection string")
	listen := fs.String("listen", "", `listen address, such as ":2053"`)
	force := fs.Bool("force", false, "overwrite an existing file (a new secret key disables existing 2FA)")
	acmeDomain := fs.String("acme-domain", "", "serve HTTPS with a free Let's Encrypt certificate for this domain")
	acmeEmail := fs.String("acme-email", "", "email for Let's Encrypt expiry notices (optional)")
	selfSigned := fs.String("self-signed", "", "serve HTTPS with a self-signed certificate for this IP or name")
	subListen := fs.String("sub-listen", "", `extra address that serves only subscription links, such as ":8080"`)
	subBase := fs.String("sub-base-url", "", `address subscription links are built from, such as "http://1.2.3.4:8080"`)
	dataDir := fs.String("data-dir", "/var/lib/asanspart", "folder for certificates")
	publicIP := fs.String("public-ip", "", "the address nodes see the panel connect from (empty: detect it)")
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
	if *acmeDomain != "" {
		c.ACMEDomain, c.ACMEEmail, c.ACMECacheDir = *acmeDomain, *acmeEmail, filepath.Join(*dataDir, "acme")
	}
	if *selfSigned != "" {
		cert, key, err := tlsutil.SelfSigned(filepath.Join(*dataDir, "tls"), []string{*selfSigned})
		if err != nil {
			return err
		}
		c.TLSCert, c.TLSKey = cert, key
	}
	if *subListen != "" {
		c.SubListen = *subListen
	}
	if *subBase != "" {
		c.SubBaseURL = *subBase
	}
	if *publicIP != "" {
		c.PublicIP = *publicIP
	}
	if err := c.Save(*path); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s\nThe panel will answer at %s\n", *path, c.URL("SERVER-IP"))
	if c.SubListen != "" {
		fmt.Fprintf(stdout, "Subscriptions are also served at %s\n", c.SubListen)
	}
	return nil
}

func panelURL(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("panel url", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	host := fs.String("host", "SERVER-IP", "address to show when the panel has no domain")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, c.URL(*host))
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

// backupActions makes and restores backups for the API: a restore also puts
// the backup's secret key into the config file, since the database's
// secrets are sealed with it.
type backupActions struct {
	pool *pgxpool.Pool
	cfg  *config.Panel
	path string
}

func (b backupActions) Export(ctx context.Context, w io.Writer) error {
	_, err := backup.Export(ctx, b.pool, b.cfg.SecretKey, buildinfo.Version, w)
	return err
}

func (b backupActions) Restore(ctx context.Context, r io.Reader) (*backup.Meta, error) {
	return restoreInto(ctx, b.pool, b.cfg, b.path, r)
}

// restoreInto restores a backup and switches the config to its key.
func restoreInto(ctx context.Context, pool *pgxpool.Pool, c *config.Panel, path string, r io.Reader) (*backup.Meta, error) {
	f, err := backup.Read(r)
	if err != nil {
		return nil, err
	}
	if f.SecretKey != "" {
		next := *c
		next.SecretKey = f.SecretKey
		if _, err := next.Key(); err != nil {
			return nil, fmt.Errorf("the backup's secret key is not valid: %w", err)
		}
	}
	meta, err := backup.Restore(ctx, pool, f)
	if err != nil {
		return nil, err
	}
	if meta.SecretKey != "" && meta.SecretKey != c.SecretKey {
		c.SecretKey = meta.SecretKey
		if err := c.Save(path); err != nil {
			return meta, fmt.Errorf("the data is restored, but the secret key could not be written to %s: %w; "+
				"set \"secretKey\": %q there by hand", path, err, meta.SecretKey)
		}
	}
	return meta, nil
}

func panelBackup(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("panel backup", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	out := fs.String("out", "", "backup file to write (default: asanspart-backup-DATE.json.gz)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	c, pool, _, err := openService(ctx, *path)
	if err != nil {
		return err
	}
	defer pool.Close()
	name := *out
	if name == "" {
		name = "asanspart-backup-" + time.Now().Format("2006-01-02-1504") + ".json.gz"
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	meta, err := backup.Export(ctx, pool, c.SecretKey, buildinfo.Version, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name) //nolint:errcheck
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s (%d users, %d accounts, %d nodes).\n", name, meta.Rows["users"], meta.Rows["admins"], meta.Rows["nodes"])
	fmt.Fprintln(stdout, "It holds the panel's secret key and every user's secrets: keep it safe.")
	return nil
}

func panelRestore(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("panel restore", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	in := fs.String("in", "", "backup file to restore")
	yes := fs.Bool("yes", false, "do not ask; everything in this panel is replaced")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("usage: asanspart panel restore -in FILE [-yes]")
	}
	if !*yes {
		return errors.New("everything in this panel will be replaced by the backup; run again with -yes")
	}
	ctx := context.Background()
	c, pool, _, err := openService(ctx, *path)
	if err != nil {
		return err
	}
	defer pool.Close()
	f, err := os.Open(*in)
	if err != nil {
		return err
	}
	defer f.Close()
	meta, err := restoreInto(ctx, pool, c, *path, f)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Restored the backup of %s (%d users).\nRestart the panel: systemctl restart asanspart\n",
		meta.CreatedAt.Format("2006-01-02 15:04"), meta.Rows["users"])
	return nil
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

	svc.PanelIPs = func(ctx context.Context) []string {
		if c.PublicIP != "" {
			return []string{c.PublicIP}
		}
		return sysinfo.PublicIPs(ctx)
	}
	// Addresses changed in the panel's settings win over the config file.
	if ls, err := svc.ListenerSettings(ctx); err == nil {
		if ls.SubListen != nil {
			c.SubListen = *ls.SubListen
		}
		if ls.SubBaseURL != nil {
			c.SubBaseURL = *ls.SubBaseURL
		}
	}
	go sysinfo.Default.Read() // CPU use is measured between readings; this is the first
	sync := syncer.New(svc, log)
	certMgr := certman.New(svc, sync, log)
	certSrc := certman.NewSource(svc, log)
	// A certificate chosen in the panel's settings turns HTTPS on for the
	// panel (and the subscription listener) even without one in the config.
	tlsSet, _ := svc.TLSSettings(ctx)
	panelStoreTLS := tlsSet.PanelCertID != nil && certSrc.Chosen(ctx, "panel") != nil
	subStoreTLS := c.SubListen != "" && tlsSet.SubCertID != nil && certSrc.Chosen(ctx, "subscription") != nil
	tlsOn := c.TLSCert != "" || c.ACMEDomain != "" || panelStoreTLS
	server := api.New(svc, api.Options{BasePath: c.BasePath, TrustProxy: c.TrustProxy, SubPath: c.SubPath,
		SubTitle: c.SubTitle, SubBaseURL: c.SubBaseURL, SubPathAliases: c.SubPathAliases, Nodes: sync, Logger: log,
		Backup: backupActions{pool: pool, cfg: c, path: *path},
		Certs:  certActions{certMgr, certSrc}, PanelTLS: tlsOn, SubTLS: subStoreTLS, SubListen: c.SubListen,
		PanelListen: c.Listen})
	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
	}
	srv := newServer(c.Listen, server.Handler())
	servers := []*http.Server{srv}
	errc := make(chan error, 3)

	// Port 80 answers certificate challenges: the panel's own certificates
	// and the Let's Encrypt one of the config file.
	var autocertFallback func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	var challengeNext http.Handler
	if c.ACMEDomain != "" {
		cache := c.ACMECacheDir
		if cache == "" {
			cache = "/var/lib/asanspart/acme"
		}
		m := tlsutil.ACME(c.ACMEDomain, c.ACMEEmail, cache)
		srv.TLSConfig = m.TLSConfig()
		autocertFallback = m.GetCertificate
		challengeNext = tlsutil.ChallengeHandler(m)
		// Let's Encrypt checks the domain through port 80 (and through port
		// 443 when the panel listens there).
		challenge := newServer(":80", certMgr.Challenges.Handler(challengeNext))
		servers = append(servers, challenge)
		certMgr.Port80Busy = true
		go func() {
			if err := challenge.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				certMgr.Port80Busy = false
				log.Warn("certificate challenge port 80 unavailable; renewals may fail", "error", err)
			}
		}()
	}
	switch {
	case c.ACMEDomain != "":
		srv.TLSConfig.GetCertificate = certSrc.GetCertificate("panel", autocertFallback)
	case c.TLSCert != "":
		pair, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return err
		}
		srv.TLSConfig = &tls.Config{GetCertificate: certSrc.GetCertificate("panel",
			func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil })}
	case panelStoreTLS:
		srv.TLSConfig = &tls.Config{GetCertificate: certSrc.GetCertificate("panel", nil)}
	}
	if c.SubListen != "" {
		sub := newServer(c.SubListen, server.SubscriptionHandler())
		servers = append(servers, sub)
		if subStoreTLS {
			sub.TLSConfig = &tls.Config{GetCertificate: certSrc.GetCertificate("subscription", nil)}
		}
		go func() {
			log.Info("subscriptions listening", "addr", c.SubListen, "tls", subStoreTLS)
			if subStoreTLS {
				errc <- sub.ListenAndServeTLS("", "")
			} else {
				errc <- sub.ListenAndServe()
			}
		}()
	}
	go certMgr.Run(ctx)
	go sync.Run(ctx)

	go func() {
		log.Info("panel listening", "version", buildinfo.Version, "addr", c.Listen, "tls", tlsOn)
		if tlsOn {
			errc <- srv.ListenAndServeTLS("", "")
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
		var first error
		for _, s := range servers {
			if err := s.Shutdown(shutdown); err != nil && first == nil {
				first = err
			}
		}
		return first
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

// certActions joins the certificate manager and the HTTPS source for the API.
type certActions struct {
	m   *certman.Manager
	src *certman.Source
}

func (c certActions) Kick()   { c.m.Kick() }
func (c certActions) Forget() { c.src.Forget() }
