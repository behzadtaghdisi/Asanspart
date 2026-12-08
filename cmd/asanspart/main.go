// Command asanspart is the Asanspart panel, node and admin tool.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	asanspart "github.com/behzadtaghdisi/asanspart"
	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/outbound"
)

const usage = `Usage: asanspart <command> [arguments]

Commands:
  version                      print the version
  installer                    print the installer (install.sh) of this version

  panel init [-config path] [-database-url url] [-listen addr] [-force]
             [-acme-domain d] [-acme-email e] [-self-signed host]
             [-sub-listen addr] [-sub-base-url url] [-data-dir dir]
                               write a new panel configuration with a random
                               secret key and secret path, and optionally
                               HTTPS (Let's Encrypt or self-signed)
  panel url [-config path] [-host h]
                               print the address the panel answers at
  panel run [-config path]     run the panel (migrates the database first)
  db migrate [-config path]    apply database migrations

  node init [-data-dir dir] [-port n]
                               create the node's certificate and secret and
                               print the node key for the panel
  node run [-data-dir dir] [-listen addr] [-panel-ip list]
                               run the node (Xray is built in)
  node setup [-data-dir dir] SETUP-KEY
                               use the identity the panel made for this node
                               (the setup key from "New node" in the panel)
  node key [-data-dir dir]     print the node key again

  admin create-owner -username name [-password pw] [-config path]
                               create an owner account; prints the password
  admin reset-password -username name [-password pw] [-disable-2fa] [-config path]
                               set a new password and sign the account out

  outbound parse [-o format] [input]
                               parse share links, a base64 subscription,
                               a WireGuard .conf or core JSON, and print
                               what was found. input is the text itself,
                               @file to read a file, or - (default) for stdin.
                               format: all (default), spec, xray, singbox, link

The configuration file defaults to ` + "/etc/asanspart/panel.json" + `.
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return nil
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, buildinfo.String())
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	case "installer":
		_, err := io.WriteString(stdout, asanspart.Installer)
		return err
	case "outbound":
		if sub != "parse" {
			return errors.New("usage: asanspart outbound parse [-o format] [input]")
		}
		return outboundParse(args[2:], stdin, stdout)
	case "panel":
		switch sub {
		case "init":
			return panelInit(args[2:], stdout)
		case "run":
			return panelRun(args[2:])
		case "url":
			return panelURL(args[2:], stdout)
		case "backup":
			return panelBackup(args[2:], stdout)
		case "restore":
			return panelRestore(args[2:], stdout)
		}
		return errors.New("usage: asanspart panel init|run|url|backup|restore")
	case "node":
		switch sub {
		case "init":
			return nodeInit(args[2:], stdout)
		case "run":
			return nodeRun(args[2:])
		case "key":
			return nodeKey(args[2:], stdout)
		case "setup":
			return nodeSetup(args[2:], stdout)
		}
		return errors.New("usage: asanspart node init|setup|run|key")
	case "db":
		if sub == "migrate" {
			return dbMigrate(args[2:], stdout)
		}
		return errors.New("usage: asanspart db migrate")
	case "admin":
		switch sub {
		case "create-owner":
			return adminCreateOwner(args[2:], stdout)
		case "reset-password":
			return adminResetPassword(args[2:], stdout)
		}
		return errors.New("usage: asanspart admin create-owner|reset-password")
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

func outboundParse(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("outbound parse", flag.ContinueOnError)
	format := fs.String("o", "all", "output: all, spec, xray, singbox or link")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch *format {
	case "all", "spec", "xray", "singbox", "link":
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
	input, err := readInput(fs.Args(), stdin)
	if err != nil {
		return err
	}
	results := outbound.Analyze(input)
	if len(results) == 0 {
		return outbound.ErrEmpty
	}
	for i := range results {
		filterResult(&results[i], *format)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(results)
}

func filterResult(r *outbound.Analysis, format string) {
	switch format {
	case "spec":
		r.Xray, r.Singbox, r.Link, r.Notes = nil, nil, "", nil
	case "xray":
		r.Spec, r.Singbox, r.Link = nil, nil, ""
	case "singbox":
		r.Spec, r.Xray, r.Link = nil, nil, ""
	case "link":
		r.Spec, r.Xray, r.Singbox, r.Notes = nil, nil, nil, nil
	}
}

func readInput(args []string, stdin io.Reader) (string, error) {
	if len(args) == 0 || (len(args) == 1 && args[0] == "-") {
		b, err := io.ReadAll(stdin)
		return string(b), err
	}
	if len(args) == 1 && strings.HasPrefix(args[0], "@") {
		b, err := os.ReadFile(args[0][1:])
		return string(b), err
	}
	return strings.Join(args, "\n"), nil
}
