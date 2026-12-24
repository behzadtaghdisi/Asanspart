package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"
)

const defaultNodeDir = "/var/lib/asanspart-node"

func nodeInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("node init", flag.ContinueOnError)
	dir := fs.String("data-dir", defaultNodeDir, "where the node keeps its certificate, secret and state")
	port := fs.Int("port", nodeapi.DefaultPort, "API port the panel connects to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := agent.Init(*dir, *port)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Node key (paste it into the panel when you add this node):\n\n%s\n", key.Encode())
	return nil
}

// nodeSetup writes the identity a panel made for this node (the setup key
// from "New node" in the panel) and prints the settings the service needs.
func nodeSetup(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("node setup", flag.ContinueOnError)
	dir := fs.String("data-dir", defaultNodeDir, "where the node keeps its certificate, secret and state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: asanspart node setup [-data-dir dir] SETUP-KEY")
	}
	s, err := nodeapi.ParseSetup(fs.Arg(0))
	if err != nil {
		return err
	}
	if _, err := agent.Setup(*dir, s); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "port=%d\npanel_ips=%s\n", s.Port, strings.Join(s.PanelIPs, ","))
	return nil
}

func nodeRun(args []string) error {
	fs := flag.NewFlagSet("node run", flag.ContinueOnError)
	dir := fs.String("data-dir", defaultNodeDir, "data directory made by node init")
	listen := fs.String("listen", ":"+strconv.Itoa(nodeapi.DefaultPort), "API address")
	panelIPs := fs.String("panel-ip", "", "comma-separated addresses or ranges allowed to call the API (empty: any, still needs the secret)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var ips []string
	for _, ip := range strings.Split(*panelIPs, ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			ips = append(ips, ip)
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a, err := agent.New(agent.Config{Listen: *listen, DataDir: *dir, PanelIPs: ips, Logger: log})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sysinfo.Default.Read() // CPU use is measured between readings; this is the first
	return a.Run(ctx)
}

func nodeKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("node key", flag.ContinueOnError)
	dir := fs.String("data-dir", defaultNodeDir, "data directory made by node init")
	listen := fs.String("listen", ":"+strconv.Itoa(nodeapi.DefaultPort), "API address the node runs with")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, portStr, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return errors.New("invalid port in -listen")
	}
	key, err := agent.LoadKey(*dir, port)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, key.Encode())
	return nil
}
