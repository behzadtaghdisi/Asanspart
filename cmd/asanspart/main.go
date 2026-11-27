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

	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/outbound"
)

const usage = `Usage: asanspart <command> [arguments]

Commands:
  version                      print the version
  outbound parse [-o format] [input]
                               parse share links, a base64 subscription,
                               a WireGuard .conf or core JSON, and print
                               what was found. input is the text itself,
                               @file to read a file, or - (default) for stdin.
                               format: all (default), spec, xray, singbox, link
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
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, buildinfo.String())
		return nil
	case "outbound":
		if len(args) < 2 || args[1] != "parse" {
			return errors.New("usage: asanspart outbound parse [-o format] [input]")
		}
		return outboundParse(args[2:], stdin, stdout)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

// parseResult is what "outbound parse" prints for each item.
type parseResult struct {
	Kind    outbound.Kind           `json:"kind"`
	Source  string                  `json:"source,omitempty"`
	Error   string                  `json:"error,omitempty"`
	Spec    *outbound.Spec          `json:"spec,omitempty"`
	Engine  outbound.Engine         `json:"engine,omitempty"`
	Issues  []outbound.Issue        `json:"issues,omitempty"`
	Xray    map[string]any          `json:"xray,omitempty"`
	Singbox *outbound.SingboxObject `json:"singbox,omitempty"`
	Link    string                  `json:"link,omitempty"`
	Notes   map[string]string       `json:"notes,omitempty"`
}

func outboundParse(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("outbound parse", flag.ContinueOnError)
	format := fs.String("o", "all", "output: all, spec, xray, singbox or link")
	if err := fs.Parse(args); err != nil {
		return err
	}
	input, err := readInput(fs.Args(), stdin)
	if err != nil {
		return err
	}

	var results []parseResult
	for i, it := range outbound.ParseAll(input) {
		r := parseResult{Kind: it.Kind, Source: it.Source, Error: it.Error, Spec: it.Spec, Notes: map[string]string{}}
		if s := it.Spec; s != nil {
			tag := fmt.Sprintf("out-%d", i+1)
			r.Issues = s.Validate()
			if e, err := s.SelectEngine(); err == nil {
				r.Engine = e
			}
			if x, err := s.ToXray(tag); err == nil {
				r.Xray = x
			} else {
				r.Notes["xray"] = err.Error()
			}
			if sb, err := s.ToSingbox(tag); err == nil {
				r.Singbox = sb
			} else {
				r.Notes["singbox"] = err.Error()
			}
			if l, err := s.ToLink(); err == nil {
				r.Link = l
			}
		}
		if len(r.Notes) == 0 {
			r.Notes = nil
		}
		results = append(results, filterResult(r, *format))
	}
	if len(results) == 0 {
		return outbound.ErrEmpty
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(results)
}

func filterResult(r parseResult, format string) parseResult {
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
	return r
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
