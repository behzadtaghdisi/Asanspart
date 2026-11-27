package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestOutboundParseCommand(t *testing.T) {
	link := "trojan://secret@example.com:443?sni=example.com#Demo"
	var out bytes.Buffer
	if err := run([]string{"outbound", "parse", link}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	var results []map[string]any
	if err := json.Unmarshal(out.Bytes(), &results); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if r["engine"] != "xray" || r["xray"] == nil || r["singbox"] == nil || r["link"] == "" {
		t.Fatalf("unexpected result: %s", out.String())
	}
}

func TestOutboundParseFromStdinWithFormat(t *testing.T) {
	input := "ss://YWVzLTI1Ni1nY206dGVzdA@192.168.100.1:8888#A\nsocks5://10.0.0.1:1080#B\n"
	var out bytes.Buffer
	if err := run([]string{"outbound", "parse", "-o", "link"}, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var results []map[string]any
	if err := json.Unmarshal(out.Bytes(), &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for _, r := range results {
		if _, ok := r["spec"]; ok {
			t.Fatalf("-o link should hide the spec: %v", r)
		}
	}
}

func TestOutboundParseEmptyInput(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"outbound", "parse"}, strings.NewReader("  \n"), &out); err == nil {
		t.Fatal("expected an error for empty input")
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"frobnicate"}, strings.NewReader(""), &out); err == nil {
		t.Fatal("expected an error")
	}
}
