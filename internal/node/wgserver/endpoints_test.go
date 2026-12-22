package wgserver

import "testing"

func TestParseEndpoints(t *testing.T) {
	txt := "private_key=aa\nlisten_port=51820\npublic_key=k1\nendpoint=[::ffff:203.0.113.7]:4500\nallowed_ip=10.0.0.2/32\npublic_key=k2\nallowed_ip=10.0.0.3/32\npublic_key=k3\nendpoint=[2001:db8::1]:51820\n"
	eps := parseEndpoints(txt)
	if eps["k1"].String() != "203.0.113.7:4500" || eps["k3"].String() != "[2001:db8::1]:51820" {
		t.Fatalf("%v", eps)
	}
	if _, ok := eps["k2"]; ok {
		t.Fatal("a peer that never connected has no endpoint")
	}
}
