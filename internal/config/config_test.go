package config

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestDefaultsSaveLoad(t *testing.T) {
	c, err := Defaults()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^/[a-z0-9]{12}$`).MatchString(c.BasePath) {
		t.Fatalf("base path %q", c.BasePath)
	}
	if _, err := c.Key(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "etc", "panel.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", st.Mode())
	}
	t.Setenv("ASANSPART_LISTEN", "127.0.0.1:9999")
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if back.SecretKey != c.SecretKey || back.BasePath != c.BasePath || back.Listen != "127.0.0.1:9999" {
		t.Fatalf("loaded %+v", back)
	}
	if got := back.URL("1.2.3.4"); got != "http://127.0.0.1:9999"+c.BasePath+"/" {
		t.Fatalf("URL %s", got)
	}
	c.Listen = ":2053"
	if got := c.URL("1.2.3.4"); got != "http://1.2.3.4:2053"+c.BasePath+"/" {
		t.Fatalf("URL %s", got)
	}
}

func TestValidate(t *testing.T) {
	good, _ := Defaults()
	cases := map[string]func(c *Panel){
		"no listen":        func(c *Panel) { c.Listen = "" },
		"short key":        func(c *Panel) { c.SecretKey = "c2hvcnQ=" },
		"trailing slash":   func(c *Panel) { c.BasePath = "/abc/" },
		"no leading slash": func(c *Panel) { c.BasePath = "abc" },
		"half tls":         func(c *Panel) { c.TLSCert = "/x.pem" },
		"bad zone":         func(c *Panel) { c.TimeZone = "Mars/Olympus" },
	}
	for name, change := range cases {
		c := *good
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tehran := *good
	tehran.TimeZone = "Asia/Tehran"
	if err := tehran.Validate(); err != nil || tehran.Location().String() != "Asia/Tehran" {
		t.Fatalf("Asia/Tehran: %v", err)
	}
}

func TestTLSAndSubscriptionSettings(t *testing.T) {
	c, _ := Defaults()
	c.ACMEDomain = "panel.example.com"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Listen = ":443"
	if got := c.URL("1.2.3.4"); got != "https://panel.example.com"+c.BasePath+"/" {
		t.Fatalf("url %s", got)
	}
	c.Listen = ":2053"
	if got := c.URL("1.2.3.4"); got != "https://panel.example.com:2053"+c.BasePath+"/" {
		t.Fatalf("url %s", got)
	}
	c.TLSCert, c.TLSKey = "a", "b"
	if err := c.Validate(); err == nil {
		t.Fatal("acmeDomain with tlsCert must fail")
	}
	c.TLSCert, c.TLSKey, c.ACMEDomain = "", "", "no-dot"
	if err := c.Validate(); err == nil {
		t.Fatal("a name without a dot must fail")
	}
	c.ACMEDomain, c.SubBaseURL = "", "1.2.3.4:8080"
	if err := c.Validate(); err == nil {
		t.Fatal("subBaseUrl without a scheme must fail")
	}
}
