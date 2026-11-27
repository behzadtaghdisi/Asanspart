package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	PasswordParams = Argon2Params{Memory: 1024, Time: 1, Threads: 1}
	defer func() { PasswordParams = DefaultArgon2 }()

	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected encoding %q", h)
	}
	if ok, err := VerifyPassword(h, "correct horse battery"); err != nil || !ok {
		t.Fatalf("right password rejected: %v %v", ok, err)
	}
	if ok, _ := VerifyPassword(h, "wrong horse battery"); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("two hashes of one password must differ (salt)")
	}
	if _, err := VerifyPassword("$2a$10$bcrypt", "x"); err == nil {
		t.Fatal("expected an error for a foreign hash")
	}
}

func TestPasswordStrength(t *testing.T) {
	for pw, ok := range map[string]bool{"short": false, "aaaaaaaaaaaa": false, "a good passphrase": true, "رمز عبور خوب": true} {
		if err := CheckPasswordStrength(pw); (err == nil) != ok {
			t.Errorf("CheckPasswordStrength(%q) = %v", pw, err)
		}
	}
	if p := RandomPassword(20); len(p) != 20 {
		t.Fatalf("RandomPassword length %d", len(p))
	}
}

// RFC 6238 appendix B, SHA-1 vectors, 8 digits.
func TestHOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	cases := map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	}
	for unix, want := range cases {
		if got := hotp(key, uint64(unix/30), 8); got != want {
			t.Errorf("T=%d: got %s want %s", unix, got, want)
		}
	}
}

func TestTOTPVerify(t *testing.T) {
	secret, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	code, err := TOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || step != TOTPStep(now) {
		t.Fatalf("valid code rejected: %v %v", step, ok)
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Fatal("a code must not be accepted twice")
	}
	// One step of clock drift is fine, two are not.
	if _, ok := VerifyTOTP(secret, code, now.Add(30*time.Second), 0); !ok {
		t.Fatal("code from the previous step rejected")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(61*time.Second), 0); ok {
		t.Fatal("code from two steps ago accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	// Spaces and lower case in a typed secret are tolerated.
	if _, err := TOTPCode(strings.ToLower(secret[:8])+" "+secret[8:], now); err != nil {
		t.Fatal(err)
	}
	uri := TOTPURI("Asanspart", "owner", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Asanspart:owner?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("bad URI %s", uri)
	}
}

func TestTokens(t *testing.T) {
	tok, hash := NewToken(APITokenPrefix)
	if !strings.HasPrefix(tok, "asp_") || len(tok) < 40 {
		t.Fatalf("bad token %q", tok)
	}
	if !bytes.Equal(HashToken(tok), hash) {
		t.Fatal("hash mismatch")
	}
	codes, hashes := NewRecoveryCodes(10)
	if len(codes) != 10 || len(codes[0]) != 14 {
		t.Fatalf("bad codes %v", codes)
	}
	typed := strings.ToUpper(strings.ReplaceAll(codes[3], "-", " "))
	if !bytes.Equal(HashRecoveryCode(typed), hashes[3]) {
		t.Fatal("typed recovery code does not match")
	}
}

func TestSecretBox(t *testing.T) {
	box, err := NewSecretBox(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed := box.Seal("JBSWY3DPEHPK3PXP")
	if strings.Contains(sealed, "JBSWY3DP") {
		t.Fatal("secret visible in sealed text")
	}
	plain, err := box.Open(sealed)
	if err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Open = %q, %v", plain, err)
	}
	other, _ := NewSecretBox(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("wrong key must fail")
	}
}
