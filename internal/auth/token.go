package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// Token prefixes make leaked secrets easy to recognize.
const (
	SessionPrefix  = "sess_"
	APITokenPrefix = "asp_"
)

// NewToken returns a random token with the prefix and the hash to store.
// Only the hash is kept; the token itself is shown once.
func NewToken(prefix string) (token string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken returns the stored form of a token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// NewRecoveryCodes returns n one-time codes such as "k7xq-3m9p-tw2r" and
// their hashes. Codes are random enough that a fast hash is safe.
func NewRecoveryCodes(n int) ([]string, [][]byte) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	codes := make([]string, n)
	hashes := make([][]byte, n)
	for i := range codes {
		raw := randomString(alphabet, 12)
		codes[i] = raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12]
		hashes[i] = HashRecoveryCode(codes[i])
	}
	return codes, hashes
}

// HashRecoveryCode normalizes a typed code and returns its hash.
func HashRecoveryCode(code string) []byte {
	code = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	sum := sha256.Sum256([]byte("recovery:" + code))
	return sum[:]
}

// SecretBox encrypts secrets stored in the database, such as TOTP keys,
// with AES-256-GCM under the panel's secret key.
type SecretBox struct{ aead cipher.AEAD }

// NewSecretBox returns a box for a 32-byte key.
func NewSecretBox(key []byte) (*SecretBox, error) {
	if len(key) != 32 {
		return nil, errors.New("secret key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead}, nil
}

// Seal encrypts plaintext; the result is base64 text.
func (b *SecretBox) Seal(plaintext string) string {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	out := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(out)
}

// Open decrypts what Seal produced.
func (b *SecretBox) Open(sealed string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", errors.New("invalid sealed secret")
	}
	n := b.aead.NonceSize()
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt secret: wrong secret key?")
	}
	return string(plain), nil
}
