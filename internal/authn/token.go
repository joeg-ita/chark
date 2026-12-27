package authn

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Prefixes of the tokens. They make a leaked token recognizable by secret scanners.
const (
	keyPrefix     = "chark_"
	sessionPrefix = "charksess_"
)

const (
	keyIDLen  = 8  // bytes
	secretLen = 32 // bytes
)

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// hashSecret is a plain SHA-256: the secrets have 256 random bits, so unlike a password
// they cannot be guessed and need no slow hash.
func hashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

func newKeyToken() (token, id string, hash []byte) {
	id, secret := randomHex(keyIDLen), randomHex(secretLen)
	return keyPrefix + id + "_" + secret, id, hashSecret(secret)
}

func newSessionToken() (token string, hash []byte) {
	secret := randomHex(secretLen)
	return sessionPrefix + secret, hashSecret(secret)
}

func isHex(s string, bytes int) bool {
	if len(s) != 2*bytes {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// parseKeyToken splits chark_<id>_<secret>.
func parseKeyToken(token string) (id, secret string, ok bool) {
	rest, ok := strings.CutPrefix(token, keyPrefix)
	if !ok {
		return "", "", false
	}
	id, secret, _ = strings.Cut(rest, "_")
	return id, secret, isHex(id, keyIDLen) && isHex(secret, secretLen)
}

func parseSessionToken(token string) (secret string, ok bool) {
	secret, ok = strings.CutPrefix(token, sessionPrefix)
	return secret, ok && isHex(secret, secretLen)
}
