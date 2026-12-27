package authn

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Limits on the length of a password.
const (
	MinPassword = 12   // characters
	MaxPassword = 1024 // bytes
)

// ErrWeakPassword is returned for a password outside the limits.
var ErrWeakPassword = fmt.Errorf("the password must have at least %d characters and at most %d bytes", MinPassword, MaxPassword)

var errBadHash = errors.New("malformed password hash")

// Params are the costs of argon2id.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

// DefaultParams are the second recommended option of RFC 9106.
var DefaultParams = Params{Memory: 64 * 1024, Time: 3, Threads: 4}

const (
	saltLen = 16
	hashLen = 32
)

// hasher limits how many hashes are computed at once, because each one takes Memory.
type hasher struct {
	params Params
	sem    chan struct{}
}

func newHasher(p Params, parallel int) *hasher {
	return &hasher{params: p, sem: make(chan struct{}, parallel)}
}

func (h *hasher) key(password string, salt []byte, p Params) []byte {
	h.sem <- struct{}{}
	defer func() { <-h.sem }()
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, hashLen)
}

// hash checks the length of the password and returns its hash in PHC format.
func (h *hasher) hash(password string) (string, error) {
	if utf8.RuneCountInString(password) < MinPassword || len(password) > MaxPassword {
		return "", ErrWeakPassword
	}
	salt := make([]byte, saltLen)
	rand.Read(salt) // never fails
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, h.params.Memory, h.params.Time, h.params.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(h.key(password, salt, h.params))), nil
}

// verify reports whether the password matches the hash, with the costs stored in it.
func (h *hasher) verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, errBadHash
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil || p.Time == 0 || p.Threads == 0 {
		return false, errBadHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errBadHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != hashLen {
		return false, errBadHash
	}
	if len(password) > MaxPassword {
		return false, nil
	}
	return subtle.ConstantTimeCompare(h.key(password, salt, p), want) == 1, nil
}
