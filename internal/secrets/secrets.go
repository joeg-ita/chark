// Package secrets encrypts the credentials that the server must be able to read back, such as
// the tokens of the git repositories. Everything else is stored as a hash.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrDecrypt means a wrong key, or data that was changed or moved.
var ErrDecrypt = errors.New("the secret cannot be decrypted: was the key changed?")

// Box encrypts with AES-256-GCM.
type Box struct{ aead cipher.AEAD }

// Load reads the key, 64 hexadecimal digits, from a file.
func Load(path string) (*Box, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secrets_key_file: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 { // the error of hex would quote the key
		return nil, fmt.Errorf("secrets_key_file: %s must contain 64 hexadecimal digits (openssl rand -hex 32)", path)
	}
	return New(key)
}

// New creates a Box with a key of 32 bytes.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("the key must be 32 bytes long")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

// Seal encrypts a secret. context says what it belongs to: Open needs the same one, so an
// encrypted value copied to another row of the database is useless.
func (b *Box) Seal(secret, context string) []byte {
	return b.aead.Seal(nil, nil, []byte(secret), []byte(context))
}

// Open decrypts a secret.
func (b *Box) Open(sealed []byte, context string) (string, error) {
	p, err := b.aead.Open(nil, nil, sealed, []byte(context))
	if err != nil {
		return "", ErrDecrypt
	}
	return string(p), nil
}
