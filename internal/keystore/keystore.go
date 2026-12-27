// Package keystore lists what is in the keystores of Java and Windows: PKCS #12, JKS and
// JCEKS. It reads certificates and tells which private keys there are; it never decrypts a
// key. The files are not trusted, so the work done for one is limited.
package keystore

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // required by the formats
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// Formats.
const (
	PKCS12 = "PKCS#12"
	JKS    = "JKS"
	JCEKS  = "JCEKS"
)

// maxEntries limits the entries of a store.
const maxEntries = 100_000

// Kind of an Entry.
type Kind int

// Kinds of entries.
const (
	Certificate Kind = iota
	PrivateKey
	SecretKey
)

// Entry is a certificate or a key. A private key has the certificate of its public key in
// Certificate, if it is known; its chain is made of other entries.
type Entry struct {
	Kind        Kind
	Alias       string
	Certificate []byte // DER
	Encrypted   bool   // of a key
}

// Store is the content of a keystore.
type Store struct {
	Format  string
	Entries []Entry
	// Locked is set if a part could not be read because no password opens it.
	Locked bool
	// Password is the one, among those given, that the store has.
	Password *string
	// Truncated says why the entries after the last one could not be read.
	Truncated string
}

// ErrFormat is returned for a file that is not a keystore.
var ErrFormat = errors.New("not a keystore")

// Magic reports whether the first bytes are those of a JKS or JCEKS store. PKCS #12 has none.
func Magic(header []byte) bool { return jksFormat(header) != "" }

func jksFormat(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0xfe, 0xed, 0xfe, 0xed}):
		return JKS
	case bytes.HasPrefix(b, []byte{0xce, 0xce, 0xce, 0xce}):
		return JCEKS
	}
	return ""
}

// Read reads a keystore. The passwords are tried in order.
func Read(ctx context.Context, b []byte, passwords []string) (*Store, error) {
	if f := jksFormat(b); f != "" {
		return readJKS(b, f, passwords)
	}
	return readPKCS12(ctx, b, passwords)
}

// reader reads the big-endian fields of a JKS file. After the end it returns zeros and err is
// set.
type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err == nil && (n < 0 || n > len(r.b)) {
		r.err = errors.New("the keystore is truncated")
	}
	if r.err != nil {
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) uint32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) string() string {
	b := r.take(2)
	if b == nil {
		return ""
	}
	return string(r.take(int(binary.BigEndian.Uint16(b))))
}

func (r *reader) bytes() []byte {
	n := r.uint32()
	if n > 1<<30 {
		r.err = errors.New("the keystore is damaged")
		return nil
	}
	return r.take(int(n))
}

func readJKS(b []byte, format string, passwords []string) (*Store, error) {
	out := &Store{Format: format, Password: jksPassword(b, passwords)}
	r := &reader{b: b[4:]}
	version, count := r.uint32(), r.uint32()
	if r.err != nil || version != 1 && version != 2 {
		return nil, fmt.Errorf("%s keystore: unsupported version %d", format, version)
	}
	if count > maxEntries {
		return nil, fmt.Errorf("%s keystore: too many entries", format)
	}
	cert := func() []byte {
		if version == 2 {
			r.string() // the type: X.509
		}
		return r.bytes()
	}
	for range count {
		tag, alias := r.uint32(), r.string()
		r.take(8) // the date
		var add []Entry
		switch tag {
		case 1:
			r.bytes() // the encrypted key
			n := r.uint32()
			if n > maxEntries {
				return nil, fmt.Errorf("%s keystore: too many certificates", format)
			}
			key := Entry{Kind: PrivateKey, Alias: alias, Encrypted: true}
			for i := range n {
				if r.err != nil {
					break
				}
				c := cert()
				if i == 0 {
					key.Certificate = c
				}
				add = append(add, Entry{Kind: Certificate, Alias: alias, Certificate: c})
			}
			add = append(add, key)
		case 2:
			add = []Entry{{Kind: Certificate, Alias: alias, Certificate: cert()}}
		case 3:
			// A Java object, whose length only Java can tell: what follows is lost.
			out.Entries = append(out.Entries, Entry{Kind: SecretKey, Alias: alias, Encrypted: true})
			out.Truncated = "the entries after the secret key " + alias + " cannot be read"
			return out, nil
		default:
			return nil, fmt.Errorf("%s keystore: unknown entry %d", format, tag)
		}
		if r.err != nil {
			return nil, fmt.Errorf("%s keystore: %w", format, r.err)
		}
		out.Entries = append(out.Entries, add...)
	}
	return out, nil
}

// jksPassword returns the password that gives the digest at the end of the store.
func jksPassword(b []byte, passwords []string) *string {
	if len(b) < 32 {
		return nil
	}
	body, sum := b[:len(b)-sha1.Size], b[len(b)-sha1.Size:]
	for _, p := range passwords {
		h := sha1.New() //nolint:gosec
		h.Write(utf16be(p))
		h.Write([]byte("Mighty Aphrodite"))
		h.Write(body)
		if bytes.Equal(h.Sum(nil), sum) {
			return &p
		}
	}
	return nil
}

func utf16be(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}
