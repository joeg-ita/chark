// Package knownlibs links the libraries that implement cryptography to the algorithms that
// their version offers. That a library offers an algorithm does not say that it is used. It also
// links what the code calls to the library that it calls.
package knownlibs

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "crypto-libraries"

// Factory creates the analyzer.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return analyzer{}, nil
}

type analyzer struct{}

func (analyzer) Name() string       { return Name }
func (analyzer) Offline() bool      { return true }
func (analyzer) Requires() []string { return []string{"components"} }
func (analyzer) Provides() []string { return []string{"crypto-providers"} }

func (analyzer) Analyze(_ context.Context, s *model.Scan) error {
	called(s)
	p := &model.Partial{}
	unknown := map[string]bool{}
	for _, c := range s.Components {
		if cryptographic(c) && !kb.KnownPackage(c.Ecosystem, c.Group, c.Name) {
			unknown[name(c)] = true
		}
		if c.Ecosystem == "golang" { // what is really in the binary comes from its symbols
			continue
		}
		for _, a := range kb.Library(c.Ecosystem, c.Group, c.Name, c.Version, versions.Compare) {
			p.Relate(c.ID, p.AddAsset(a.Asset()).ID, model.RelProvides)
		}
	}
	s.Merge(p)
	if len(unknown) > 0 {
		s.Warn(Name, "", unknownMessage(slices.Sorted(maps.Keys(unknown))))
	}
	return nil
}

// maxNames is how many packages a warning names.
const maxNames = 20

func unknownMessage(names []string) string {
	msg := "the names of these packages suggest cryptography, but chark does not know what they offer"
	if len(names) > maxNames {
		return fmt.Sprintf("%s: %s and %d more", msg, strings.Join(names[:maxNames], ", "), len(names)-maxNames)
	}
	return msg + ": " + strings.Join(names, ", ")
}

func name(c *model.Component) string {
	if c.Group != "" {
		return c.Ecosystem + " " + c.Group + "/" + c.Name
	}
	return c.Ecosystem + " " + c.Name
}

var (
	// suggests matches the names of algorithms, formats and libraries wherever they are.
	suggests = regexp.MustCompile(`crypt|cipher|hmac|25519|ed448|x448|secp256|blake[23]|argon2|pbkdf|hkdf|keccak|ripemd|chacha|salsa20|poly1305|siphash|sodium|` +
		`sha[-_]?(?:1|2|3|224|256|384|512)(?:\D|$)|md[245](?:\D|$)|ecdsa|ecdh|eddsa|kyber|dilithium|ml-?kem|ml-?dsa|openssl|gnutls|wolfssl|mbedtls|rustls|bouncy-?castle|` +
		`openpgp|x\.?509|pkcs|xmldsig|xmlsec|paseto|fernet|webauthn`)
	// words are too short to count as a part of another word.
	words = regexp.MustCompile(`(?:^|[^a-z])(?:aes|rsa|dsa|des3?|ecc|ecies|hpke|kdf|kem|jwt|jws|jwe|jwa|jwk|jwks|jose|cose|tls|ssl|ssh2?|pgp|gpg|nacl|totp|hotp|otp|saml2?|fido2?|sm[234])(?:$|[^a-z0-9])`)
)

// platforms are not packages with code of their own.
var platforms = []string{"", "github"}

// cryptographic reports whether the name of a package suggests that it does cryptography.
func cryptographic(c *model.Component) bool {
	if slices.Contains(platforms, c.Ecosystem) {
		return false
	}
	n := strings.ToLower(name(c))
	return suggests.MatchString(n) || words.MatchString(n)
}
