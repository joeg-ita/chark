package material

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
)

// These parsers only look at the structure. crypto/x509 refuses what a scanner must report,
// such as unusual curves, and checks the primes of a key, whose cost is up to the file.

// publicKey is what is known of a key.
type publicKey struct {
	alg         kb.Algorithm
	size        int
	fingerprint string
}

type certificate struct {
	model.Certificate
	commonName string
	signature  kb.Algorithm
	key        publicKey
}

type spki struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func parseCertificate(der []byte) (*certificate, error) {
	var c struct {
		TBS struct {
			Raw        asn1.RawContent
			Version    int `asn1:"optional,explicit,default:0,tag:0"`
			Serial     *big.Int
			Signature  pkix.AlgorithmIdentifier
			Issuer     asn1.RawValue
			Validity   struct{ NotBefore, NotAfter time.Time }
			Subject    asn1.RawValue
			PublicKey  spki
			IssuerID   asn1.BitString   `asn1:"optional,tag:1"`
			SubjectID  asn1.BitString   `asn1:"optional,tag:2"`
			Extensions []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
		}
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &c) // after a TRUSTED CERTIFICATE there is more
	if err != nil {
		return nil, err
	}
	der = der[:len(der)-len(rest)]
	key, err := spkiKey(&c.TBS.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	out := &certificate{key: *key, signature: signature(c.Algorithm)}
	var issuer string
	if out.Subject, out.commonName, err = name(c.TBS.Subject); err != nil {
		return nil, err
	}
	if issuer, _, err = name(c.TBS.Issuer); err != nil {
		return nil, err
	}
	out.Issuer = issuer
	out.Serial = c.TBS.Serial.Text(16)
	out.NotBefore, out.NotAfter = c.TBS.Validity.NotBefore.UTC(), c.TBS.Validity.NotAfter.UTC()
	out.SHA256 = hex.EncodeToString(sum[:])
	out.KeyFingerprint = key.fingerprint
	out.Proof = proof(c.TBS.Raw, c.TBS.PublicKey.Raw, c.Algorithm.Algorithm, out.signature.Hash, c.Signature)
	for _, e := range c.TBS.Extensions {
		switch {
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 14}):
			var id []byte
			if _, err := asn1.Unmarshal(e.Value, &id); err == nil {
				out.KeyID = keyID(id)
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}):
			var a struct {
				ID []byte `asn1:"optional,tag:0"`
			}
			if _, err := asn1.Unmarshal(e.Value, &a); err == nil {
				out.IssuerKeyID = keyID(a.ID)
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}):
			var bc struct {
				CA   bool `asn1:"optional"`
				Path int  `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(e.Value, &bc); err == nil {
				out.CA = bc.CA
			}
		}
	}
	return out, nil
}

func keyID(b []byte) string {
	if len(b) > 64 { // it is a hash: a long one is made on purpose
		return ""
	}
	return hex.EncodeToString(b)
}

// The signatures that can be checked with a digest. MD5 is left out: it proves nothing.
var schemes = map[string]struct{ scheme, hash string }{
	"1.2.840.113549.1.1.5":  {"RSASSA-PKCS1", "SHA-1"},
	"1.2.840.113549.1.1.10": {"RSASSA-PSS", ""}, // the hash is in the parameters
	"1.2.840.113549.1.1.11": {"RSASSA-PKCS1", "SHA-256"},
	"1.2.840.113549.1.1.12": {"RSASSA-PKCS1", "SHA-384"},
	"1.2.840.113549.1.1.13": {"RSASSA-PKCS1", "SHA-512"},
	"1.2.840.10045.4.1":     {"ECDSA", "SHA-1"},
	"1.2.840.10045.4.3.2":   {"ECDSA", "SHA-256"},
	"1.2.840.10045.4.3.3":   {"ECDSA", "SHA-384"},
	"1.2.840.10045.4.3.4":   {"ECDSA", "SHA-512"},
}

var hashes = map[string]crypto.Hash{"SHA-1": crypto.SHA1, "SHA-256": crypto.SHA256, "SHA-384": crypto.SHA384, "SHA-512": crypto.SHA512}

// proof keeps what later tells who signed a certificate. The keys that are too long to be used
// are left out.
func proof(signed, key []byte, alg asn1.ObjectIdentifier, hash string, signature asn1.BitString) *model.CertificateProof {
	const most = 2100 // RSA-16384
	if len(key) > most {
		return nil
	}
	p := &model.CertificateProof{Key: bytes.Clone(key)}
	s, ok := schemes[alg.String()]
	s.hash = cmp.Or(s.hash, hash)
	if h := hashes[s.hash]; ok && h != 0 && len(signature.Bytes) <= most {
		d := h.New()
		d.Write(signed)
		p.Scheme, p.Hash, p.Digest, p.Signature = s.scheme, s.hash, d.Sum(nil), bytes.Clone(signature.Bytes)
	}
	return p
}

func name(raw asn1.RawValue) (full, commonName string, err error) {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw.FullBytes, &rdn); err != nil {
		return "", "", err
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return rdn.String(), n.CommonName, nil
}

// signature is the algorithm that signs a certificate.
func signature(id pkix.AlgorithmIdentifier) kb.Algorithm {
	a, ok := kb.OID(id.Algorithm.String())
	if !ok {
		return unknown(id.Algorithm, "signature")
	}
	if a.Family == "RSASSA-PSS" { // the hash is in the parameters, SHA-1 if missing
		var p struct {
			Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
		}
		hash := "SHA-1"
		if _, err := asn1.Unmarshal(id.Parameters.FullBytes, &p); err == nil && len(p.Hash.Algorithm) > 0 {
			if h, ok := kb.OID(p.Hash.Algorithm.String()); ok {
				hash = h.Name
			}
		}
		if b, ok := kb.Find("RSASSA-PSS-" + hash); ok {
			b.OID = a.OID
			return b
		}
	}
	return a
}

func unknown(oid asn1.ObjectIdentifier, primitive string) kb.Algorithm {
	return kb.Algorithm{Name: oid.String(), OID: oid.String(), Algorithm: model.Algorithm{Primitive: primitive}}
}

func parseSPKI(der []byte) (*publicKey, error) {
	var s spki
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) > 0 {
		return nil, errors.New("damaged public key")
	}
	return spkiKey(&s)
}

func spkiKey(s *spki) (*publicKey, error) {
	k, err := keyAlgorithm(s.Algorithm, s.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}
	raw := s.Raw
	if len(raw) == 0 {
		if raw, err = asn1.Marshal(*s); err != nil {
			return nil, err
		}
	}
	sum := sha256.Sum256(raw)
	k.fingerprint = hex.EncodeToString(sum[:])
	return k, nil
}

// keyAlgorithm reads the algorithm of a public key; public may be nil.
func keyAlgorithm(id pkix.AlgorithmIdentifier, public []byte) (*publicKey, error) {
	a, ok := kb.OID(id.Algorithm.String())
	if !ok {
		a = unknown(id.Algorithm, "unknown")
	}
	k := &publicKey{alg: a}
	switch a.Family {
	case "RSA", "RSASSA-PSS", "RSAES-OAEP":
		if public != nil {
			var pub struct{ N, E *big.Int }
			if _, err := asn1.Unmarshal(public, &pub); err != nil {
				return nil, errors.New("damaged RSA key")
			}
			k.size = pub.N.BitLen()
			k.alg = a.WithSize(k.size)
		}
	case "EC":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(id.Parameters.FullBytes, &curve); err == nil {
			if !kb.CurveOID(curve.String()) {
				k.alg.Name += "-" + curve.String()
			}
			k.alg = k.alg.WithCurve(curve.String())
		}
	case "DSA", "FFDH":
		if bits, err := parseDH(id.Parameters.FullBytes); err == nil {
			k.size = bits
			k.alg = a.WithSize(bits)
		}
	}
	if len(public) > 0 && k.size == 0 && a.Family == "EC" && public[0] == 4 {
		k.size = (len(public) - 1) * 4 // X and Y
	}
	return k, nil
}

// parseDH returns the size of the prime, the first of the parameters of DH and DSA.
func parseDH(der []byte) (int, error) {
	var p struct{ P *big.Int }
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return 0, errors.New("damaged parameters")
	}
	return p.P.BitLen(), nil
}

// fromPublic describes the key whose public part is given.
func fromPublic(id pkix.AlgorithmIdentifier, public []byte) (*publicKey, error) {
	return spkiKey(&spki{Algorithm: id, PublicKey: asn1.BitString{Bytes: public, BitLength: 8 * len(public)}})
}

func parsePKCS8(der []byte) (*publicKey, error) {
	var p struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil || p.Version > 1 {
		return nil, errors.New("damaged private key")
	}
	a, _ := kb.OID(p.Algorithm.Algorithm.String())
	switch a.Name {
	case "RSA":
		return parsePKCS1(p.PrivateKey)
	case "EC":
		var curve asn1.ObjectIdentifier
		_, _ = asn1.Unmarshal(p.Algorithm.Parameters.FullBytes, &curve)
		return parseSEC1(p.PrivateKey, curve.String())
	case "Ed25519":
		var seed []byte
		if _, err := asn1.Unmarshal(p.PrivateKey, &seed); err == nil && len(seed) == ed25519.SeedSize {
			return fromPublic(p.Algorithm, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		}
	}
	return keyAlgorithm(p.Algorithm, nil)
}

// encryptedPKCS8 recognizes an encrypted key: an algorithm and a string.
func encryptedPKCS8(der []byte) bool {
	var p struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	rest, err := asn1.Unmarshal(der, &p)
	return err == nil && len(rest) == 0 && strings.HasPrefix(p.Algorithm.Algorithm.String(), "1.2.840.113549.1.")
}

var (
	oidRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidEC  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	null   = asn1.RawValue{Tag: asn1.TagNull}
)

func parsePKCS1(der []byte) (*publicKey, error) {
	var p struct {
		Version int
		N, E, D *big.Int
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil || p.Version > 1 {
		return nil, errors.New("damaged RSA key")
	}
	return rsaPublic(p.N, p.E)
}

func parsePKCS1Public(der []byte) (*publicKey, error) {
	var p struct{ N, E *big.Int }
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return nil, errors.New("damaged RSA key")
	}
	return rsaPublic(p.N, p.E)
}

func rsaPublic(n, e *big.Int) (*publicKey, error) {
	b, err := asn1.Marshal(struct{ N, E *big.Int }{n, e})
	if err != nil {
		return nil, err
	}
	return fromPublic(pkix.AlgorithmIdentifier{Algorithm: oidRSA, Parameters: null}, b)
}

// parseSEC1 reads an EC key; curve is its OID if it is outside of it.
func parseSEC1(der []byte, curve string) (*publicKey, error) {
	var p struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil || p.Version != 1 {
		return nil, errors.New("damaged EC key")
	}
	if len(p.Curve) == 0 {
		for _, s := range strings.Split(curve, ".") {
			n := 0
			if _, err := fmt.Sscan(s, &n); err != nil {
				return nil, errors.New("EC key without a curve")
			}
			p.Curve = append(p.Curve, n)
		}
	}
	params, err := asn1.Marshal(p.Curve)
	if err != nil {
		return nil, err
	}
	id := pkix.AlgorithmIdentifier{Algorithm: oidEC, Parameters: asn1.RawValue{FullBytes: params}}
	if p.PublicKey.BitLength > 0 {
		return fromPublic(id, p.PublicKey.Bytes)
	}
	return keyAlgorithm(id, nil)
}

// parseDSA reads the format of OpenSSL: version, p, q, g, public, private.
func parseDSA(der []byte) (*publicKey, error) {
	var p struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return nil, errors.New("damaged DSA key")
	}
	a, _ := kb.Find("DSA")
	return &publicKey{alg: a.WithSize(p.P.BitLen()), size: p.P.BitLen()}, nil
}

// parseOpenSSH reads the public part, which is there even if the key is encrypted.
func parseOpenSSH(b []byte) (k *publicKey, encrypted bool, err error) {
	damaged := errors.New("damaged OpenSSH key")
	rest, ok := strings.CutPrefix(string(b), "openssh-key-v1\x00")
	next := func() string {
		if len(rest) < 4 {
			ok = false
			return ""
		}
		n := binary.BigEndian.Uint32([]byte(rest[:4]))
		if uint64(n) > uint64(len(rest)-4) {
			ok = false
			return ""
		}
		s := rest[4 : 4+n]
		rest = rest[4+n:]
		return s
	}
	cipher := next()
	next() // the key derivation
	next() // its options
	if !ok || len(rest) < 4 {
		return nil, false, damaged
	}
	rest = rest[4:] // the number of keys: always one
	public := next()
	if !ok {
		return nil, false, damaged
	}
	pub, err := ssh.ParsePublicKey([]byte(public))
	if err != nil {
		return nil, cipher != "none", damaged
	}
	k, err = sshKey(pub)
	return k, cipher != "none", err
}

func sshKey(pub ssh.PublicKey) (*publicKey, error) {
	if c, ok := pub.(*ssh.Certificate); ok {
		pub = c.Key
	}
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		if der, err := x509.MarshalPKIXPublicKey(c.CryptoPublicKey()); err == nil {
			return parseSPKI(der)
		}
	}
	// A key in hardware, or an algorithm that crypto/x509 does not write.
	as, ok := kb.SSH(pub.Type())
	if !ok || len(as) == 0 {
		return nil, fmt.Errorf("unknown key type %s", pub.Type())
	}
	sum := sha256.Sum256(pub.Marshal())
	return &publicKey{alg: as[0], fingerprint: hex.EncodeToString(sum[:])}, nil
}
