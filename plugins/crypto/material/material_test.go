package material

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var (
	rsaKey = must(rsa.GenerateKey(rand.Reader, 2048))
	ecKey  = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	edKey  = must2(ed25519.GenerateKey(rand.Reader))
)

func must2(_ ed25519.PublicKey, k ed25519.PrivateKey, err error) ed25519.PrivateKey {
	return must(k, err)
}

func block(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func detect(t *testing.T, name string, b []byte, cfg map[string]any) (*model.Partial, error) {
	t.Helper()
	p, err := Factory(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := p.(plugin.CryptoDetector)
	in := plugintest.NewInput(name, b, nil)
	if !d.Match(in.File()) {
		t.Fatalf("%s not matched", name)
	}
	return d.Detect(context.Background(), in)
}

// describe lists the assets that have evidence.
func describe(p *model.Partial) string {
	var out []string
	for _, a := range p.CryptoAssets {
		if len(a.Evidence) == 0 {
			continue
		}
		s := a.Name
		if m := a.Material; m != nil {
			s += " " + m.Format
			if m.Encrypted {
				s += " encrypted"
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func certificate509(key crypto.Signer, alg x509.SignatureAlgorithm, name string) []byte {
	c := &x509.Certificate{SerialNumber: big.NewInt(0x1234), Subject: pkix.Name{CommonName: name, Organization: []string{"Acme"}}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), NotAfter: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), SignatureAlgorithm: alg}
	return must(x509.CreateCertificate(rand.Reader, c, c, key.Public(), key))
}

// ec is an EC key on a curve that crypto/x509 does not know.
func ec(curve asn1.ObjectIdentifier, size int) []byte {
	return must(asn1.Marshal(struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
		Public  asn1.BitString        `asn1:"explicit,tag:1"`
	}{1, make([]byte, size), curve, asn1.BitString{Bytes: append([]byte{4}, make([]byte, 2*size)...), BitLength: 8 * (2*size + 1)}}))
}

func TestPEM(t *testing.T) {
	x := must(ecdh.X25519().GenerateKey(rand.Reader))
	prime := new(big.Int).Lsh(big.NewInt(1), 1023)
	ossh := func(k any) string { return string(pem.EncodeToMemory(must(ssh.MarshalPrivateKey(k, "")))) }
	for name, c := range map[string]struct{ in, want string }{
		"rsa pkcs8":   {block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(rsaKey))), "RSA-2048 private key PKCS#8"},
		"rsa pkcs1":   {block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), "RSA-2048 private key PKCS#1"},
		"ec pkcs8":    {block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ecKey))), "EC-P-256 private key PKCS#8"},
		"ec sec1":     {block("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ecKey))), "EC-P-256 private key SEC1"},
		"secp256k1":   {block("EC PRIVATE KEY", ec(asn1.ObjectIdentifier{1, 3, 132, 0, 10}, 32)), "EC-secp256k1 private key SEC1"},
		"brainpool":   {block("EC PRIVATE KEY", ec(asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}, 32)), "EC-brainpoolP256r1 private key SEC1"},
		"other curve": {block("EC PRIVATE KEY", ec(asn1.ObjectIdentifier{1, 2, 3, 4}, 32)), "EC-1.2.3.4 private key SEC1"},
		"ed25519":     {block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(edKey))), "Ed25519 private key PKCS#8"},
		"x25519":      {block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(x))), "X25519 private key PKCS#8"},
		"dsa":         {block("DSA PRIVATE KEY", must(asn1.Marshal(struct{ V, P, Q, G, Y, X *big.Int }{big.NewInt(0), prime, prime, prime, prime, prime}))), "DSA-1024 private key OpenSSL"},
		"public":      {block("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(rsaKey.Public()))), "RSA-2048 public key SPKI"},
		"rsa public":  {block("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)), "RSA-2048 public key PKCS#1"},
		"dh":          {block("DH PARAMETERS", must(asn1.Marshal(struct{ P, G *big.Int }{prime, big.NewInt(2)}))), "FFDH-1024"},
		"openssh":     {ossh(edKey), "Ed25519 private key OpenSSH"},
		"openssh rsa": {ossh(rsaKey), "RSA-2048 private key OpenSSH"},
		"openssh encrypted": {string(pem.EncodeToMemory(must(ssh.MarshalPrivateKeyWithPassphrase(ecKey, "", []byte("x"))))),
			"EC-P-256 private key OpenSSH encrypted"},
		"encrypted pkcs8": {block("ENCRYPTED PRIVATE KEY", []byte{0x30, 0}), "private key PKCS#8 encrypted"},
		"encrypted pkcs1": {string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte("xx")})),
			"RSA private key PKCS#1 encrypted"},
		"pgp":     {"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nabc\n-----END PGP PRIVATE KEY BLOCK-----\n", "private key OpenPGP"},
		"ignored": {block("CERTIFICATE REQUEST", []byte{1}), ""},
	} {
		p, err := detect(t, "a.txt", []byte(c.in), nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := describe(p); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestCertificate(t *testing.T) {
	der := certificate509(ecKey, x509.ECDSAWithSHA256, "example.org")
	for name, b := range map[string][]byte{"a.crt": []byte("# text\n\n" + block("CERTIFICATE", der)), "b.cer": der} {
		p, err := detect(t, name, b, nil)
		if err != nil {
			t.Fatal(err)
		}
		var a *model.CryptoAsset
		names := map[string]string{}
		for _, x := range p.CryptoAssets {
			names[x.ID] = x.Name
			if x.Certificate != nil {
				a = x
			}
		}
		if a == nil {
			t.Fatalf("%s: no certificate", name)
		}
		c := a.Certificate
		if a.Name != "example.org" || c.Subject != "CN=example.org,O=Acme" || c.Issuer != c.Subject || c.Serial != "1234" || !c.CA || c.NotAfter.Year() != 2027 ||
			names[c.Signature] != "ECDSA-SHA-256" || names[c.PublicKey] != "EC-P-256" || len(p.Relationships) != 2 {
			t.Errorf("%s: %+v %+v", name, a, c)
		}
		if line := map[string]int{"a.crt": 3}[name]; a.Evidence[0].Line != line {
			t.Errorf("%s: line %d, want %d", name, a.Evidence[0].Line, line)
		}
	}
	p, err := detect(t, "a.pem", []byte(block("CERTIFICATE", certificate509(rsaKey, x509.SHA384WithRSAPSS, "pss"))), nil)
	if err != nil || p.CryptoAssets[0].Name != "RSA-PSS-SHA-384" || p.CryptoAssets[1].Name != "RSA-2048" {
		t.Errorf("PSS: %v, %+v", err, p.CryptoAssets)
	}
}

// What a certificate says of its key and of who signed it.
func TestCertificateTrust(t *testing.T) {
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true, SubjectKeyId: []byte{1, 2}, NotAfter: time.Now()}
	for name, c := range map[string]struct {
		alg          x509.SignatureAlgorithm
		by           crypto.Signer
		scheme, hash string
	}{
		"rsa":     {x509.SHA256WithRSA, rsaKey, "RSASSA-PKCS1", "SHA-256"},
		"pss":     {x509.SHA384WithRSAPSS, rsaKey, "RSASSA-PSS", "SHA-384"},
		"ecdsa":   {x509.ECDSAWithSHA512, ecKey, "ECDSA", "SHA-512"},
		"ed25519": {x509.PureEd25519, edKey, "", ""}, // a digest is not enough
	} {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotAfter: time.Now(), SubjectKeyId: []byte{3}, AuthorityKeyId: []byte{1, 2}, SignatureAlgorithm: c.alg}
		der := must(x509.CreateCertificate(rand.Reader, leaf, root, ecKey.Public(), c.by))
		p, err := detect(t, "a.pem", []byte(block("CERTIFICATE", der)+block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ecKey)))), nil)
		if err != nil {
			t.Fatal(err)
		}
		var got *model.Certificate
		private := ""
		for _, a := range p.CryptoAssets {
			if a.Certificate != nil {
				got = a.Certificate
			}
			if a.Material != nil {
				private = a.Material.Fingerprint
			}
		}
		if got.KeyFingerprint == "" || got.KeyFingerprint != private || got.KeyID != "03" || got.IssuerKeyID != "0102" {
			t.Errorf("%s: %+v, key %s", name, got, private)
		}
		x, pr := must(x509.ParseCertificate(der)), got.Proof
		if pr == nil || !bytes.Equal(pr.Key, x.RawSubjectPublicKeyInfo) || pr.Scheme != c.scheme || pr.Hash != c.hash || c.scheme != "" && !bytes.Equal(pr.Signature, x.Signature) {
			t.Errorf("%s: %+v", name, pr)
		}
	}
	if keyID(make([]byte, 65)) != "" || proof(nil, make([]byte, 5000), nil, "", asn1.BitString{}) != nil {
		t.Error("no limits")
	}
}

// The same key in two places, or in two formats, is one asset; a file goes on after a damaged block.
func TestSeveralBlocks(t *testing.T) {
	in := block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)) + block("PRIVATE KEY", []byte("bad")) + block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(rsaKey)))
	p, err := detect(t, "a.key", []byte(in), nil)
	if err == nil || !strings.Contains(err.Error(), "line ") {
		t.Errorf("error = %v", err)
	}
	if got := describe(p); got != "RSA-2048 private key PKCS#1; private key PKCS#8; RSA-2048 private key PKCS#8" {
		t.Errorf("%s", got)
	}
	var ids []string
	for _, a := range p.CryptoAssets {
		if a.Material != nil {
			ids = append(ids, a.ID)
		}
	}
	if ids[0] != ids[2] || ids[0] == ids[1] {
		t.Errorf("IDs %v", ids)
	}
}

func TestNoSecretInTheResult(t *testing.T) {
	in := block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(edKey))) + block("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ecKey)))
	p, err := detect(t, "a.key", []byte(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := must(json.Marshal(p))
	scalar := must(ecKey.Bytes())
	for _, secret := range [][]byte{edKey.Seed(), scalar} {
		if bytes.Contains(out, secret) || strings.Contains(string(out), hex.EncodeToString(secret)) {
			t.Error("the key is in the result")
		}
	}
	for _, l := range strings.Split(in, "\n") {
		if len(l) > 20 && !strings.HasPrefix(l, "-") && bytes.Contains(out, []byte(l)) {
			t.Error("a line of the key is in the result")
		}
	}
}

func TestDER(t *testing.T) {
	enc := must(asn1.Marshal(struct {
		A pkix.AlgorithmIdentifier
		B []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, []byte("x")}))
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"pkcs8":     {must(x509.MarshalPKCS8PrivateKey(ecKey)), "EC-P-256 private key PKCS#8"},
		"pkcs1":     {x509.MarshalPKCS1PrivateKey(rsaKey), "RSA-2048 private key PKCS#1"},
		"sec1":      {must(x509.MarshalECPrivateKey(ecKey)), "EC-P-256 private key SEC1"},
		"spki":      {must(x509.MarshalPKIXPublicKey(edKey.Public())), "Ed25519 public key SPKI"},
		"encrypted": {enc, "private key PKCS#8 encrypted"},
		"other":     {[]byte{0x30, 0x03, 2, 1, 1}, ""},
		"text":      {[]byte("hello"), ""},
	} {
		p, err := detect(t, "a.der", c.in, nil)
		if err != nil || describe(p) != c.want {
			t.Errorf("%s: %q, %v, want %q", name, describe(p), err, c.want)
		}
	}
}

func TestSSHPublic(t *testing.T) {
	line := func(k any) string { return string(ssh.MarshalAuthorizedKey(must(ssh.NewPublicKey(k)))) }
	in := "# comment ssh-rsa AAAA\nfrom=\"10.0.0.1\" " + line(rsaKey.Public()) + "example.org " + line(edKey.Public()) + "ssh-rsa damaged\n\n" + line(ecKey.Public())
	p, err := detect(t, "authorized_keys", []byte(in), nil)
	if err != nil || describe(p) != "RSA-2048 public key OpenSSH; Ed25519 public key OpenSSH; EC-P-256 public key OpenSSH" {
		t.Errorf("%s, %v", describe(p), err)
	}
	for _, a := range p.CryptoAssets {
		if a.Name == "EC-P-256 public key" && a.Evidence[0].Line != 6 {
			t.Errorf("line %d", a.Evidence[0].Line)
		}
	}
	// The same key in OpenSSH and PEM format has the same ID.
	q, _ := detect(t, "x.pem", []byte(block("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(rsaKey.Public())))), nil)
	if p.CryptoAssets[1].ID != q.CryptoAssets[1].ID {
		t.Error("two assets for the same key")
	}
}

func TestKeystores(t *testing.T) {
	read := func(name string) []byte { return must(os.ReadFile("../../../internal/keystore/testdata/" + name)) }
	note := func(p *model.Partial) string {
		for _, a := range p.CryptoAssets {
			if len(a.Evidence) > 0 {
				return a.Evidence[0].Context
			}
		}
		return ""
	}
	for name, private := range map[string]bool{"modern.p12": true, "legacy.p12": true, "plain.p12": true, "old.jks": true, "store.jceks": true, "trust.p12": false} {
		p, err := detect(t, name, read(name), nil)
		// The rest of a JCEKS store after a secret key is a Java object: it is not read, and said.
		if (err != nil) != (name == "store.jceks") {
			t.Errorf("%s: %v", name, err)
		}
		certs, keys := 0, 0
		for _, a := range p.CryptoAssets {
			if a.Certificate != nil {
				certs++
			}
			if a.Material != nil && a.Material.Type == model.MaterialPrivateKey {
				keys++
			}
		}
		if (keys > 0) != private || certs+keys == 0 {
			t.Errorf("%s: %d certificates, %d keys", name, certs, keys)
		}
		if strings.Contains(describe(p), "encrypted") != (private && name != "plain.p12") {
			t.Errorf("%s: %s", name, describe(p))
		}
		if name != "plain.p12" && note(p) != "opened with the default password" {
			t.Errorf("%s: note %q", name, note(p))
		}
	}
	p, err := detect(t, "locked.p12", read("locked.p12"), nil)
	if err != nil || !strings.Contains(describe(p), "keystore locked.p12 PKCS#12 encrypted") {
		t.Errorf("locked: %s, %v", describe(p), err)
	}
	if p, err := detect(t, "a.keystore", []byte("name=value"), nil); err != nil || len(p.CryptoAssets) != 0 {
		t.Errorf("not a keystore: %+v, %v", p, err)
	}
	if p, err := detect(t, "a.jks", read("old.jks")[:200], nil); err == nil || !strings.Contains(describe(p), "keystore a.jks") {
		t.Errorf("damaged: %s, %v", describe(p), err)
	}
}

func TestMatchAndConfig(t *testing.T) {
	d := &detector{}
	for name, b := range map[string]string{"a.txt": "hello", "empty.pem": ""} {
		if d.Match(plugintest.NewInput(name, []byte(b), nil).File()) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

func TestDamaged(t *testing.T) {
	good := map[string][]byte{"RSA PRIVATE KEY": x509.MarshalPKCS1PrivateKey(rsaKey), "PRIVATE KEY": must(x509.MarshalPKCS8PrivateKey(ecKey)), "EC PRIVATE KEY": must(x509.MarshalECPrivateKey(ecKey)),
		"PUBLIC KEY": must(x509.MarshalPKIXPublicKey(ecKey.Public())), "CERTIFICATE": certificate509(ecKey, x509.ECDSAWithSHA256, "x"),
		"OPENSSH PRIVATE KEY": must(ssh.MarshalPrivateKey(edKey, "")).Bytes, "RSA PUBLIC KEY": x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey), "DSA PRIVATE KEY": {1}, "DH PARAMETERS": {1}}
	for typ, b := range good {
		if _, err := detect(t, "a.pem", []byte(block(typ, b[:len(b)/4])), nil); err == nil {
			t.Errorf("%s: damaged block without an error", typ)
		}
		for i := 0; i < len(b); i += 3 { // no panic
			c := bytes.Clone(b)
			c[i] ^= 0xff
			_, _ = detect(t, "a.pem", []byte(block(typ, c)), nil)
			_, _ = detect(t, "a.der", append([]byte{0x30}, c[1:]...), nil)
		}
	}
}
