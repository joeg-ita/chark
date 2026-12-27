// Package material finds certificates, keys and keystores: PEM and DER files, SSH keys,
// PKCS #12 and Java keystores. It reports what a key is, never its value.
package material

import (
	"bytes"
	"cmp"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/keystore"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "key-material"

const maxSize = 32 << 20

// Config of the plugin.
type Config struct {
	// Passwords are tried on the keystores. The default is the empty one and "changeit", that
	// of the documentation of Java: a store that they open protects nothing.
	Passwords []string `yaml:"keystore_passwords"`
}

// Factory creates the detector.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	var c Config
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	return &detector{passwords: append([]string{"", "changeit"}, c.Passwords...)}, nil
}

type detector struct{ passwords []string }

func (*detector) Name() string  { return Name }
func (*detector) Offline() bool { return true }

var (
	extensions = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".p8": true, ".pk8": true, ".pub": true}
	stores     = map[string]bool{".p12": true, ".pfx": true, ".pkcs12": true, ".jks": true, ".jceks": true, ".keystore": true, ".truststore": true, ".ks": true}
	sshFiles   = map[string]bool{"authorized_keys": true, "known_hosts": true, "ssh_known_hosts": true}
)

func (*detector) Match(f plugin.FileInfo) bool {
	return f.Size > 0 && (extensions[f.Ext()] || stores[f.Ext()] || sshFiles[f.Name()] || keystore.Magic(f.Header) || bytes.Contains(f.Header, []byte("-----BEGIN ")))
}

func (d *detector) Detect(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	if f.Size > maxSize {
		return nil, fmt.Errorf("not read: %d bytes", f.Size)
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	p := &found{location: f.Location, part: &model.Partial{}}
	switch {
	case stores[f.Ext()] || keystore.Magic(b):
		err = d.keystore(ctx, p, b)
	case bytes.Contains(b, []byte("-----BEGIN ")):
		err = p.pem(b)
	case f.Ext() == ".pub" || sshFiles[f.Name()]:
		p.sshPublic(b)
	case b[0] == 0x30:
		p.der(b)
	}
	return p.part, err
}

// found collects the assets of a file.
type found struct {
	location string
	part     *model.Partial
}

func (p *found) evidence(symbol string, line int, context string) model.Evidence {
	return model.Evidence{Location: p.location, Symbol: symbol, Line: line, Context: context, FoundBy: Name}
}

// algorithm adds an algorithm that the asset uses. It has no evidence of its own: it is there
// because of the asset.
func (p *found) algorithm(asset string, a kb.Algorithm) string {
	alg := p.part.AddAsset(a.Asset())
	p.part.Relate(asset, alg.ID, model.RelUses)
	return alg.ID
}

// certificate adds a certificate.
func (p *found) certificate(der []byte, ev model.Evidence) error {
	c, err := parseCertificate(der)
	if err != nil {
		return fmt.Errorf("certificate not read: %w", err)
	}
	a := &model.CryptoAsset{ID: model.AssetID(model.AssetCertificate, c.SHA256), AssetType: model.AssetCertificate, Name: cmp.Or(c.commonName, c.Subject, "certificate "+c.Serial),
		Certificate: &c.Certificate, Evidence: []model.Evidence{ev}}
	a.Certificate.Signature = p.algorithm(a.ID, c.signature)
	a.Certificate.PublicKey = p.algorithm(a.ID, c.key.alg)
	p.part.AddAsset(a)
	return nil
}

// key adds a key. k may be nil, if nothing is known about it.
func (p *found) key(typ string, k *publicKey, format string, encrypted bool, ev model.Evidence) {
	m := &model.Material{Type: typ, Format: format, Encrypted: encrypted}
	a := &model.CryptoAsset{AssetType: model.AssetMaterial, Material: m, Evidence: []model.Evidence{ev}}
	what := strings.ReplaceAll(typ, "-", " ")
	a.Name = what
	if k != nil {
		a.Name = k.alg.Name + " " + what
		m.Size, m.Fingerprint = k.size, k.fingerprint
	}
	if m.Fingerprint != "" {
		a.ID = model.AssetID(a.AssetType, typ, m.Fingerprint)
	} else {
		a.ID = model.AssetID(a.AssetType, typ, ev.Location, ev.Symbol, strconv.Itoa(ev.Line))
	}
	if k != nil {
		m.Algorithm = p.algorithm(a.ID, k.alg)
	}
	p.part.AddAsset(a)
}

// pem reads every block of a file. What is not cryptographic material is ignored.
func (p *found) pem(b []byte) error {
	var errs []error
	line, rest := 1, b
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		// The position of the block: its first line is after what pem.Decode skipped.
		used := rest[:len(rest)-len(next)]
		start := max(bytes.LastIndex(used, []byte("-----BEGIN ")), 0)
		ev := p.evidence("", line+bytes.Count(used[:start], []byte("\n")), "")
		line += bytes.Count(used, []byte("\n"))
		rest = next
		encrypted := strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		private := func(k *publicKey, format string, err error) {
			if encrypted {
				k, err = nil, nil // of an encrypted key only the kind is known
				if a, ok := kb.Find(strings.TrimSuffix(block.Type, " PRIVATE KEY")); ok {
					k = &publicKey{alg: a}
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
			p.key(model.MaterialPrivateKey, k, format, encrypted, ev)
		}
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			if err := p.certificate(block.Bytes, ev); err != nil {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
		case "PRIVATE KEY":
			k, err := parsePKCS8(block.Bytes)
			private(k, "PKCS#8", err)
		case "ENCRYPTED PRIVATE KEY":
			encrypted = true
			private(nil, "PKCS#8", nil)
		case "RSA PRIVATE KEY":
			k, err := parsePKCS1(block.Bytes)
			private(k, "PKCS#1", err)
		case "EC PRIVATE KEY":
			k, err := parseSEC1(block.Bytes, "")
			private(k, "SEC1", err)
		case "DSA PRIVATE KEY":
			k, err := parseDSA(block.Bytes)
			private(k, "OpenSSL", err)
		case "OPENSSH PRIVATE KEY":
			k, locked, err := parseOpenSSH(block.Bytes)
			if err != nil {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
			p.key(model.MaterialPrivateKey, k, "OpenSSH", locked, ev)
		case "PUBLIC KEY":
			if k, err := parseSPKI(block.Bytes); err == nil {
				p.key(model.MaterialPublicKey, k, "SPKI", false, ev)
			} else {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
		case "RSA PUBLIC KEY":
			if k, err := parsePKCS1Public(block.Bytes); err == nil {
				p.key(model.MaterialPublicKey, k, "PKCS#1", false, ev)
			} else {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
		case "DH PARAMETERS":
			if bits, err := parseDH(block.Bytes); err == nil {
				if a, ok := kb.Find("DH"); ok {
					p.part.AddAsset(a.WithSize(bits).Asset(p.evidence("", ev.Line, "DH PARAMETERS")))
				}
			} else {
				errs = append(errs, fmt.Errorf("line %d: %w", ev.Line, err))
			}
		}
	}
	// The armor of OpenPGP is not PEM.
	if i := bytes.Index(b, []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")); i >= 0 {
		p.key(model.MaterialPrivateKey, nil, "OpenPGP", false, p.evidence("", 1+bytes.Count(b[:i], []byte("\n")), ""))
	}
	return errors.Join(errs...)
}

// der tries what a binary file can be. The extension says little, and other formats have the
// same first byte: no error if it is nothing known.
func (p *found) der(b []byte) {
	ev := p.evidence("", 0, "")
	if err := p.certificate(b, ev); err == nil {
		return
	}
	p.part = &model.Partial{}
	for _, try := range []struct {
		parse       func([]byte) (*publicKey, error)
		typ, format string
	}{
		{parsePKCS8, model.MaterialPrivateKey, "PKCS#8"}, {parsePKCS1, model.MaterialPrivateKey, "PKCS#1"},
		{func(b []byte) (*publicKey, error) { return parseSEC1(b, "") }, model.MaterialPrivateKey, "SEC1"},
		{parseSPKI, model.MaterialPublicKey, "SPKI"},
	} {
		if k, err := try.parse(b); err == nil {
			p.key(try.typ, k, try.format, false, ev)
			return
		}
	}
	if encryptedPKCS8(b) {
		p.key(model.MaterialPrivateKey, nil, "PKCS#8", true, ev)
	}
}

// sshPublic reads the lines of authorized_keys, known_hosts and *.pub.
func (p *found) sshPublic(b []byte) {
	for i, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		for j, f := range fields {
			if j == 0 && strings.HasPrefix(f, "#") {
				break
			}
			if _, ok := kb.SSH(f); !ok || j+1 >= len(fields) {
				continue
			}
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[j:j+2], " ")))
			if err != nil {
				break
			}
			if k, err := sshKey(key); err == nil {
				p.key(model.MaterialPublicKey, k, "OpenSSH", false, p.evidence("", i+1, f))
			}
			break
		}
	}
}

func (d *detector) keystore(ctx context.Context, p *found, b []byte) error {
	s, err := keystore.Read(ctx, b, d.passwords)
	if errors.Is(err, keystore.ErrFormat) {
		return nil // an extension used for something else
	}
	if err != nil {
		p.store("", err.Error())
		return err
	}
	note := ""
	if s.Password != nil {
		switch *s.Password {
		case "":
			note = "opened with an empty password"
		case "changeit":
			note = "opened with the default password"
		}
	}
	var errs []error
	for i, e := range s.Entries {
		ev := p.evidence(cmp.Or(e.Alias, "#"+strconv.Itoa(i+1)), 0, note)
		switch e.Kind {
		case keystore.Certificate:
			if err := p.certificate(e.Certificate, ev); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", ev.Symbol, err))
			}
		case keystore.PrivateKey:
			var k *publicKey
			if e.Certificate != nil {
				if c, err := parseCertificate(e.Certificate); err == nil {
					k = &c.key
				}
			}
			p.key(model.MaterialPrivateKey, k, s.Format, e.Encrypted, ev)
		case keystore.SecretKey:
			p.key(model.MaterialSecretKey, nil, s.Format, e.Encrypted, ev)
		}
	}
	if s.Locked {
		p.store(s.Format, "no password opens the certificates")
	}
	if s.Truncated != "" {
		errs = append(errs, errors.New(s.Truncated))
	}
	return errors.Join(errs...)
}

// store adds a keystore of which something could not be read.
func (p *found) store(format, why string) {
	ev := p.evidence("", 0, why)
	p.part.AddAsset(&model.CryptoAsset{ID: model.AssetID(model.AssetMaterial, "keystore", p.location), AssetType: model.AssetMaterial,
		Name:     "keystore " + path.Base(p.location),
		Material: &model.Material{Type: model.MaterialOther, Format: format, Encrypted: true}, Evidence: []model.Evidence{ev}})
}
