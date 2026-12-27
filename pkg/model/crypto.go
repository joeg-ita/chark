package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Types of crypto assets (those of CycloneDX).
const (
	AssetAlgorithm   = "algorithm"
	AssetCertificate = "certificate"
	AssetMaterial    = "related-crypto-material"
	AssetProtocol    = "protocol"
)

// Types of key material (those of CycloneDX).
const (
	MaterialPrivateKey = "private-key"
	MaterialPublicKey  = "public-key"
	MaterialSecretKey  = "secret-key"
	MaterialOther      = "other"
)

// CryptoAsset is something cryptographic: an algorithm, a certificate, a key, a protocol.
// The same asset found in many places is one node with more Evidence. Components are linked
// to it by RelUses and RelProvides; an asset without evidence is only provided by a library.
type CryptoAsset struct {
	ID        string `json:"id"`
	AssetType string `json:"assetType"`
	Name      string `json:"name"`
	OID       string `json:"oid,omitempty"`
	// One of these is set, according to AssetType.
	Algorithm   *Algorithm        `json:"algorithm,omitempty"`
	Certificate *Certificate      `json:"certificate,omitempty"`
	Material    *Material         `json:"material,omitempty"`
	Protocol    *Protocol         `json:"protocol,omitempty"`
	Evidence    []Evidence        `json:"evidence,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}

// Algorithm describes an algorithm as precisely as it is known: what is not known is empty.
type Algorithm struct {
	Primitive string `json:"primitive"`        // as in CycloneDX: hash, signature, ae, kem, ...
	Family    string `json:"family,omitempty"` // as in CycloneDX where it has one, or RSA, EC, SM4, ...
	Parameter string `json:"parameter,omitempty"`
	Curve     string `json:"curve,omitempty"` // as in CycloneDX: "nist/P-256"
	Mode      string `json:"mode,omitempty"`
	Padding   string `json:"padding,omitempty"`
	Hash      string `json:"hash,omitempty"` // of a signature, a MAC, a key derivation
	// ClassicalLevel is the strength in bits. QuantumLevel is the NIST category, 1 to 5; 0 is
	// less than any: broken by a quantum computer, or too weak anyway. Nil: not known.
	ClassicalLevel *int `json:"classicalLevel,omitempty"`
	QuantumLevel   *int `json:"quantumLevel,omitempty"`
}

// Certificate is an X.509 certificate.
type Certificate struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	SHA256    string    `json:"sha256"`
	CA        bool      `json:"ca,omitempty"`
	// IDs of the algorithms of the signature and of the key.
	Signature string `json:"signature,omitempty"`
	PublicKey string `json:"publicKey,omitempty"`
}

// Material is a key, or a container of keys that could not be read. Its value is never kept.
type Material struct {
	Type      string `json:"type"`
	Algorithm string `json:"algorithm,omitempty"` // ID
	Size      int    `json:"size,omitempty"`      // bits
	Format    string `json:"format,omitempty"`    // PKCS#8, OpenSSH, JKS, ...
	Encrypted bool   `json:"encrypted,omitempty"`
	// Fingerprint is the SHA-256 of the public key (SubjectPublicKeyInfo), if known.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Protocol is a version of a protocol with what is enabled for it.
type Protocol struct {
	Type         string        `json:"type"` // tls, ssh
	Version      string        `json:"version,omitempty"`
	CipherSuites []CipherSuite `json:"cipherSuites,omitempty"`
}

// CipherSuite is a cipher suite with the IDs of its algorithms.
type CipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

// Evidence says where an asset was found.
type Evidence struct {
	Location string `json:"location"`
	Symbol   string `json:"symbol,omitempty"`  // class and method, function, directive, alias
	Line     int    `json:"line,omitempty"`    // of a text file
	Context  string `json:"context,omitempty"` // what was read there; never a secret
	FoundBy  string `json:"foundBy"`
}

// AssetID is a stable ID made of what tells an asset from the others.
func AssetID(assetType string, key ...string) string {
	sum := sha256.Sum256([]byte(assetType + "|" + strings.Join(key, "|")))
	return "k-" + hex.EncodeToString(sum[:8])
}

// AddAsset appends a to the partial and returns it.
func (p *Partial) AddAsset(a *CryptoAsset) *CryptoAsset {
	p.CryptoAssets = append(p.CryptoAssets, a)
	return a
}

// Asset returns a crypto asset by ID.
func (s *Scan) Asset(id string) *CryptoAsset {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assetLocked(id)
}

func (s *Scan) assetLocked(id string) *CryptoAsset {
	if s.assets == nil || len(s.assets) != len(s.CryptoAssets) {
		s.assets = make(map[string]*CryptoAsset, len(s.CryptoAssets))
		for _, a := range s.CryptoAssets {
			s.assets[a.ID] = a
		}
	}
	return s.assets[id]
}

// mergeAsset adds an asset, or its evidence to the one that is already there.
func (s *Scan) mergeAsset(a *CryptoAsset) {
	prev := s.assetLocked(a.ID)
	if prev == nil {
		s.CryptoAssets = append(s.CryptoAssets, a)
		s.assets[a.ID] = a
		return
	}
	if prev == a {
		return
	}
	prev.Evidence = append(prev.Evidence, a.Evidence...)
	if prev.Protocol != nil && a.Protocol != nil {
		prev.Protocol.CipherSuites = append(prev.Protocol.CipherSuites, a.Protocol.CipherSuites...)
	}
}

// normalizeAssets sorts the assets and removes what was found twice.
func (s *Scan) normalizeAssets() {
	slices.SortFunc(s.CryptoAssets, func(a, b *CryptoAsset) int {
		return cmp.Or(strings.Compare(a.AssetType, b.AssetType), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	for _, a := range s.CryptoAssets {
		slices.SortFunc(a.Evidence, func(x, y Evidence) int {
			return cmp.Or(strings.Compare(x.Location, y.Location), cmp.Compare(x.Line, y.Line), strings.Compare(x.Symbol, y.Symbol),
				strings.Compare(x.Context, y.Context), strings.Compare(x.FoundBy, y.FoundBy))
		})
		a.Evidence = slices.Compact(a.Evidence)
		if p := a.Protocol; p != nil {
			slices.SortFunc(p.CipherSuites, func(x, y CipherSuite) int { return strings.Compare(x.Name, y.Name) })
			p.CipherSuites = slices.CompactFunc(p.CipherSuites, func(x, y CipherSuite) bool { return x.Name == y.Name })
		}
	}
}
