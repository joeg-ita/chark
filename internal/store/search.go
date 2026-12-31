package store

import (
	"time"

	"github.com/joeg-ita/chark/pkg/model"
)

// ScanIndex is what a result contains, to look for it across the projects.
type ScanIndex struct {
	Format          int
	Readable        bool // false if the result could not be read
	Unchecked       bool // for something there was no vulnerability data
	NoCryptography  bool // nothing looked for it
	Components      []IndexedComponent
	Vulnerabilities []IndexedVulnerability
	Crypto          []IndexedCrypto
	Trust           []IndexedTrust
}

// IndexedComponent is a component of the last result of a target.
type IndexedComponent struct {
	Ecosystem, Name, Version string
	Short                    string // the name without the group
	PURL                     string
	Development              bool
}

// IndexedVulnerability is a vulnerability of a component.
type IndexedVulnerability struct {
	ID, Ecosystem, Component, Version string
	Names                             []string // ID and aliases, lower case
	Severity                          string
	Exploited, Development            bool
	Fixed                             []string
	Status                            string // of the assessment, "" if there is none
}

// IndexedCrypto is a crypto asset that a component uses, by calling a library.
type IndexedCrypto struct {
	Type, Name              string
	Algorithm               string   // of a certificate or a key
	Names                   []string // what it is found by, lower case
	Quantum                 string
	Fingerprint             string // SHA-256 of a certificate, or of the public key of a key
	Component, Version      string // who uses it, "" for the target itself
	Library, LibraryVersion string // "" if it is not known
	Places                  int
	Linked, Development     bool
}

// What a target has of a key.
const (
	TrustPrivate     = "private"
	TrustPublic      = "public"
	TrustCertificate = "certificate"
)

// IndexedTrust is a certificate or a key that is in a target.
type IndexedTrust struct {
	Asset       string     `db:"asset"` // ID
	Role        string     `db:"role"`
	Key         string     `db:"key"`         // SHA-256 of the public key, "" if it is not known
	Certificate string     `db:"certificate"` // SHA-256
	Name        string     `db:"name"`
	Algorithm   string     `db:"algorithm"` // of the key
	Quantum     string     `db:"quantum"`
	Subject     string     `db:"subject"`
	Issuer      string     `db:"issuer"`
	KeyID       string     `db:"key_id"`
	IssuerKeyID string     `db:"issuer_key_id"`
	CA          bool       `db:"ca"`
	NotAfter    *time.Time `db:"not_after"`
	Location    string     `db:"location"` // the first of Places
	Places      int        `db:"places"`
	Encrypted   bool       `db:"encrypted"`
	Development bool       `db:"development"`
	// Proof is not read by Trust: see TrustProofs.
	Proof model.CertificateProof `db:"-"`
}

// TrustMatch is a certificate or a key, and the target that has it.
type TrustMatch struct {
	Project     string `db:"project"` // slug
	ProjectName string `db:"project_name"`
	Target      string `db:"target"` // slug
	TargetName  string `db:"target_name"`
	ScanID      string `db:"scan_id"`
	IndexedTrust
}

// Scope is where to search: every project, or some. The archived ones are always left out.
type Scope struct {
	All      bool
	Projects []string // IDs
}

// Coverage says what a search could not see.
type Coverage struct {
	Targets        int `db:"targets"`         // with a result
	NotIndexed     int `db:"not_indexed"`     // whose last result is not searchable yet, or not readable
	Unchecked      int `db:"unchecked"`       // without vulnerability data for something
	NoCryptography int `db:"no_cryptography"` // whose cryptography was not looked for
}

// PackageVersion is a version of a component, with how many targets have it.
type PackageVersion struct {
	Ecosystem string `db:"ecosystem"`
	Version   string `db:"version"`
	Count     int    `db:"count"`
}

// ComponentQuery selects components. Name can have * as a wildcard; case does not matter.
type ComponentQuery struct {
	Name, Ecosystem string
	Versions        []PackageVersion // nil means any
}

// VulnerabilityQuery selects vulnerabilities; what is empty does not matter.
type VulnerabilityQuery struct {
	ID         string // or an alias
	Severities []string
	Exploited  bool
}

// CryptoQuery selects crypto assets; what is empty does not matter. Name and Library can have * as
// a wildcard; case does not matter.
type CryptoQuery struct {
	Name        string // of the asset, of its algorithm, or of the family of the algorithm
	Type        string
	Quantum     string
	Fingerprint string
	Library     string
}

// Match is where something was found.
type Match struct {
	Project     string `db:"project"` // slug
	ProjectName string `db:"project_name"`
	Target      string `db:"target"` // slug
	TargetName  string `db:"target_name"`
	ScanID      string `db:"scan_id"`
	Ecosystem   string `db:"ecosystem"`
	Component   string `db:"component"`
	Version     string `db:"version"`
	Development bool   `db:"development"`
}

// ComponentMatch is a component found.
type ComponentMatch struct {
	Match
	PURL string `db:"purl"`
}

// Key sorts the matches, and tells one from another.
func (m ComponentMatch) Key() []string {
	return []string{m.Project, m.Target, m.Ecosystem, m.Component, m.Version}
}

// VulnerabilityMatch is a vulnerability found.
type VulnerabilityMatch struct {
	Match
	ID        string   `db:"id"`
	Severity  string   `db:"severity"`
	Exploited bool     `db:"exploited"`
	Fixed     []string `db:"fixed"`
	Status    string   `db:"status"`
}

// Key sorts the matches, and tells one from another.
func (m VulnerabilityMatch) Key() []string {
	return []string{m.Project, m.Target, m.ID, m.Ecosystem, m.Component, m.Version}
}

// CryptoMatch is a crypto asset found. Component and Version are those of who uses it.
type CryptoMatch struct {
	Match
	Type           string `db:"type"`
	Name           string `db:"name"`
	Algorithm      string `db:"algorithm"`
	Quantum        string `db:"quantum"`
	Fingerprint    string `db:"fingerprint"`
	Library        string `db:"library"`
	LibraryVersion string `db:"library_version"`
	Places         int    `db:"places"`
	Linked         bool   `db:"linked"`
}

// Key sorts the matches, and tells one from another.
func (m CryptoMatch) Key() []string {
	return []string{m.Project, m.Target, m.Type, m.Name, m.Algorithm, m.Quantum, m.Fingerprint, m.Component, m.Version, m.Library, m.LibraryVersion}
}
