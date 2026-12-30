// Package kb is the knowledge base on cryptography: the names of the algorithms in the APIs,
// protocols and libraries that use them, and what is known about each. It is data embedded in
// the binary: algorithms.yaml, libraries.yaml, go.yaml and java.yaml.
package kb

import (
	"bytes"
	_ "embed"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
)

//go:embed algorithms.yaml
var algorithmsYAML []byte

//go:embed libraries.yaml
var librariesYAML []byte

// Algorithm is an algorithm with its canonical name.
type Algorithm struct {
	Name string
	OID  string
	model.Algorithm
}

// ID is the one of the asset of the algorithm.
func (a Algorithm) ID() string { return model.AssetID(model.AssetAlgorithm, a.Name, a.Primitive) }

// Asset returns the crypto asset of the algorithm, with the evidence given.
func (a Algorithm) Asset(ev ...model.Evidence) *model.CryptoAsset {
	alg := a.Algorithm
	return &model.CryptoAsset{ID: a.ID(), AssetType: model.AssetAlgorithm, Name: a.Name, OID: a.OID, Algorithm: &alg, Evidence: ev}
}

type levels []*int // classical strength, quantum category

func (l levels) set(a *model.Algorithm) {
	if len(l) == 2 {
		a.ClassicalLevel, a.QuantumLevel = l[0], l[1]
	}
}

type cipher struct {
	Name, Family, Primitive string
	Levels                  levels
	Sizes                   map[int]levels
	Aliases                 []string
}

type curve struct {
	Name     string
	Strength int
	Aliases  []string
	OID      string
}

// short is the name without the group: "P-256".
func (c curve) short() string { return c.Name[strings.IndexByte(c.Name, '/')+1:] }

var (
	named     = map[string]Algorithm{} // by normalized name
	ciphers   = map[string]cipher{}    // by normalized name
	curves    = map[string]curve{}     // by normalized name and by OID
	byOID     = map[string]Algorithm{}
	ssh       map[string][]string
	groups    map[string][]string
	javaClass map[string]string
	libs      libraries
	cipherRE  *regexp.Regexp
)

func init() {
	if err := load(); err != nil {
		panic(err) // the data is embedded: the tests load it too
	}
}

func decode(b []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(out)
}

func load() error {
	var data struct {
		Algorithms []struct {
			Name, Family, Primitive, Parameter, Curve string
			Levels                                    levels
			Aliases, OIDs                             []string
		}
		Ciphers     []cipher
		Curves      []curve
		OIDs        map[string]string
		SSH         map[string][]string
		Groups      map[string][]string
		JavaClasses map[string]string `yaml:"java_classes"`
	}
	if err := decode(algorithmsYAML, &data); err != nil {
		return fmt.Errorf("algorithms.yaml: %w", err)
	}
	if err := decode(librariesYAML, &libs); err != nil {
		return fmt.Errorf("libraries.yaml: %w", err)
	}
	for _, d := range data.Algorithms {
		a := Algorithm{Name: d.Name, Algorithm: model.Algorithm{Primitive: d.Primitive, Family: d.Family, Parameter: d.Parameter, Curve: d.Curve}}
		d.Levels.set(&a.Algorithm)
		if len(d.OIDs) > 0 {
			a.OID = d.OIDs[0]
		}
		for _, n := range append(d.Aliases, d.Name) {
			if _, dup := named[norm(n)]; dup {
				return fmt.Errorf("algorithms.yaml: %s is there twice", n)
			}
			named[norm(n)] = a
		}
		for _, o := range d.OIDs {
			byOID[o] = a
		}
	}
	for _, c := range data.Curves {
		for _, n := range append(c.Aliases, c.short()) {
			curves[norm(n)] = c
		}
		curves[c.OID] = c
	}
	var alts []string
	for _, c := range data.Ciphers {
		if c.Family == "" {
			c.Family = c.Name
		}
		for _, n := range append(c.Aliases, c.Name) {
			ciphers[norm(n)] = c
			alts = append(alts, strings.NewReplacer("-", "[-_]?", "_", "[-_]?").Replace(regexp.QuoteMeta(n)))
		}
	}
	slices.SortFunc(alts, func(a, b string) int { return len(b) - len(a) })
	cipherRE = regexp.MustCompile(`(?i)^(` + strings.Join(alts, "|") + `)(?:[-_]?(\d{2,3}))?(?:[-_/]?(` + modeRE + `))?(?:[-_/](\w+))?$`)
	ssh, groups, javaClass = data.SSH, data.Groups, data.JavaClasses
	for oid, n := range data.OIDs {
		a, ok := Find(n)
		if !ok {
			return fmt.Errorf("algorithms.yaml: OID %s: unknown algorithm %q", oid, n)
		}
		a.OID = oid
		byOID[oid] = a
	}
	if err := loadGo(); err != nil {
		return err
	}
	return loadJava()
}

var separators = strings.NewReplacer("-", "", "_", "", " ", "", ".", "", "/", "")

func norm(s string) string { return strings.ToLower(separators.Replace(s)) }

// modes, longest first. The value is the primitive, if it is not that of the cipher.
var modes = []struct{ name, primitive string }{
	{"GCM-SIV", "ae"}, {"CFB128", ""}, {"CFB8", ""}, {"CFB1", ""}, {"GCM", "ae"}, {"CCM", "ae"}, {"OCB", "ae"}, {"EAX", "ae"},
	{"SIV", "ae"}, {"KWP", "key-wrap"}, {"KW", "key-wrap"}, {"CBC", ""}, {"ECB", ""}, {"CTR", ""}, {"CFB", ""}, {"OFB", ""}, {"XTS", ""}, {"CTS", ""},
}

var modeRE = func() string {
	var out []string
	for _, m := range modes {
		out = append(out, strings.ReplaceAll(m.name, "-", "[-_]?"))
	}
	return strings.Join(out, "|")
}()

// Block describes a block cipher; size 0 and empty strings are what is not known.
func block(c cipher, size int, mode, padding string) Algorithm {
	a := Algorithm{Name: c.Name, Algorithm: model.Algorithm{Primitive: c.Primitive, Family: c.Family}}
	c.Levels.set(&a.Algorithm)
	if size > 0 {
		a.Name += "-" + strconv.Itoa(size)
		a.Parameter = strconv.Itoa(size)
		c.Sizes[size].set(&a.Algorithm)
	}
	if mode != "" {
		a.Name += "-" + mode
		a.Mode = mode
		for _, m := range modes {
			if m.name == mode && m.primitive != "" {
				a.Primitive = m.primitive
			}
		}
	}
	if padding != "" {
		a.Name += "-" + padding
		a.Padding = padding
	}
	return a
}

// ptr returns a pointer to a copy of v.
func ptr(v int) *int { return &v }

// strength of an integer modulus, from NIST SP 800-57 part 1, table 2.
func strength(bits int) *int {
	s := 0
	for _, l := range [][2]int{{1024, 80}, {2048, 112}, {3072, 128}, {7680, 192}, {15360, 256}} {
		if bits >= l[0] {
			s = l[1]
		}
	}
	return &s
}

// WithSize returns the algorithm with the size of its key in bits, if it has one in its name.
func (a Algorithm) WithSize(bits int) Algorithm {
	switch a.Family {
	case "RSA", "RSASSA-PKCS1", "RSASSA-PSS", "RSAES-PKCS1", "RSAES-OAEP", "DSA", "FFDH":
		if a.Parameter == "" && bits > 0 {
			a.Parameter, a.ClassicalLevel = strconv.Itoa(bits), strength(bits)
			a.Name += "-" + a.Parameter
			return a.limited()
		}
	case "EC", "ECDSA", "ECDH":
		// The size chooses the curve: these are the ones of the Java providers.
		if n, ok := map[int]string{224: "P-224", 256: "P-256", 384: "P-384", 521: "P-521"}[bits]; ok && a.Curve == "" {
			return a.WithCurve(n)
		}
	default:
		if c, ok := ciphers[norm(a.Family)]; ok && a.Parameter == "" && len(c.Sizes[bits]) > 0 {
			b := block(c, bits, a.Mode, a.Padding)
			b.Primitive = a.Primitive
			return b
		}
	}
	return a
}

// WithCurve returns the algorithm on an elliptic curve, given by name or OID. Edwards and
// Montgomery curves are algorithms of their own.
func (a Algorithm) WithCurve(name string) Algorithm {
	c, ok := curves[name]
	if !ok {
		c, ok = curves[norm(name)]
	}
	if !ok || a.Curve != "" {
		return a
	}
	switch c.short() {
	case "Curve25519", "Curve448", "Ed25519", "Ed448":
		return montgomery(c)
	}
	a.Name, _ = strings.CutSuffix(a.Name, "-"+a.Hash)
	a.Name += "-" + c.short()
	if a.Hash != "" {
		a.Name += "-" + a.Hash
	}
	a.Curve, a.ClassicalLevel, a.QuantumLevel = c.Name, ptr(c.Strength), ptr(0)
	return a.limited()
}

func montgomery(c curve) Algorithm {
	a := Algorithm{Name: c.short(), OID: c.OID, Algorithm: model.Algorithm{Primitive: "signature", Family: "EdDSA", Curve: c.Name, ClassicalLevel: ptr(c.Strength), QuantumLevel: ptr(0)}}
	if n, ok := strings.CutPrefix(a.Name, "Curve"); ok {
		a.Name, a.Primitive, a.Family = "X"+n, "key-agree", "ECDH"
	}
	return a
}

// withHash adds the hash function to the name, and to what is known.
func (a Algorithm) withHash(name string) Algorithm {
	a.Hash = name
	if h, ok := named[norm(name)]; ok {
		a.Hash = h.Name
	}
	a.Name += "-" + a.Hash
	return a.limited()
}

// limited lowers the strength of a signature to that of its hash.
func (a Algorithm) limited() Algorithm {
	h := named[norm(a.Hash)]
	if a.Primitive == "signature" && h.ClassicalLevel != nil && a.ClassicalLevel != nil && *h.ClassicalLevel < *a.ClassicalLevel {
		a.ClassicalLevel = h.ClassicalLevel
	}
	return a
}

func publicKey(name, family, primitive string) Algorithm {
	return Algorithm{Name: name, Algorithm: model.Algorithm{Primitive: primitive, Family: family, QuantumLevel: ptr(0)}}
}

// asymmetric are the algorithms that take a size, a curve or a hash. The longest names first.
var asymmetric = []struct {
	prefix string
	alg    Algorithm
}{
	{"RSASSA-PKCS1", publicKey("RSA-PKCS1-1.5", "RSASSA-PKCS1", "signature")},
	{"RSASSA-PSS", publicKey("RSA-PSS", "RSASSA-PSS", "signature")},
	{"RSAES-PKCS1", publicKey("RSA-PKCS1-1.5", "RSAES-PKCS1", "pke")},
	{"RSAES-OAEP", publicKey("RSA-OAEP", "RSAES-OAEP", "pke")},
	{"RSA-PSS", publicKey("RSA-PSS", "RSASSA-PSS", "signature")},
	{"RSA-OAEP", publicKey("RSA-OAEP", "RSAES-OAEP", "pke")},
	{"RSA", publicKey("RSA", "RSA", "pke")},
	{"ECDSA", publicKey("ECDSA", "ECDSA", "signature")},
	{"ECDH", publicKey("ECDH", "ECDH", "key-agree")},
	{"EC", publicKey("EC", "EC", "other")},
	{"DSA", publicKey("DSA", "DSA", "signature")},
	{"DiffieHellman", publicKey("FFDH", "FFDH", "key-agree")},
	{"FFDH", publicKey("FFDH", "FFDH", "key-agree")},
	{"DH", publicKey("FFDH", "FFDH", "key-agree")},
}

// Find returns an algorithm from its name, canonical or one of its aliases: "SHA-256",
// "aes256-gcm", "ECDSA-P-256-SHA-256", "RSA-2048".
func Find(name string) (Algorithm, bool) {
	if a, ok := named[norm(name)]; ok {
		return a, true
	}
	if m := cipherRE.FindStringSubmatch(name); m != nil {
		c := ciphers[norm(m[1])]
		size, _ := strconv.Atoi(m[2])
		if size > 0 && c.Sizes[size] == nil {
			return Algorithm{}, false
		}
		mode := ""
		for _, k := range modes {
			if norm(k.name) == norm(m[3]) {
				mode = k.name
			}
		}
		pad, ok := padding(m[4])
		return block(c, size, mode, pad), ok
	}
	if c, ok := curves[norm(name)]; ok {
		switch c.short() {
		case "Curve25519", "Curve448", "Ed25519", "Ed448":
			return montgomery(c), true
		}
		return publicKey("EC", "EC", "other").WithCurve(name), true
	}
	for _, k := range []struct{ prefix, name string }{{"PBKDF2-HMAC-", "PBKDF2"}, {"HKDF-HMAC-", "HKDF"}, {"HKDF-", "HKDF"}, {"HMAC-", "HMAC"}} {
		if len(name) > len(k.prefix) && strings.EqualFold(name[:len(k.prefix)], k.prefix) {
			h, ok := named[norm(name[len(k.prefix):])]
			if !ok || h.Primitive != "hash" {
				return Algorithm{}, false
			}
			return keyed(k.name, h), true
		}
	}
	for _, k := range asymmetric {
		if len(name) < len(k.prefix) || !strings.EqualFold(name[:len(k.prefix)], k.prefix) {
			continue
		}
		a, rest := k.alg, strings.TrimPrefix(name[len(k.prefix):], "-")
		for rest != "" {
			// The longest part that means something, up to a "-".
			end := len(rest)
			for ; end > 0; end = max(0, strings.LastIndexByte(rest[:end], '-')) {
				b := a
				if bits, err := strconv.Atoi(rest[:end]); err == nil {
					b = a.WithSize(bits)
				} else if h, ok := named[norm(rest[:end])]; ok && h.Primitive == "hash" && a.Hash == "" {
					b = a.withHash(h.Name)
				} else {
					b = a.WithCurve(rest[:end])
				}
				if b.Name != a.Name {
					a = b
					break
				}
			}
			if end == 0 {
				return Algorithm{}, false
			}
			rest = strings.TrimPrefix(rest[end:], "-")
		}
		return a, true
	}
	return Algorithm{}, false
}

// keyed is a MAC or a key derivation based on a hash.
func keyed(name string, h Algorithm) Algorithm {
	a := named[norm(name)]
	a.OID = ""
	a.Hash = h.Name
	if name == "PBKDF2" {
		a.Name += "-HMAC"
	}
	a.Name += "-" + h.Name
	return a
}

func padding(s string) (string, bool) {
	switch strings.ToLower(s) {
	case "", "nopadding":
		return "", true
	case "pkcs5padding", "pkcs5":
		return "PKCS5", true
	case "pkcs7padding", "pkcs7":
		return "PKCS7", true
	case "iso10126padding", "iso10126":
		return "ISO10126", true
	}
	return "", false
}

// OID returns the algorithm of an object identifier.
func OID(oid string) (Algorithm, bool) {
	a, ok := byOID[oid]
	return a, ok
}

// CurveOID tells whether the elliptic curve is known.
func CurveOID(oid string) bool { _, ok := curves[oid]; return ok }

// JavaClass returns the algorithm that a class of a library implements, also if the library was
// copied under another package.
func JavaClass(class string) (Algorithm, bool) {
	for _, lib := range javaClassPrefixes {
		if i := strings.Index(class, lib); i >= 0 { // it can be relocated
			return Find(javaClass[class[i:]])
		}
	}
	return Algorithm{}, false
}

// javaClassPrefixes are the libraries whose classes are in java_classes.
var javaClassPrefixes = []string{"bouncycastle/", "google/crypto/tink/"}

// JavaLibrary tells whether a class is part of a library that implements cryptography.
func JavaLibrary(class string) bool {
	return slices.ContainsFunc(libs.JavaPackages, func(p string) bool {
		return strings.HasPrefix(class, p) || strings.Contains(class, "/"+p)
	})
}

func findAll(names []string) []Algorithm {
	var out []Algorithm
	for _, n := range names {
		if a, ok := Find(n); ok {
			out = append(out, a)
		}
	}
	return out
}

// SSH returns the algorithms of a name of SSH: "aes256-gcm@openssh.com".
func SSH(name string) ([]Algorithm, bool) {
	name, _, _ = strings.Cut(strings.ToLower(name), "@")
	name = strings.TrimSuffix(name, "-etm")
	for _, cert := range []string{"-cert-v01", "-cert-v00"} {
		name = strings.TrimSuffix(name, cert)
	}
	n, ok := ssh[name]
	return findAll(n), ok
}

// Group returns the algorithms of a key exchange group of TLS: "X25519MLKEM768", "secp256r1".
func Group(name string) ([]Algorithm, bool) {
	for g, n := range groups {
		if norm(g) == norm(name) {
			return findAll(n), true
		}
	}
	if _, ok := curves[norm(name)]; !ok {
		return nil, false
	}
	return []Algorithm{publicKey("ECDH", "ECDH", "key-agree").WithCurve(name)}, true
}

type libraries struct {
	Libraries []struct {
		packages `yaml:",inline"`
		Provides []struct {
			Since      string
			Algorithms []string
		}
	}
	// Others are packages without algorithms of their own.
	Others []struct {
		packages `yaml:",inline"`
		Why      string
	}
	JavaPackages []string `yaml:"java_packages"`
}

// packages are the names of a library in an ecosystem.
type packages struct {
	Ecosystem string
	Packages  []string
	// Imports are the names that the source code uses for them.
	Imports []string
	// Owners are the packages of an import, where its name does not say which one it is.
	Owners map[string][]string
}

func (p packages) has(ecosystem, name string) bool {
	return p.Ecosystem == ecosystem && slices.ContainsFunc(p.Packages, func(p string) bool {
		prefix, any := strings.CutSuffix(p, "*")
		if ecosystem == "swift" { // the address of a repository, whose case does not matter
			return strings.EqualFold(p, name)
		}
		return p == name || any && strings.HasPrefix(name, prefix)
	})
}

// Offer is what a library implements since a version; "" is always.
type Offer struct {
	Since      string
	Algorithms []Algorithm
}

// In reports whether a version of the library has the offer. It does not if the version is not
// known. The epoch that a distribution puts before a version ("1:3.2.2-6.el9") is not part of
// that of the library, and would make it later than any other.
func (o Offer) In(ecosystem, version string, compare func(ecosystem, a, b string) (int, error)) bool {
	if o.Since == "" {
		return true
	}
	if ecosystem == "deb" || ecosystem == "rpm" {
		if _, v, ok := strings.Cut(version, ":"); ok {
			version = v
		}
	}
	if version == "" {
		return false
	}
	c, err := compare(ecosystem, version, o.Since)
	return err == nil && c >= 0
}

// Offers returns what a library implements in all its versions, nothing if it is not known.
func Offers(ecosystem, group, name string) []Offer {
	name = fullName(group, name)
	var out []Offer
	for _, l := range libs.Libraries {
		if !l.has(ecosystem, name) {
			continue
		}
		for _, p := range l.Provides {
			out = append(out, Offer{Since: p.Since, Algorithms: findAll(p.Algorithms)})
		}
	}
	return out
}

func fullName(group, name string) string {
	if group != "" {
		return group + "/" + name
	}
	return name
}

// KnownPackage reports whether a package is one of the libraries, or one that is known to have
// no algorithms of its own, or a Go module whose API is known.
func KnownPackage(ecosystem, group, name string) bool {
	name = fullName(group, name)
	if ecosystem == "golang" && knownModule(name) {
		return true
	}
	for _, l := range libs.Libraries {
		if l.has(ecosystem, name) {
			return true
		}
	}
	for _, o := range libs.Others {
		if o.has(ecosystem, name) {
			return true
		}
	}
	return false
}

// Imports returns the names that the source code uses for the packages of an ecosystem.
func Imports(ecosystem string) []string {
	var out []string
	for _, l := range libs.Libraries {
		if l.Ecosystem == ecosystem {
			out = append(out, l.Imports...)
		}
	}
	for _, o := range libs.Others {
		if o.Ecosystem == ecosystem {
			out = append(out, o.Imports...)
		}
	}
	return out
}

// Caller tells the packages that something called by the code can be part of.
type Caller struct {
	// Import is the name of the library in the code.
	Import    string
	ecosystem string
	packages  []packages
}

// Has reports whether a package is one of them.
func (c *Caller) Has(group, name string) bool {
	return slices.ContainsFunc(c.packages, func(p packages) bool { return p.has(c.ecosystem, fullName(group, name)) })
}

// dotted writes the names of all the languages in the same way.
var dotted = strings.NewReplacer("::", ".", "/", ".", "\\", ".")

// Called finds the library of a name of the code, such as "jwt.encode" or
// "org.mindrot.jbcrypt.BCrypt.hashpw": the packages of the most specific import that the name
// begins with. It returns nil if there is none, or if the import is of packages that have
// nothing to do with each other and nothing says which one it is. Go is not here: the names of
// its packages begin with that of the module.
func Called(ecosystem, api string) *Caller {
	api = dotted.Replace(api)
	best := &Caller{ecosystem: ecosystem}
	look := func(p packages) {
		if p.Ecosystem != ecosystem {
			return
		}
		for _, i := range p.Imports {
			if len(i) < len(best.Import) || !begins(api, dotted.Replace(i), ecosystem == "maven") {
				continue
			}
			if len(i) > len(best.Import) {
				best.Import, best.packages = i, nil
			}
			if names := p.owners(i); names != nil {
				best.packages = append(best.packages, packages{Ecosystem: ecosystem, Packages: names})
			}
		}
	}
	for _, l := range libs.Libraries {
		look(l.packages)
	}
	for _, o := range libs.Others {
		look(o.packages)
	}
	if best.packages == nil {
		return nil
	}
	return best
}

// begins reports whether the parts of a name begin with those of an import. In Java the first
// parts of a package are not in the import: "org" of org.mindrot.
func begins(name, library string, inside bool) bool {
	for {
		if rest, ok := strings.CutPrefix(name, library); ok && (rest == "" || rest[0] == '.' || rest[0] == ':') {
			return true
		}
		i := strings.IndexByte(name, '.')
		if !inside || i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

// owners returns the packages of an import: those written beside it, the one with the same name,
// all of them if there are no other imports.
func (p packages) owners(library string) []string {
	if o := p.Owners[library]; o != nil {
		return o
	}
	plain := func(s string) string {
		return strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(s))
	}
	for _, n := range p.Packages {
		if plain(n) == plain(library) {
			return []string{n}
		}
	}
	if len(p.Imports) == 1 || len(p.Packages) == 1 {
		return p.Packages
	}
	return nil
}

// Library returns the algorithms that a version of a library implements. Those that came with a
// later version, or that depend on a version that is not known, are left out.
func Library(ecosystem, group, name, version string, compare func(ecosystem, a, b string) (int, error)) []Algorithm {
	found := map[string]Algorithm{}
	for _, o := range Offers(ecosystem, group, name) {
		if !o.In(ecosystem, version, compare) {
			continue
		}
		for _, a := range o.Algorithms {
			found[a.ID()] = a
		}
	}
	var out []Algorithm
	for _, id := range slices.Sorted(maps.Keys(found)) {
		out = append(out, found[id])
	}
	return out
}
