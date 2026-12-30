// Package apicoverage measures how many of the public names of a library that name an algorithm
// are recognized by source-crypto. It is a tool of the developers: it is not in the releases.
//
// libraries.yaml says where each library is published and how to find its names; "apis" holds
// the names, so that the measure needs neither the network nor the library.
package apicoverage

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
	"github.com/joeg-ita/chark/plugins/crypto/sourcecode"
)

//go:embed libraries.yaml apis
var data embed.FS

// Library is one whose names are measured.
type Library struct {
	ID       string
	Language string
	Package  string // name and version, for the people
	Sources  []Source
	Names    []Names
	// File is the name of the file with the example, Use its text: {module}, {name} and {base},
	// the last part of the module, are replaced.
	File string
	Use  string
	// Also are names that say no algorithm but choose one, or always use the same.
	Also []string
	// Skip are the names that are not a use of an algorithm, with the reason.
	Skip []Skip
	// Min is the coverage, in percent, that cannot be lost.
	Min float64
}

// Source is a published file.
type Source struct{ URL, SHA256 string }

// Names finds names in the files of a source.
type Names struct {
	Files  string // the paths; the first group is the module
	Not    string // paths to leave out
	Module string // instead of the group; $1 is the group
	Match  string // the names, in the first group; if missing, the name is the group "name" of Files
	Name   string // the form of the name, with the groups of Match
}

// Skip is a form of names that do not count.
type Skip struct{ Match, Why string }

// API is a public name.
type API struct{ Module, Name string }

func (a API) String() string { return strings.TrimSpace(a.Module + " " + a.Name) }

// Load returns the libraries that are measured.
func Load() ([]Library, error) {
	b, err := data.ReadFile("libraries.yaml")
	if err != nil {
		return nil, err
	}
	var out []Library
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return out, dec.Decode(&out)
}

// APIs returns the names of the library that were extracted.
func (l Library) APIs() ([]API, error) {
	b, err := data.ReadFile("apis/" + l.ID + ".txt")
	if err != nil {
		return nil, err
	}
	var out []API
	for s := bufio.NewScanner(bytes.NewReader(b)); s.Scan(); {
		if line := s.Text(); line != "" && line[0] != '#' {
			module, name, ok := strings.Cut(line, " ")
			if !ok {
				module, name = "", line
			}
			out = append(out, API{module, name})
		}
	}
	return out, nil
}

// maxSource is the size of the largest file that is read, compressed or not.
const maxSource = 512 << 20

// Extract downloads the library, checks it and returns its names, in order.
func (l Library) Extract(ctx context.Context, c *http.Client) ([]API, error) {
	var out []API
	for _, s := range l.Sources {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxSource))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", s.URL, resp.Status)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s.SHA256 {
			return nil, fmt.Errorf("%s: its SHA-256 is %x", s.URL, sum)
		}
		for _, n := range l.Names {
			found, err := n.read(path.Base(s.URL), b)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.URL, err)
			}
			out = append(out, found...)
		}
	}
	slices.SortFunc(out, func(a, b API) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out), nil
}

var dots = regexp.MustCompile(`\.{2,}`)

func (n Names) read(name string, b []byte) ([]API, error) {
	files, err := regexp.Compile(n.Files)
	if err != nil {
		return nil, err
	}
	not, err := regexp.Compile(n.Not)
	if err != nil {
		return nil, err
	}
	match, err := regexp.Compile("(?m)" + n.Match)
	if err != nil {
		return nil, err
	}
	var out []API
	err = each(name, b, func(p string, open func() ([]byte, error)) error {
		m := files.FindStringSubmatchIndex(p)
		if m == nil || n.Not != "" && not.MatchString(p) {
			return nil
		}
		module := n.Module
		if module == "" && files.NumSubexp() > 0 {
			module = "$1"
		}
		module = dots.ReplaceAllString(string(files.ExpandString(nil, module, p, m)), ".") // empty groups
		if n.Match == "" {
			out = append(out, API{module, string(files.ExpandString(nil, "${name}", p, m))})
			return nil
		}
		text, err := open()
		if err != nil {
			return err
		}
		form := n.Name
		if form == "" {
			form = "$1"
		}
		for _, m := range match.FindAllSubmatchIndex(text, -1) {
			out = append(out, API{module, string(match.Expand(nil, []byte(form), text, m))})
		}
		return nil
	})
	return out, err
}

// each calls do with the files of an archive, or with the file itself.
func each(name string, b []byte, do func(name string, open func() ([]byte, error)) error) error {
	limited := func(r io.Reader) ([]byte, error) { return io.ReadAll(io.LimitReader(r, maxSource)) }
	switch {
	case bytes.HasPrefix(b, []byte("PK")):
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return err
		}
		for _, f := range z.File {
			err := do(f.Name, func() ([]byte, error) {
				r, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer func() { _ = r.Close() }()
				return limited(r)
			})
			if err != nil {
				return err
			}
		}
		return nil
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		g, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return err
		}
		for t := tar.NewReader(g); ; {
			h, err := t.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := do(h.Name, func() ([]byte, error) { return limited(t) }); err != nil {
				return err
			}
		}
	}
	return do(name, func() ([]byte, error) { return b, nil })
}

// Result is what was measured of a library.
type Result struct {
	Library
	Found   int
	Missing []API
	// Wrong are the names that were taken for another algorithm.
	Wrong []string
}

// Total is how many names count.
func (r Result) Total() int { return r.Found + len(r.Missing) + len(r.Wrong) }

// Percent is the part of the names that is recognized.
func (r Result) Percent() float64 {
	if r.Total() == 0 {
		return 0
	}
	return 100 * float64(r.Found) / float64(r.Total())
}

// Measure looks for the names of the library, one at a time.
func (l Library) Measure(ctx context.Context) (Result, error) {
	r := Result{Library: l}
	apis, err := l.APIs()
	if err != nil {
		return r, err
	}
	p, err := sourcecode.Factory(nil, nil)
	if err != nil {
		return r, err
	}
	detector := p.(plugin.CryptoDetector)
	skip := make([]*regexp.Regexp, len(l.Skip))
	for i, s := range l.Skip {
		if skip[i], err = regexp.Compile(s.Match); err != nil {
			return r, err
		}
	}
	for _, a := range apis {
		want := algorithms(a.String())
		if len(want) == 0 && !slices.Contains(l.Also, a.String()) || slices.ContainsFunc(skip, func(re *regexp.Regexp) bool { return re.MatchString(a.String()) }) {
			continue
		}
		base := a.Module[strings.LastIndexAny(a.Module, "/.:\\")+1:]
		src := strings.NewReplacer("{module}", a.Module, "{name}", a.Name, "{base}", base).Replace(l.Use)
		in := plugintest.NewInput(l.File, []byte(src), nil)
		out, err := detector.Detect(ctx, in)
		if err != nil {
			return r, err
		}
		var got []string
		chosen := false // the call is recognized, and the example does not say with what
		for _, x := range out.CryptoAssets {
			chosen = chosen || strings.HasSuffix(x.Name, "chosen at run time")
			got = append(got, x.Name)
		}
		switch {
		case len(got) == 0:
			r.Missing = append(r.Missing, a)
		case len(want) > 0 && !chosen && !slices.ContainsFunc(algorithms(strings.Join(got, " ")), func(f string) bool { return slices.Contains(want, f) }):
			r.Wrong = append(r.Wrong, a.String()+" = "+strings.Join(got, ", "))
		default:
			r.Found++
		}
	}
	return r, nil
}

// tokens are the forms of the names of the algorithms in the names of the libraries.
var tokens = []struct {
	family string
	re     *regexp.Regexp
}{
	{"MD5", regexp.MustCompile(`(?i)md5`)},
	{"MD2/4", regexp.MustCompile(`(?i)md[24](?:[^\d]|$)`)},
	{"SHA-1", regexp.MustCompile(`(?i)sha[-_]?1(?:[^\d]|$)|sha1(?:with|_)`)},
	{"SHA-2", regexp.MustCompile(`(?i)sha[-_]?(?:2[-_]?)?(?:224|256|384|512)|sha[-_]?2(?:[^\d]|$)`)},
	{"SHA-3", regexp.MustCompile(`(?i)sha[-_]?3(?:[^\d8]|$|[-_]?\d{3})|keccak|shake|kmac|k12|kangaroo|tuplehash|parallelhash|(?:^|[^a-z])kt(?:128|256)`)},
	{"BLAKE", regexp.MustCompile(`(?i)blake`)},
	{"RIPEMD", regexp.MustCompile(`(?i)ripemd|rmd[-_]?160`)},
	{"Whirlpool", regexp.MustCompile(`(?i)whirlpool`)},
	{"SM", regexp.MustCompile(`(?i)(?:^|[^a-z])sm[234](?:[^\d]|$)`)},
	{"GOST", regexp.MustCompile(`(?i)gost|streebog|kuznyechik`)},
	{"AES", regexp.MustCompile(`(?:^|[^A-Za-z])aes|A[Ee][Ss]|[Rr]ijndael`)},
	{"DES", regexp.MustCompile(`(?i)3des|triple_?des|des_?ede|tdes|(?:^|[^a-z])des(?:[^a-z]|$|crypto)`)},
	{"RC", regexp.MustCompile(`(?i)(?:^|[^a-z])a?rc[2456](?:[^\d]|$)|arcfour`)},
	{"Blowfish", regexp.MustCompile(`(?i)blowfish|(?:^|_)bf_`)},
	{"Twofish", regexp.MustCompile(`(?i)twofish|threefish|skein`)},
	{"Serpent", regexp.MustCompile(`(?i)serpent`)},
	{"Camellia", regexp.MustCompile(`(?i)camellia`)},
	{"ARIA", regexp.MustCompile(`ARIA|(?:^|[^a-zA-Z])[Aa]ria`)},
	{"SEED", regexp.MustCompile(`SEED(?:[_-]|$|Eng)|(?:^|[_.])seed_(?:cbc|ecb|cfb|ofb)`)},
	{"CAST", regexp.MustCompile(`(?i)(?:^|[^a-z])cast[56]?(?:[-_/]|$|1?28)|cast[56]`)},
	{"IDEA", regexp.MustCompile(`(?:^|[^A-Za-z])(?:IDEA|idea)(?:[^a-z]|$|Eng)`)},
	{"ChaCha20", regexp.MustCompile(`(?i)chacha`)},
	{"Salsa20", regexp.MustCompile(`(?i)salsa`)},
	{"Poly1305", regexp.MustCompile(`(?i)poly1305`)},
	{"HMAC", regexp.MustCompile(`(?i)hmac`)},
	{"CMAC", regexp.MustCompile(`(?i)[^a-z]cmac|^cmac|gmac`)},
	{"SipHash", regexp.MustCompile(`(?i)sip_?hash`)},
	{"HKDF", regexp.MustCompile(`(?i)hkdf`)},
	{"PBKDF", regexp.MustCompile(`(?i)pbkdf|pbewith|pbes[12]`)},
	{"KDF", regexp.MustCompile(`(?i)concat_?kdf|kbkdf|x_?9_?63|800-108`)},
	{"scrypt", regexp.MustCompile(`(?i)(?:^|[^b])scrypt(?:[^o]|$)`)},
	{"bcrypt", regexp.MustCompile(`(?i)(?:^|[^e])bcrypt`)},
	{"Argon2", regexp.MustCompile(`(?i)argon2`)},
	{"RSA", regexp.MustCompile(`RSA|(?:^|[^a-zA-Z])rsa|Rsa`)},
	{"ECDSA", regexp.MustCompile(`(?i)ecdsa|(?:^|[^a-z])ES(?:256|384|512)`)},
	{"DSA", regexp.MustCompile(`(?:^|[^A-Za-z])(?:DSA|dsa)|[a-z]DSA(?:[A-Z]|$)|^Dsa`)},
	{"ECDH", regexp.MustCompile(`(?i)ecdh|mqv|eccdh|ecdiffie`)},
	{"DH", regexp.MustCompile(`(?:^|[^A-Za-z])(?:DH|dh)(?:[^a-z]|$)|(?i:(?:^|[^c])diffie|x942|ffdh)`)},
	{"ElGamal", regexp.MustCompile(`(?i)el_?gamal`)},
	{"EC", regexp.MustCompile(`(?i)schnorr|(?:EC|ECDH|ECDSA)-[BK]-\d{3}|secp|sect\d|prime\d+v|brainpool|nistp|(?:^|[^a-z])p_?-?(?:192|224|256|384|521)(?:[^\d]|$)|(?:^|[^A-Za-z])EC(?:[^A-Za-z]|$)|EC(?:P(?:rivate|ublic)|Key|Curve)|EllipticCurve`)},
	{"25519", regexp.MustCompile(`(?i)25519|eddsa|ristretto`)},
	{"448", regexp.MustCompile(`(?i)(?:ed|x|curve|decaf)448`)},
	{"ML-KEM", regexp.MustCompile(`(?i)ml_?-?kem|kyber|xwing`)},
	{"ML-DSA", regexp.MustCompile(`(?i)ml_?-?dsa|dilithium`)},
	{"SLH-DSA", regexp.MustCompile(`(?i)slh_?-?dsa|sphincs`)},
	{"PQ", regexp.MustCompile(`(?i)falcon|frodo|(?:^|[^a-z])(?:hqc|bike|cmce|ntru|xmss|lms|hss)|picnic|mceliece`)},
}

// algorithms are the families that a text names.
func algorithms(text string) []string {
	var out []string
	for _, t := range tokens {
		if t.re.MatchString(text) {
			out = append(out, t.family)
		}
	}
	return out
}
