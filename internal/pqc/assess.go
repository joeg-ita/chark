package pqc

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

// algorithm is an algorithm with what the rules look at.
type algorithm struct {
	model.Algorithm
	name    string
	uses    []string
	quantum string
}

// resistant are the families without an attack that matters, also when their size is not known.
var resistant = []string{"AES", "Argon2", "Ascon", "BLAKE2", "BLAKE3", "CMAC", "ChaCha20", "DRBG", "HKDF", "HMAC", "KMAC", "ML-DSA", "ML-KEM", "SLH-DSA", "LMS", "XMSS",
	"FN-DSA", "FrodoKEM", "HQC", "BIKE", "NTRU-Prime", "Kyber", "Dilithium", "SPHINCS+", "PBKDF2", "Poly1305", "SHA-2", "SHA-3", "Salsa20", "TLS-PRF", "bcrypt", "scrypt"}

// Quantum says what a quantum computer means for an algorithm, wherever it is used.
func Quantum(a *model.CryptoAsset) string {
	if a == nil || a.Algorithm == nil {
		return model.QuantumUnknown
	}
	return describe(a.Name, a.Algorithm).quantum
}

func describe(name string, m *model.Algorithm) *algorithm {
	a := &algorithm{Algorithm: *m, name: name}
	switch m.Primitive {
	case "signature":
		a.uses = []string{useSignature}
	case "kem", "key-agree":
		a.uses = []string{useKey}
	case "pke":
		a.uses = []string{useKey}
		if m.Family == "RSA" { // a key, whose use is not known
			a.uses = []string{useKey, useSignature}
		}
	case "block-cipher", "stream-cipher", "ae", "key-wrap":
		a.uses = []string{useCipher}
	case "hash", "xof":
		a.uses = []string{useHash}
	case "mac":
		a.uses = []string{useMAC}
	case "kdf":
		a.uses = []string{useKDF}
	default:
		a.uses = []string{useOther}
		if m.Family == "EC" || m.Family == "SM2" {
			a.uses = []string{useKey, useSignature}
		}
	}
	level := m.QuantumLevel
	switch {
	case level != nil && *level == 0 && a.public():
		a.quantum = model.QuantumVulnerable
	case level != nil && *level == 0:
		a.quantum = model.QuantumWeak
	case level != nil || slices.Contains(resistant, m.Family):
		a.quantum = model.QuantumResistant
	default:
		a.quantum = model.QuantumUnknown
	}
	return a
}

// public tells whether it is public key cryptography, the kind that a quantum computer breaks.
func (a *algorithm) public() bool {
	return slices.Contains(a.uses, useKey) || slices.Contains(a.uses, useSignature)
}

// Assess returns the readiness of a scan, at the day of the scan: the same scan and profiles
// always give the same result.
func Assess(s *model.Scan, profiles []*Profile) *model.PQC {
	return AssessAt(s, profiles, s.Metadata.StartedAt)
}

// AssessAt returns the readiness of a scan at another day: the statuses change with time, also
// if nothing else does.
func AssessAt(s *model.Scan, profiles []*Profile, day time.Time) *model.PQC {
	return AssessWith(s, profiles, day, Context{})
}

// Context is what a project declares, and the target that the scan is of.
type Context struct {
	Target     string // slug
	Statements []Statement
}

// AssessWith is AssessAt with what the project declares about its cryptography.
func AssessWith(s *model.Scan, profiles []*Profile, day time.Time, c Context) *model.PQC {
	as := &assessor{scan: s, profiles: profiles, out: &model.PQC{AsOf: day.UTC().Format(time.DateOnly)}, hybrid: map[model.Evidence]bool{}, target: c.Target}
	as.context(c.Statements, day)
	for _, p := range profiles {
		as.out.Profiles = append(as.out.Profiles, model.PQCProfile{ID: p.ID, Title: p.Title, Source: p.Source, Edition: p.Edition})
	}
	// Where a resistant key establishment is named: in "mlkem768x25519-sha256" X25519 is not alone.
	for _, a := range s.CryptoAssets {
		if a.Algorithm == nil {
			continue
		}
		if d := describe(a.Name, a.Algorithm); d.quantum == model.QuantumResistant && d.uses[0] == useKey {
			for _, e := range a.Evidence {
				if e.Context != model.EvidenceLinked && e.Context != "" {
					as.hybrid[e] = true
				}
			}
		}
	}
	for _, a := range s.CryptoAssets {
		if len(a.Evidence) > 0 { // otherwise it is only offered by a library, or part of a certificate
			x := as.asset(a)
			as.apply(a, &x)
			as.out.Assets = append(as.out.Assets, x)
		}
	}
	slices.SortStableFunc(as.out.Assets, func(a, b model.PQCAsset) int { return model.ComparePQC(a.Status, a.Deadline, b.Status, b.Deadline) })
	as.libraries()
	as.plan()
	return as.out
}

type assessor struct {
	scan     *model.Scan
	profiles []*Profile
	out      *model.PQC
	hybrid   map[model.Evidence]bool

	target     string
	statements []Statement
	declared   map[string][]declared // of each evidence, by asset
}

func (as *assessor) asset(a *model.CryptoAsset) model.PQCAsset {
	out := model.PQCAsset{Asset: a.ID, Quantum: model.QuantumUnknown,
		Linked: !slices.ContainsFunc(a.Evidence, func(e model.Evidence) bool { return e.Context != model.EvidenceLinked })}
	switch {
	case a.Algorithm != nil:
		d := describe(a.Name, a.Algorithm)
		if d.quantum == model.QuantumVulnerable && !slices.ContainsFunc(a.Evidence, func(e model.Evidence) bool { return !as.hybrid[e] }) {
			out.Quantum = model.QuantumHybrid
			out.Note = "used only in hybrid form, together with a resistant algorithm"
			return out
		}
		as.judge(&out, d)
	case a.Certificate != nil:
		for _, id := range []string{a.Certificate.PublicKey, a.Certificate.Signature} {
			as.judgeID(&out, id)
		}
		if out.Deadline != "" {
			if end := a.Certificate.NotAfter.Format(time.DateOnly); end > out.Deadline {
				out.Note = "it expires on " + end + ", after the deadline: replace it before"
			} else {
				out.Note = "it expires on " + end + ", before the deadline"
			}
		}
	case a.Material != nil:
		as.judgeID(&out, a.Material.Algorithm)
		if a.Material.Algorithm == "" {
			out.Note = "the kind of key is not known"
		}
	case a.Protocol != nil:
		as.protocol(&out, a.Protocol)
	}
	return out
}

func (as *assessor) judgeID(out *model.PQCAsset, id string) {
	if a := as.scan.Asset(id); a != nil && a.Algorithm != nil {
		as.judge(out, describe(a.Name, a.Algorithm))
	}
}

var quantumOrder = []string{model.QuantumUnknown, model.QuantumResistant, model.QuantumWeak, model.QuantumVulnerable}

// judge adds what the profiles say of an algorithm of the asset: the worst counts.
func (as *assessor) judge(out *model.PQCAsset, a *algorithm) {
	if slices.Index(quantumOrder, a.quantum) > slices.Index(quantumOrder, out.Quantum) {
		out.Quantum = a.quantum
	}
	for _, p := range as.profiles {
		v := p.verdict(a, as.out.AsOf)
		if v == nil {
			continue
		}
		i := slices.IndexFunc(out.Verdicts, func(o model.PQCVerdict) bool { return o.Profile == v.Profile })
		if i < 0 {
			out.Verdicts = append(out.Verdicts, *v)
		} else if o := out.Verdicts[i]; model.ComparePQC(v.Status, v.Deadline, o.Status, o.Deadline) < 0 {
			out.Verdicts[i] = *v
		}
	}
	for _, v := range out.Verdicts {
		if out.Status == "" || model.ComparePQC(v.Status, "", out.Status, "") < 0 {
			out.Status = v.Status
		}
		if v.Deadline != "" && (out.Deadline == "" || v.Deadline < out.Deadline) {
			out.Deadline = v.Deadline
		}
		if v.Deprecated != "" && (out.Deprecated == "" || v.Deprecated < out.Deprecated) {
			out.Deprecated = v.Deprecated
		}
	}
}

func (as *assessor) protocol(out *model.PQCAsset, p *model.Protocol) {
	if (p.Type == "tls" || p.Type == "dtls") && p.Version != "" && p.Version != "1.3" {
		ecdh, _ := kb.Find("ECDH")
		as.judge(out, describe(ecdh.Name, &ecdh.Algorithm))
		out.Note = "only TLS 1.3 has post-quantum key exchange"
		return
	}
	var classical []*algorithm
	for _, s := range p.CipherSuites {
		resists := false
		var vulnerable []*algorithm
		for _, id := range s.Algorithms {
			a := as.scan.Asset(id)
			if a == nil || a.Algorithm == nil {
				continue
			}
			if d := describe(a.Name, a.Algorithm); d.uses[0] == useKey {
				if d.quantum == model.QuantumVulnerable {
					vulnerable = append(vulnerable, d)
				} else {
					resists = true
				}
			}
		}
		if resists {
			out.Quantum = model.QuantumHybrid
			out.Note = s.Name + " is enabled; the other side can still choose a classical key exchange"
			return
		}
		classical = append(classical, vulnerable...)
	}
	for _, a := range classical {
		as.judge(out, a)
	}
	switch {
	case classical != nil:
		out.Note = "no post-quantum key exchange among those listed"
	case p.Type == "ssh":
		out.Note = "the key exchange depends on the version of the software"
	default:
		out.Note = "the key exchange depends on the groups enabled and on the version of the software"
	}
}

// libraries lists what offers public key cryptography, and what its versions add.
func (as *assessor) libraries() {
	for _, c := range as.scan.Components {
		lib := model.PQCLibrary{Component: c.ID}
		classical := false
		for _, o := range kb.Offers(c.Ecosystem, c.Group, c.Name) {
			classical = classical || slices.ContainsFunc(o.Algorithms, func(a kb.Algorithm) bool {
				return describe(a.Name, &a.Algorithm).quantum == model.QuantumVulnerable
			})
			names := resistantOnly(o.Algorithms)
			if names == nil {
				continue
			}
			if o.In(c.Ecosystem, c.Version, versions.Compare) {
				lib.Offers = append(lib.Offers, names...)
			} else {
				lib.Upgrades = append(lib.Upgrades, model.PQCUpgrade{Version: o.Since, Algorithms: names})
			}
		}
		if classical || lib.Offers != nil {
			as.out.Libraries = append(as.out.Libraries, lib)
		}
	}
}

// resistantOnly returns the names of the public key algorithms that a quantum computer does not break.
func resistantOnly(as []kb.Algorithm) (names []string) {
	for _, a := range as {
		if d := describe(a.Name, &a.Algorithm); d.quantum == model.QuantumResistant && d.public() {
			names = append(names, a.Name)
		}
	}
	return names
}

// Kinds of steps that are not uses.
const (
	kindKeys        = "keys"
	kindCertificate = "certificate"
	kindProtocol    = "protocol"
	kindPublicKey   = "public-key"
)

func kindOf(a *model.CryptoAsset) string {
	switch {
	case a.Certificate != nil:
		return kindCertificate
	case a.Material != nil:
		return kindKeys
	case a.Protocol != nil:
		return kindProtocol
	}
	d := describe(a.Name, a.Algorithm)
	if len(d.uses) > 1 {
		return kindPublicKey
	}
	if h := d.Hash; h != "" && d.quantum != model.QuantumVulnerable { // HMAC-MD5: the hash is to change
		return useHash
	}
	return d.uses[0]
}

func (as *assessor) plan() {
	users := map[string][]string{}
	for _, r := range as.scan.Relationships {
		if r.Type == model.RelUses {
			users[r.To] = append(users[r.To], r.From)
		}
	}
	steps := map[string]*model.PQCStep{}
	languages := map[string][]string{} // the ecosystems of the files, by step
	for _, x := range as.out.Assets {
		if x.Status != model.PQCDisallowed && x.Status != model.PQCDeprecated && x.Status != model.PQCTransition {
			continue
		}
		a := as.scan.Asset(x.Asset)
		kind := kindOf(a)
		for _, u := range users[x.Asset] {
			if as.scan.Component(u) == nil {
				continue // a certificate or a key, which has a step of its own
			}
			for in, evidence := range as.modules(a, u, users[x.Asset], x.Harmless) {
				key := fmt.Sprint(u, "|", in.module, "|", kind, "|", x.Linked, "|", in.harmless)
				st := steps[key]
				if st == nil {
					st = &model.PQCStep{Component: u, Module: in.module, Kind: kind, Linked: x.Linked, Harmless: in.harmless, Status: x.Status,
						Classical: slices.Contains([]string{useCipher, useHash, useMAC, useKDF, useOther}, kind)}
					steps[key] = st
				}
				st.Assets = append(st.Assets, x.Asset)
				if evidence == nil { // which use is of this component is not known
					st.ActBy = earlier(st.ActBy, x.ActBy)
				}
				for _, i := range evidence {
					e, d := a.Evidence[i], as.said(a, i)
					st.ActBy, st.Exposure = earlier(st.ActBy, actBy(a, &x, d)), worst(st.Exposure, d.exposure)
					if e.Library != "" && as.scan.Component(e.Library) != nil {
						st.Libraries = append(st.Libraries, e.Library)
					}
					if eco := srclang.Ecosystem(e.Location); eco != "" {
						languages[key] = append(languages[key], eco)
					}
				}
				if model.ComparePQC(x.Status, "", st.Status, "") < 0 {
					st.Status = x.Status
				}
				if x.Deadline != "" && (st.Deadline == "" || x.Deadline < st.Deadline) {
					st.Deadline = x.Deadline
				}
				if x.Deprecated != "" && (st.Deprecated == "" || x.Deprecated < st.Deprecated) {
					st.Deprecated = x.Deprecated
				}
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(steps)) {
		st := steps[key]
		slices.Sort(st.Libraries)
		st.Libraries = slices.Compact(st.Libraries)
		as.advise(st, languages[key])
		as.out.Plan = append(as.out.Plan, *st)
	}
	last := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(as.out.Plan, func(a, b model.PQCStep) int {
		// First what protects something and is surely used, and there what a quantum computer breaks.
		return cmp.Or(last(a.Harmless)-last(b.Harmless), last(a.Linked)-last(b.Linked), last(a.Classical)-last(b.Classical), as.urgency(a, b))
	})
}

// part is a module, with the uses that are declared harmless apart from the others.
type part struct {
	module   string
	harmless bool
}

// modules returns the evidence that a component uses an asset, by module, as indexes. Only the
// target has modules: an archive is what someone built.
func (as *assessor) modules(a *model.CryptoAsset, user string, users []string, harmless bool) map[part][]int {
	out := map[part][]int{}
	for i, e := range a.Evidence {
		if as.user(e, users) != user {
			continue
		}
		in := part{harmless: as.said(a, i).harmless}
		if user == as.scan.Metadata.Target.Root {
			in.module = srclang.Module(as.scan.Metadata.Modules, e.Location)
		}
		out[in] = append(out[in], i)
	}
	if len(out) == 0 {
		out[part{harmless: harmless}] = nil
	}
	return out
}

// sees reports whether the files of a step can use a library.
func (as *assessor) sees(st *model.PQCStep, lib *model.Component) bool {
	return st.Component != as.scan.Metadata.Target.Root || len(lib.Locations) == 0 ||
		slices.ContainsFunc(lib.Locations, func(at string) bool { return srclang.Visible(as.scan.Metadata.Modules, st.Module, at) })
}

// user returns the one, of the components that use an asset, whose file has the evidence.
func (as *assessor) user(e model.Evidence, users []string) string {
	return User(as.scan, e, users)
}

// User returns the one, of the components that use an asset, whose file has the evidence: the
// nearest archive, or the target.
func User(s *model.Scan, e model.Evidence, users []string) string {
	for loc := e.Location; loc != ""; loc = model.ParentLocation(loc) {
		for _, u := range users {
			if c := s.Component(u); c != nil && slices.Contains(c.Locations, loc) {
				return u
			}
		}
	}
	return s.Metadata.Target.Root
}

// replacement is the strongest among those that the profiles ask for.
func (as *assessor) replacement(use string) string {
	best, level := "", -1
	for _, p := range as.profiles {
		name := p.Replace[use]
		if a, ok := kb.Find(name); ok && a.QuantumLevel != nil && *a.QuantumLevel > level {
			best, level = name, *a.QuantumLevel
		}
	}
	return best
}

func (as *assessor) advise(st *model.PQCStep, languages []string) {
	kem, sig := cmp.Or(as.replacement(useKey), "ML-KEM-768"), cmp.Or(as.replacement(useSignature), "ML-DSA-65")
	cipher, hash := cmp.Or(as.replacement(useCipher), "AES-256"), cmp.Or(as.replacement(useHash), "SHA-256")
	public := true
	switch st.Kind {
	case useKey:
		st.Action = "Replace the key establishment with " + kem + ", together with a classical one (hybrid)"
	case useSignature:
		st.Action = "Replace the signatures with " + sig + "; whoever verifies them must be able to first"
	case kindPublicKey:
		st.Action = "Find what the keys are for: " + kem + " to establish keys, " + sig + " to sign"
	case kindKeys:
		st.Action = "Plan the replacement of the keys: " + kem + " to establish keys, " + sig + " to sign"
	case kindCertificate:
		st.Action = "Replace the certificates with " + sig + " when the authority and the clients support it; until then prefer short validities"
	case kindProtocol:
		public = false
		st.Action = "Enable a post-quantum key exchange"
		for _, id := range st.Assets {
			how := "TLS: version 1.3 with the group X25519MLKEM768"
			if kem == "ML-KEM-1024" {
				how = "TLS: version 1.3 with the group SecP384r1MLKEM1024"
			}
			if as.scan.Asset(id).Protocol.Type == "ssh" {
				how = "SSH: add mlkem768x25519-sha256 to KexAlgorithms"
				if kem == "ML-KEM-1024" {
					how = "SSH: add mlkem1024nistp384-sha384 to KexAlgorithms"
				}
			}
			if !slices.Contains(st.How, how) {
				st.How = append(st.How, how)
			}
		}
	case useCipher:
		public = false
		st.Action = "Replace the ciphers with " + cipher + ", in an authenticated mode such as GCM"
	default:
		public = false
		st.Action = "Replace the hash functions with " + hash
	}
	if public {
		st.How = as.enablers(st, languages)
	}
}

// platforms offer the algorithms without a library.
var platforms = map[string]string{
	"maven": "JDK 24 has ML-KEM and ML-DSA (JEP 496 and 497); JDK 27 enables X25519MLKEM768 in TLS 1.3 (JEP 527)",
	"nuget": ".NET 10 has ML-KEM, ML-DSA and SLH-DSA, with OpenSSL 3.5 on Linux or a Windows that has them",
}

// enablers says what offers the new algorithms to a component: first the libraries that its code
// calls, then the others of the same ecosystem that are in the target, and the platform. The
// target itself has no ecosystem: those of its files count.
func (as *assessor) enablers(st *model.PQCStep, languages []string) []string {
	c, kind := as.scan.Component(st.Component), st.Kind
	// useful keeps the algorithms for this kind of step.
	useful := func(names []string) string {
		var out []string
		for _, n := range names {
			a, _ := kb.Find(n)
			switch {
			case kind == useKey && a.Primitive == "signature", (kind == useSignature || kind == kindCertificate) && a.Primitive != "signature":
			default:
				out = append(out, n)
			}
		}
		return strings.Join(out, ", ")
	}
	ecosystems := []string{c.Ecosystem}
	if c.Ecosystem == "" {
		ecosystems = slices.Compact(slices.Sorted(slices.Values(languages)))
	}
	known := map[string]model.PQCLibrary{}
	for _, l := range as.out.Libraries {
		known[l.Component] = l
	}
	var called, others []string
	offers := func(l model.PQCLibrary) (out []string) {
		lib := as.scan.Component(l.Component)
		if names := useful(l.Offers); names != "" {
			out = append(out, title(lib)+" has "+names)
			st.Ready = append(st.Ready, l.Component)
		}
		for _, u := range l.Upgrades {
			if names := useful(u.Algorithms); names != "" {
				out = append(out, title(lib)+": upgrade to "+u.Version+" for "+names)
				st.Upgrades = append(st.Upgrades, model.PQCStepUpgrade{Component: l.Component, Version: u.Version})
			}
		}
		return out
	}
	for _, id := range st.Libraries {
		lib := as.scan.Component(id)
		how := offers(known[id])
		if how == nil && kb.KnownPackage(lib.Ecosystem, lib.Group, lib.Name) {
			how = []string{title(lib) + ", which the code calls: no version known to chark has a post-quantum replacement"}
		}
		called = append(called, how...)
	}
	for _, l := range as.out.Libraries {
		lib := as.scan.Component(l.Component)
		if slices.Contains(st.Libraries, l.Component) || !slices.Contains(ecosystems, lib.Ecosystem) || !as.sees(st, lib) || lib.Ecosystem == "golang" && !as.linkedWith(lib, c) {
			continue
		}
		others = append(others, offers(l)...)
	}
	slices.Sort(called)
	slices.Sort(others)
	out := slices.Compact(called)
	for _, o := range slices.Compact(others) {
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	for _, e := range ecosystems {
		if e == "golang" && c.Ecosystem == "" && !slices.ContainsFunc(as.scan.Components, func(c *model.Component) bool { return c.Ecosystem == e && c.Name == "stdlib" }) {
			for _, o := range kb.Offers(e, "", "stdlib") { // a go.mod does not list it
				if names := useful(resistantOnly(o.Algorithms)); names != "" {
					out = append(out, "Go "+cmp.Or(o.Since, "1")+" has "+names)
				}
			}
		}
		if p := platforms[e]; p != "" {
			out = append(out, p)
		}
	}
	return out
}

// linkedWith reports whether a module of Go is in the same binary, or in the same go.mod. The
// target has the modules of its go.mod.
func (as *assessor) linkedWith(lib, c *model.Component) bool {
	return slices.ContainsFunc(lib.Locations, func(l string) bool {
		return slices.Contains(c.Locations, l) || c.Ecosystem == "" && strings.HasSuffix("/"+l, "/go.mod")
	})
}

func title(lib *model.Component) string {
	name := strings.TrimSpace(lib.Name + " " + lib.Version)
	if lib.Ecosystem == "golang" && lib.Name == "stdlib" {
		name = "Go " + lib.Version
	}
	return name
}
