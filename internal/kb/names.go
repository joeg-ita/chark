package kb

import (
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
)

// Services of the Java crypto API: the classes whose getInstance takes the name of an
// algorithm.
var javaPrimitive = map[string]string{
	"Cipher": "unknown", "MessageDigest": "hash", "Mac": "mac", "Signature": "signature", "KeyPairGenerator": "other",
	"KeyFactory": "other", "KeyGenerator": "other", "SecretKeyFactory": "kdf", "KeyAgreement": "key-agree", "KEM": "kem", "KDF": "kdf", "SecureRandom": "drbg",
}

// JavaService tells whether a class is one of the services understood by Java.
func JavaService(name string) bool { _, ok := javaPrimitive[name]; return ok }

var (
	signatureRE = regexp.MustCompile(`(?i)^([\w/-]+?)with(PLAIN-|C)?(RSA|ECDSA|DSA|ECNR|SM2)(andMGF1|/PSS|/ISO9796-2|inP1363Format)?$`)
	pbeRE       = regexp.MustCompile(`(?i)^PBEWith(Hmac)?(\w+?(?:-\d+)?)And(.+?)$`)
	bitAES      = regexp.MustCompile(`(?i)^(\d{3})bitAES-CBC-(BC|OPENSSL)$`)
	plainName   = regexp.MustCompile(`^[\w./+ -]{1,60}$`)
	oidRE       = regexp.MustCompile(`^(OID\.)?[012](\.\d+){3,}$`)
)

// Java returns the algorithms of a name given to getInstance of a service, such as the
// transformation of a Cipher. If the name is not known, the result is an algorithm with that
// name about which nothing else is known, or nothing if it cannot be a name.
func Java(service, name string) []Algorithm {
	name = strings.TrimSpace(name)
	if oidRE.MatchString(name) {
		if a, ok := OID(strings.TrimPrefix(name, "OID.")); ok {
			return []Algorithm{a}
		}
	}
	var out []Algorithm
	switch service {
	case "KeyTemplates":
		return Tink(name)
	case "Cipher":
		out = javaCipher(name)
	case "Signature":
		out = javaSignature(name)
	case "Mac", "KeyGenerator", "SecretKeyFactory":
		out = javaSecret(name)
	case "KeyAgreement":
		n, _, _ := strings.Cut(strings.ToLower(name), "with")
		switch n {
		case "ecdh", "ecdhc", "eccdh", "xdh":
			out = findAll([]string{"ECDH"})
		default:
			out = findAll([]string{n})
		}
	case "KeyPairGenerator", "KeyFactory":
		switch strings.ToUpper(name) {
		case "XDH":
			out = findAll([]string{"ECDH"})
		case "EDDSA":
			out = []Algorithm{publicKey("EdDSA", "EdDSA", "signature")}
		default:
			out = findAll([]string{name})
		}
	case "SecureRandom":
		if a, ok := Find(name); ok {
			return []Algorithm{a}
		}
		return nil // that of the system: NativePRNG, Windows-PRNG, PKCS11
	default:
		out = findAll([]string{name})
	}
	if out == nil && plainName.MatchString(name) {
		out = []Algorithm{{Name: name, Algorithm: model.Algorithm{Primitive: javaPrimitive[service]}}}
	}
	return out
}

// javaNames are the names of the Java API that cannot be anything else, by service.
var javaNames = []struct {
	service string
	re      *regexp.Regexp
}{
	{"Cipher", regexp.MustCompile(`(?i)^(?:AES(?:_\d+)?|DES|DESede|TripleDES|Blowfish|Twofish|RC2|ARIA|Camellia|SM4|SEED|RSA)/\w+/\w[\w-]*Padding$`)},
	{"Mac", regexp.MustCompile(`^(?:Hmac|HMAC|hmac)(?:MD5|SHA)(?:-?\d+)?(?:[-/]\d+)?$`)},
	{"Signature", regexp.MustCompile(`(?i)^(?:MD5|SHA-?\d+(?:[-/]\d+)?)with(?:RSA|DSA|ECDSA|PLAIN-ECDSA)(?:andMGF1|/PSS|inP1363Format)?$`)},
	{"SecretKeyFactory", regexp.MustCompile(`^(?:PBKDF2WithHmac\w[\w-]*|PBEWith\w[\w-]*And\w[\w-]*)$`)},
}

// JavaName returns the algorithms of a text that is a name of the Java API by itself, also
// where no call to the API is near: "AES/GCM/NoPadding", "SHA256withRSA".
func JavaName(name string) []Algorithm {
	if as := SASL(name); as != nil {
		return as
	}
	for _, n := range javaNames {
		if n.re.MatchString(name) {
			return JavaKnown(n.service, name)
		}
	}
	return nil
}

// saslRE are the mechanisms of SASL that are made of one hash.
var saslRE = regexp.MustCompile(`^(?:(DIGEST|CRAM)-MD5|SCRAM-(SHA-(?:1|224|256|384|512))(?:-PLUS)?)$`)

// SASL returns the algorithms of a mechanism of SASL: RFC 2831, RFC 2195 and RFC 5802, where the
// key is made with PBKDF2.
func SASL(name string) []Algorithm {
	switch m := saslRE.FindStringSubmatch(name); {
	case m == nil:
		return nil
	case m[1] == "DIGEST":
		return findAll([]string{"MD5"})
	case m[1] == "CRAM":
		return findAll([]string{"HMAC-MD5"})
	default:
		return findAll([]string{"HMAC-" + m[2], "PBKDF2-HMAC-" + m[2]})
	}
}

// JavaKnown is Java without the names that are not in the catalog.
func JavaKnown(service, name string) []Algorithm {
	as := Java(service, name)
	if slices.ContainsFunc(as, func(a Algorithm) bool { return a.Family == "" }) {
		return nil
	}
	return as
}

func javaCipher(name string) []Algorithm {
	if out := javaPBE(name); out != nil {
		return out
	}
	part := append(strings.Split(name, "/"), "", "")
	alg, mode, pad := part[0], part[1], part[2]
	switch strings.ToUpper(alg) {
	case "RSA":
		switch p := strings.ToUpper(pad); {
		case p == "NOPADDING":
			a := publicKey("RSA", "RSA", "pke")
			a.Padding = "raw"
			a.Name = "RSA-raw"
			return []Algorithm{a}
		case strings.HasPrefix(p, "OAEP"):
			a := publicKey("RSA-OAEP", "RSAES-OAEP", "pke")
			a.Padding = "OAEP"
			if h, ok := strings.CutPrefix(p, "OAEPWITH"); ok {
				if h, _, ok = strings.Cut(h, "AND"); ok {
					a = a.withHash(h)
				}
			}
			return []Algorithm{a}
		}
		return findAll([]string{"RSAES-PKCS1"}) // also the default without a padding
	case "AESWRAP":
		return findAll([]string{"AES-KW"})
	case "AESWRAPPAD":
		return findAll([]string{"AES-KWP"})
	}
	a, ok := Find(alg)
	if !ok {
		return nil
	}
	c, isBlock := ciphers[norm(a.Family)]
	if !isBlock || a.Mode != "" {
		return []Algorithm{a}
	}
	if mode == "" { // the default of the providers, which few expect
		mode, pad = "ECB", "PKCS5Padding"
	}
	full := a.Name + "-" + mode
	if p, ok := padding(pad); ok && p != "" {
		full += "-" + p
	}
	if b, ok := Find(full); ok {
		return []Algorithm{b}
	}
	a.Mode = strings.ToUpper(mode)
	a.Name = a.Name + "-" + a.Mode
	if a.Family == "" {
		a.Family = c.Family
	}
	return []Algorithm{a}
}

// javaPBE reads the names of password based encryption: PBEWithMD5AndDES.
func javaPBE(name string) []Algorithm {
	m := pbeRE.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	h, ok := Find(m[2])
	if !ok {
		return nil
	}
	enc := m[3]
	scheme := "PBES1"
	if b := bitAES.FindStringSubmatch(enc); b != nil {
		enc = "AES-" + b[1] + "-CBC"
	} else if m[1] != "" {
		scheme = "PBES2"
		enc += "-CBC"
	} else if u := strings.ToUpper(enc); strings.Contains(u, "RC2") {
		enc = "RC2-CBC"
	} else if strings.Contains(u, "RC4") {
		enc = "RC4"
	} else if strings.Contains(u, "TRIPLEDES") || strings.Contains(u, "KEYTRIPLEDES") || strings.Contains(u, "DESEDE") {
		enc = "3DES-CBC"
	} else {
		enc += "-CBC"
	}
	return append(findAll([]string{scheme, enc}), h)
}

func javaSignature(name string) []Algorithm {
	switch strings.ToUpper(name) {
	case "EDDSA":
		return []Algorithm{publicKey("EdDSA", "EdDSA", "signature")}
	case "DSS":
		return findAll([]string{"DSA-SHA-1"})
	}
	m := signatureRE.FindStringSubmatch(name)
	if m == nil {
		return findAll([]string{name})
	}
	base := strings.ToUpper(m[3])
	if base == "RSA" {
		base = "RSASSA-PKCS1"
		if m[4] != "" && !strings.EqualFold(m[4], "/ISO9796-2") {
			base = "RSASSA-PSS"
		}
	}
	a, ok := Find(base)
	if !ok {
		return nil
	}
	if !strings.EqualFold(m[1], "NONE") {
		a = a.withHash(m[1])
	}
	return []Algorithm{a}
}

func javaSecret(name string) []Algorithm {
	if out := javaPBE(name); out != nil {
		return out
	}
	u := strings.ToUpper(name)
	for _, k := range []struct{ prefix, name string }{{"PBKDF2WITHHMAC", "PBKDF2"}, {"HMACPBE", "HMAC"}, {"HMAC-", "HMAC"}, {"HMAC/", "HMAC"}, {"HMAC", "HMAC"}} {
		if rest, ok := strings.CutPrefix(u, k.prefix); ok && rest != "" {
			rest, _, _ = strings.Cut(rest, "AND") // ...And8BIT
			if h, ok := Find(rest); ok && h.Primitive == "hash" {
				return []Algorithm{keyed(k.name, h)}
			}
			return nil
		}
	}
	return findAll([]string{name})
}

var tlsVersions = map[string]string{
	"sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "ssl30": "SSL 3.0", "ssl3": "SSL 3.0", "tlsv1": "1.0", "tlsv10": "1.0", "tls10": "1.0", "tls1": "1.0",
	"tlsv11": "1.1", "tls11": "1.1", "tlsv12": "1.2", "tls12": "1.2", "tlsv13": "1.3", "tls13": "1.3",
	"tls": "", "ssl": "", "dtlsv10": "1.0", "dtlsv12": "1.2", "dtlsv13": "1.3", "dtls": "",
}

// TLS returns the asset of a version of TLS from its name in Java, OpenSSL and web servers:
// "TLSv1.2", "SSLv3", or "TLS" for whatever version.
func TLS(name string) (*model.CryptoAsset, bool) {
	n := norm(name)
	v, ok := tlsVersions[n]
	if !ok {
		return nil, false
	}
	typ := "tls"
	if strings.HasPrefix(n, "d") {
		typ = "dtls"
	}
	return protocol(typ, v), true
}

// SSHProtocol returns the asset of SSH 2, the only version still in use.
func SSHProtocol() *model.CryptoAsset { return protocol("ssh", "2.0") }

func protocol(typ, version string) *model.CryptoAsset {
	name := strings.TrimSpace(strings.ToUpper(typ) + " " + version)
	if strings.HasPrefix(version, "SSL") {
		name = version
	}
	return &model.CryptoAsset{ID: model.AssetID(model.AssetProtocol, typ, version), AssetType: model.AssetProtocol, Name: name,
		Protocol: &model.Protocol{Type: typ, Version: version}}
}

var (
	suiteCipher = regexp.MustCompile(`(AES_?(128|256)_(GCM|CCM)(_8)?|AES_?(128|256)_CBC|AES_?(128|256)|CHACHA20_POLY1305|(3DES_EDE|DES_CBC3|DES)(_CBC)?|RC4(_128|_40)?|RC2_CBC_40|CAMELLIA_?(128|256)(_(GCM|CBC))?|ARIA_?(128|256)_(GCM|CBC)|SEED(_CBC)?|IDEA_CBC|SM4_(GCM|CCM)|NULL)(_|$)`)
	suiteHash   = map[string]string{"SHA": "SHA-1", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "MD5": "MD5", "SM3": "SM3"}
)

// suiteSets are the words of OpenSSL that say one algorithm, in what a list puts together.
var suiteSets = map[string][]string{
	"EECDH": {"ECDH"}, "ECDHE": {"ECDH"}, "kEECDH": {"ECDH"}, "kECDHE": {"ECDH"}, "EDH": {"DH"}, "DHE": {"DH"}, "kEDH": {"DH"}, "kDHE": {"DH"},
	"aECDSA": {"ECDSA"}, "ECDSA": {"ECDSA"}, "aRSA": {"RSASSA-PKCS1"}, "AESGCM": {"AES-GCM"}, "CHACHA20": {"ChaCha20-Poly1305"}, "3DES": {"3DES-CBC"}, "RC4": {"RC4"},
}

// Suites returns the algorithms of a list of cipher suites, in the way of OpenSSL. The sets,
// such as HIGH, are not expanded, and what the list removes is not there.
func Suites(list string) []Algorithm {
	var out []Algorithm
	seen := map[string]bool{}
	for _, name := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(":, ;", r) }) {
		algs, _ := Suite(name)
		if strings.Contains(name, "+") { // EECDH+AESGCM
			for _, part := range strings.Split(strings.TrimLeft(name, "+"), "+") {
				algs = append(algs, findAll(suiteSets[part])...)
			}
		}
		for _, a := range algs {
			if !seen[a.Name] && !strings.ContainsAny(name[:1], "!-+@") {
				seen[a.Name] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// Suite returns the algorithms of a cipher suite, with the name of IANA or of OpenSSL:
// "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256".
func Suite(name string) ([]Algorithm, bool) {
	s := strings.ReplaceAll(strings.ToUpper(name), "-", "_")
	iana := strings.HasPrefix(s, "TLS_") || strings.HasPrefix(s, "SSL_")
	if iana {
		s = s[4:]
	}
	loc := suiteCipher.FindStringIndex(s)
	if loc == nil {
		return nil, false
	}
	kx, enc, mac := strings.TrimSuffix(strings.TrimSuffix(s[:loc[0]], "_"), "_WITH"), strings.Trim(s[loc[0]:loc[1]], "_"), s[loc[1]:]
	hash, ok := suiteHash[mac]
	if !ok && mac != "" { // CCM has none in its name
		return nil, false
	}
	var names []string
	for _, k := range strings.Split(kx, "_") {
		switch k {
		case "ECDHE", "ECDH":
			names = append(names, "ECDH")
		case "DHE", "DH", "EDH", "ADH":
			names = append(names, "DH")
		case "AECDH":
			names = append(names, "ECDH")
		case "RSA", "RSA1024":
			if len(names) > 0 { // the key exchange came before: RSA signs
				names = append(names, "RSASSA-PKCS1")
			} else {
				names = append(names, "RSAES-PKCS1")
			}
		case "ECDSA":
			names = append(names, "ECDSA")
		case "DSS":
			names = append(names, "DSA")
		case "", "PSK", "ANON", "EXPORT", "EXP", "SRP", "SHA", "KRB5", "WITH":
		default:
			return nil, false
		}
	}
	tls13 := kx == "" && iana
	if kx == "" && !iana {
		names = append(names, "RSAES-PKCS1") // AES128-SHA
	}
	aead := strings.Contains(enc, "GCM") || strings.Contains(enc, "CCM") || strings.Contains(enc, "POLY1305")
	switch {
	case enc == "NULL":
	case strings.HasPrefix(enc, "RC4"):
		names = append(names, "RC4")
	case strings.HasPrefix(enc, "RC2"):
		names = append(names, "RC2-CBC")
	case strings.HasPrefix(enc, "3DES"), strings.HasPrefix(enc, "DES_CBC3"):
		names = append(names, "3DES-CBC")
	case aead:
		names = append(names, strings.TrimSuffix(enc, "_8"))
	default:
		names = append(names, strings.TrimSuffix(enc, "_CBC")+"_CBC")
	}
	if hash != "" {
		if !aead {
			hash = "HMAC-" + hash
		} else if tls13 {
			hash = "HKDF-" + hash
		}
		names = append(names, hash)
	}
	return findAll(names), true
}
