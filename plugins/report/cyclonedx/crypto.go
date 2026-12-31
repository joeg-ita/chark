package cyclonedx

import (
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/joeg-ita/chark/pkg/model"
)

// families are the values of algorithmFamily in CycloneDX 1.7: any other would make the
// document invalid, so it goes in a property.
var families = strings.Fields(`3DES 3GPP-XOR A5/1 A5/2 AES ARIA Ascon BLAKE2 BLAKE3 BLS Blowfish CAMELLIA CAST5 CAST6 CMAC CMEA
	ChaCha ChaCha20 DES DSA ECDH ECDSA ECIES EdDSA ElGamal FFDH Fortuna GOST HC HKDF HMAC IDEA IKE-PRF KMAC LMS MD2 MD4 MD5 MILENAGE
	ML-DSA ML-KEM MQV PBES1 PBES2 PBKDF1 PBKDF2 PBMAC1 Poly1305 RABBIT RC2 RC4 RC5 RC6 RIPEMD RSAES-OAEP RSAES-PKCS1 RSASSA-PKCS1
	RSASSA-PSS SEED SHA-1 SHA-2 SHA-3 SLH-DSA SNOW3G SP800-108 Salsa20 Serpent SipHash Skipjack TUAK Twofish Whirlpool X3DH XMSS Yarrow
	ZUC bcrypt`)

// functions that an algorithm implements, by primitive.
var functions = map[string][]cdx.CryptoFunction{
	"hash":          {cdx.CryptoFunctionDigest},
	"xof":           {cdx.CryptoFunctionDigest},
	"mac":           {cdx.CryptoFunctionTag},
	"kdf":           {cdx.CryptoFunctionKeyderive},
	"signature":     {cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
	"block-cipher":  {cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
	"stream-cipher": {cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
	"ae":            {cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
	"pke":           {cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
	"kem":           {cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
	"drbg":          {cdx.CryptoFunctionGenerate},
}

func withoutCrypto(s *model.Scan) *model.Scan {
	out := &model.Scan{Schema: s.Schema, Metadata: s.Metadata, Components: s.Components, Vulnerabilities: s.Vulnerabilities}
	for _, r := range s.Relationships {
		if r.Type == model.RelContains || r.Type == model.RelDependsOn {
			out.Relationships = append(out.Relationships, r)
		}
	}
	return out
}

// onlyCrypto keeps the assets, the components linked to them and the target.
func onlyCrypto(s *model.Scan) *model.Scan {
	out := &model.Scan{Schema: s.Schema, Metadata: s.Metadata, CryptoAssets: s.CryptoAssets, PQC: s.PQC}
	out.Metadata.VulnDB = nil
	keep := map[string]bool{s.Metadata.Target.Root: true}
	for _, r := range s.Relationships {
		if r.Type == model.RelUses || r.Type == model.RelProvides {
			keep[r.From], keep[r.To] = true, true
		}
	}
	for _, c := range s.Components {
		if keep[c.ID] {
			out.Components = append(out.Components, c)
		}
	}
	for _, r := range s.Relationships {
		if keep[r.From] && keep[r.To] {
			out.Relationships = append(out.Relationships, r)
		}
	}
	return out
}

func asset(a *model.CryptoAsset, q *model.PQCAsset) cdx.Component {
	out := cdx.Component{BOMRef: a.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: a.Name,
		CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetType(a.AssetType), OID: a.OID}}
	var props []cdx.Property
	prop := func(name, value string) {
		if value != "" {
			props = append(props, cdx.Property{Name: name, Value: value})
		}
	}
	switch {
	case a.Algorithm != nil:
		out.CryptoProperties.AlgorithmProperties = algorithm(a.Algorithm)
		if !slices.Contains(families, a.Algorithm.Family) {
			prop("chark:crypto:family", a.Algorithm.Family)
		}
		prop("chark:crypto:hash", a.Algorithm.Hash)
	case a.Certificate != nil:
		out.CryptoProperties.CertificateProperties = certificate(a.Certificate)
	case a.Material != nil:
		m := a.Material
		p := &cdx.RelatedCryptoMaterialProperties{Type: cdx.RelatedCryptoMaterialType(m.Type), Format: m.Format}
		if m.Size > 0 {
			p.Size = &m.Size
		}
		if m.Fingerprint != "" {
			p.Fingerprint = &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: m.Fingerprint}
		}
		p.RelatedCryptographicAssets = related("algorithm", m.Algorithm)
		if m.Encrypted {
			prop("chark:crypto:encrypted", "true")
		}
		out.CryptoProperties.RelatedCryptoMaterialProperties = p
	case a.Protocol != nil:
		p := &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolType(a.Protocol.Type), Version: a.Protocol.Version}
		var suites []cdx.CipherSuite
		for _, s := range a.Protocol.CipherSuites {
			c := cdx.CipherSuite{Name: s.Name}
			var refs []cdx.BOMReference
			for _, id := range s.Algorithms {
				refs = append(refs, cdx.BOMReference(id))
			}
			if refs != nil {
				c.Algorithms = &refs
			}
			suites = append(suites, c)
		}
		if suites != nil {
			p.CipherSuites = &suites
		}
		out.CryptoProperties.ProtocolProperties = p
	}
	for _, k := range sortedKeys(a.Properties) {
		prop(k, a.Properties[k])
	}
	if q != nil { // CycloneDX has no place for it
		prop("chark:pqc:quantum", q.Quantum)
		prop("chark:pqc:act-by", q.ActBy)
		if q.Harmless {
			prop("chark:pqc:declared-harmless", "true")
		}
		for _, v := range q.Verdicts {
			prop("chark:pqc:"+v.Profile+":status", v.Status)
			prop("chark:pqc:"+v.Profile+":deprecated-after", v.Deprecated)
			prop("chark:pqc:"+v.Profile+":disallowed-after", v.Deadline)
		}
	}
	if props != nil {
		out.Properties = &props
	}
	var occ []cdx.EvidenceOccurrence
	for _, e := range a.Evidence {
		o := cdx.EvidenceOccurrence{Location: e.Location, Symbol: e.Symbol, AdditionalContext: e.Context}
		if e.Line > 0 {
			o.Line = &e.Line
		}
		occ = append(occ, o)
	}
	if occ != nil {
		out.Evidence = &cdx.Evidence{Occurrences: &occ}
	}
	return out
}

func algorithm(a *model.Algorithm) *cdx.CryptoAlgorithmProperties {
	out := &cdx.CryptoAlgorithmProperties{
		Primitive: cdx.CryptoPrimitive(a.Primitive), ParameterSetIdentifier: a.Parameter, EllipticCurve: a.Curve,
		ClassicalSecurityLevel: a.ClassicalLevel, NistQuantumSecurityLevel: a.QuantumLevel,
	}
	if slices.Contains(families, a.Family) {
		out.AlgorithmFamily = a.Family
	}
	switch m := cdx.CryptoAlgorithmMode(strings.ToLower(a.Mode)); m {
	case "":
	case cdx.CryptoAlgorithmModeCBC, cdx.CryptoAlgorithmModeECB, cdx.CryptoAlgorithmModeCCM, cdx.CryptoAlgorithmModeGCM, cdx.CryptoAlgorithmModeCFB, cdx.CryptoAlgorithmModeOFB, cdx.CryptoAlgorithmModeCTR:
		out.Mode = m
	default:
		out.Mode = cdx.CryptoAlgorithmModeOther
	}
	switch p := cdx.CryptoPadding(strings.ToLower(a.Padding)); p {
	case "":
	case cdx.CryptoPaddingPKCS5, cdx.CryptoPaddingPKCS7, cdx.CryptoPaddingOAEP, cdx.CryptoPaddingRaw:
		out.Padding = p
	default:
		out.Padding = cdx.CryptoPaddingOther
	}
	if f := functions[a.Primitive]; f != nil {
		f = slices.Clone(f)
		out.CryptoFunctions = &f
	}
	return out
}

func certificate(c *model.Certificate) *cdx.CertificateProperties {
	out := &cdx.CertificateProperties{
		SerialNumber: c.Serial, SubjectName: c.Subject, IssuerName: c.Issuer, CertificateFormat: "X.509",
		NotValidBefore: c.NotBefore.Format(time.RFC3339), NotValidAfter: c.NotAfter.Format(time.RFC3339),
		Fingerprint: &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: c.SHA256},
	}
	var assets []cdx.RelatedCryptographicAsset
	for _, r := range []*[]cdx.RelatedCryptographicAsset{related("signatureAlgorithm", c.Signature), related("publicKeyAlgorithm", c.PublicKey)} {
		if r != nil {
			assets = append(assets, *r...)
		}
	}
	if assets != nil {
		out.RelatedCryptographicAssets = &assets
	}
	return out
}

func related(typ, id string) *[]cdx.RelatedCryptographicAsset {
	if id == "" {
		return nil
	}
	return &[]cdx.RelatedCryptographicAsset{{Type: typ, Ref: id}}
}

// downgrade makes a CycloneDX 1.6 document: what is written differently since 1.7 goes in the
// fields of before, what is new goes away.
func downgrade(bom *cdx.BOM) {
	bom.SpecVersion = cdx.SpecVersion1_6
	bom.JSONSchema = strings.Replace(bom.JSONSchema, "1.7", "1.6", 1)
	bom.XMLNS = strings.Replace(bom.XMLNS, "1.7", "1.6", 1)
	for i := range *bom.Components {
		c := (*bom.Components)[i].CryptoProperties
		if c == nil {
			continue
		}
		if a := c.AlgorithmProperties; a != nil {
			a.Curve = a.EllipticCurve[strings.IndexByte(a.EllipticCurve, '/')+1:]
			a.AlgorithmFamily, a.EllipticCurve = "", ""
			if a.Primitive == "key-wrap" {
				a.Primitive = cdx.CryptoPrimitiveOther
			}
		}
		if p := c.CertificateProperties; p != nil {
			if p.RelatedCryptographicAssets != nil {
				for _, r := range *p.RelatedCryptographicAssets {
					if r.Type == "signatureAlgorithm" {
						p.SignatureAlgorithmRef = cdx.BOMReference(r.Ref)
					} // subjectPublicKeyRef is a key, not its algorithm
				}
			}
			p.RelatedCryptographicAssets, p.Fingerprint, p.SerialNumber = nil, nil, ""
		}
		if p := c.RelatedCryptoMaterialProperties; p != nil {
			if p.RelatedCryptographicAssets != nil {
				p.AlgorithmRef = cdx.BOMReference((*p.RelatedCryptographicAssets)[0].Ref)
			}
			p.RelatedCryptographicAssets, p.Fingerprint = nil, nil
		}
		if p := c.ProtocolProperties; p != nil && p.Type == "dtls" {
			p.Type = cdx.CryptoProtocolTypeOther
		}
	}
}
