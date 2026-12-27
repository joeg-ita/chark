package cyclonedx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/testutil"
	compare "github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func report(t *testing.T, s *model.Scan, version, format string) ([]byte, error) {
	t.Helper()
	p, err := Factory(map[string]any{"spec_version": version}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = p.(plugin.Reporter).Write(context.Background(), s, format, &buf)
	return buf.Bytes(), err
}

const schema16 = "http://cyclonedx.org/schema/bom-1.6.schema.json"

type bom struct {
	Components []struct {
		Ref        string `json:"bom-ref"`
		Type       string
		Name       string
		Crypto     map[string]any `json:"cryptoProperties"`
		Evidence   struct{ Occurrences []map[string]any }
		Properties []struct{ Name, Value string }
	}
	Dependencies []struct {
		Ref                 string
		DependsOn, Provides []string
	}
	Vulnerabilities []any
}

func parse(t *testing.T, doc []byte) (bom, map[string]int) {
	t.Helper()
	var b bom
	if err := json.Unmarshal(doc, &b); err != nil {
		t.Fatal(err)
	}
	index := map[string]int{}
	for i, c := range b.Components {
		index[c.Ref] = i
	}
	return b, index
}

func TestCryptoValidatesAgainstSchema17(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.PQC = &model.PQC{Assets: []model.PQCAsset{{Asset: "k-gcm", Quantum: "resistant", Verdicts: []model.PQCVerdict{{Profile: "p", Status: "transition", Deadline: "2030-12-31"}}}}}
	for _, format := range []string{FormatJSON, FormatCBOMJSON} {
		doc, err := report(t, s, "1.7", format)
		if err != nil {
			t.Fatal(err)
		}
		testutil.ValidateJSON(t, "testdata/schema", schema17, doc)
		b, at := parse(t, doc)
		get := func(id, group, field string) string {
			g, _ := b.Components[at[id]].Crypto[group].(map[string]any)
			return fmt.Sprint(g[field])
		}
		for _, c := range [][4]string{
			{"k-gcm", "algorithmProperties", "algorithmFamily", "AES"}, {"k-gcm", "algorithmProperties", "mode", "gcm"},
			{"k-gcm", "algorithmProperties", "cryptoFunctions", "[encrypt decrypt]"}, {"k-gcm", "algorithmProperties", "nistQuantumSecurityLevel", "5"},
			{"k-ec", "algorithmProperties", "ellipticCurve", "nist/P-256"}, {"k-ec", "algorithmProperties", "nistQuantumSecurityLevel", "0"},
			{"k-kw", "algorithmProperties", "mode", "other"}, {"k-kw", "algorithmProperties", "padding", "other"}, {"k-kw", "algorithmProperties", "algorithmFamily", "<nil>"},
			{"k-cert", "certificateProperties", "notValidAfter", "2026-01-01T00:00:00Z"}, {"k-cert", "certificateProperties", "serialNumber", "0a"},
			{"k-key", "relatedCryptoMaterialProperties", "size", "256"}, {"k-key", "relatedCryptoMaterialProperties", "type", "private-key"},
			{"k-tls", "protocolProperties", "version", "1.3"},
		} {
			if got := get(c[0], c[1], c[2]); got != c[3] {
				t.Errorf("%s: %s %s = %s, want %s", format, c[0], c[2], got, c[3])
			}
		}
		for _, c := range b.Components { // the schema accepts the properties on any type
			if crypto := strings.HasPrefix(c.Ref, "k-"); crypto != (c.Type == "cryptographic-asset") || crypto != (c.Crypto != nil) {
				t.Errorf("%s: %s has type %s", format, c.Ref, c.Type)
			}
		}
		if p := fmt.Sprint(b.Components[at["k-gcm"]].Properties); p != "[{chark:pqc:quantum resistant} {chark:pqc:p:status transition} {chark:pqc:p:disallowed-after 2030-12-31}]" {
			t.Errorf("%s: properties %s", format, p)
		}
		o := b.Components[at["k-gcm"]].Evidence.Occurrences
		if len(o) != 1 || o[0]["symbol"] != "com.acme.A.run" || o[0]["line"] != 7.0 || o[0]["additionalContext"] != "Cipher AES/GCM/NoPadding" {
			t.Errorf("%s: occurrences %v", format, o)
		}
		deps := map[string]string{}
		for _, d := range b.Dependencies {
			deps[d.Ref] = strings.Join(d.DependsOn, " ") + "|" + strings.Join(d.Provides, " ")
		}
		if deps["c-lib"] != "|k-md5" || deps["k-cert"] != "k-ec k-sig|" || !strings.Contains(deps["c-war"], "k-tls") {
			t.Errorf("%s: dependencies %v", format, deps)
		}
		_, mystery := at["c-nopurl"]
		if cbom := format == FormatCBOMJSON; mystery == cbom || (len(b.Vulnerabilities) > 0) == cbom {
			t.Errorf("%s: mystery %v, %d vulnerabilities", format, mystery, len(b.Vulnerabilities))
		}
	}
}

func TestCryptoInOlderVersions(t *testing.T) {
	s := testutil.AddCrypto(testutil.SampleScan())
	doc, err := report(t, s, "1.6", FormatCBOMJSON)
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata/schema", schema16, doc)
	if doc, err := report(t, testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan())), "1.6", FormatJSON); err != nil {
		t.Error(err)
	} else {
		testutil.ValidateJSON(t, "testdata/schema", schema16, doc)
	}
	for _, want := range []string{`"curve": "P-256"`, `"signatureAlgorithmRef": "k-sig"`, `"algorithmRef": "k-ec"`, `"specVersion": "1.6"`} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("1.6: no %s", want)
		}
	}
	if doc, err = report(t, s, "1.5", FormatJSON); err != nil || strings.Contains(string(doc), "k-") || !strings.Contains(string(doc), "c-lib") {
		t.Errorf("1.5: %v\n%s", err, doc)
	}
	if _, err = report(t, s, "1.5", FormatCBOMXML); err == nil {
		t.Error("CBOM written with 1.5")
	}
	if doc, err = report(t, s, "1.7", FormatCBOMXML); err != nil || !strings.Contains(string(doc), "<cryptoProperties>") {
		t.Errorf("XML: %v", err)
	}
	if len(s.CryptoAssets) != 9 || s.Asset("k-ec").Algorithm.Curve != "nist/P-256" {
		t.Error("the scan was changed by a report")
	}
}

// Whatever the knowledge base says must be written in a valid document.
func TestKnowledgeBaseIsValid(t *testing.T) {
	s := testutil.SampleScan()
	p := &model.Partial{}
	add := func(as ...kb.Algorithm) {
		for _, a := range as {
			p.AddAsset(a.Asset())
		}
	}
	for _, l := range [][2]string{{"org.bouncycastle", "bcprov-jdk18on"}, {"org.conscrypt", "conscrypt-openjdk"}, {"com.google.crypto.tink", "tink"}} {
		add(kb.Library("maven", l[0], l[1], "99", compare.Compare)...)
	}
	for _, n := range []string{"cryptography", "pycryptodome"} {
		add(kb.Library("pypi", "", n, "99", compare.Compare)...)
	}
	for _, n := range []string{"AES/ECB/PKCS5Padding", "AES/CTS/NoPadding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "AESWrap", "DESede/CBC/ISO10126Padding", "PBEWithMD5AndDES", "Blowfish/CFB8/NoPadding"} {
		add(kb.Java("Cipher", n)...)
	}
	for _, n := range []string{"SHA256withECDSA", "MD5withRSA", "RSASSA-PSS", "ML-DSA", "Ed448"} {
		add(kb.Java("Signature", n)...)
	}
	for _, n := range []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "aes128-gcm@openssh.com", "ssh-ed25519", "hmac-sha2-256-etm@openssh.com", "umac-64@openssh.com"} {
		as, _ := kb.SSH(n)
		add(as...)
	}
	ec, _ := kb.Find("EC")
	for _, c := range []string{"secp256k1", "brainpoolP256r1", "P-521", "secp192r1", "sect283r1"} {
		add(ec.WithCurve(c))
	}
	s.Merge(p)
	if len(s.CryptoAssets) < 60 {
		t.Errorf("only %d assets", len(s.CryptoAssets))
	}
	dtls, _ := kb.TLS("DTLSv1.2")
	p = &model.Partial{}
	p.AddAsset(dtls)
	s.Merge(p)
	for version, schema := range map[string]string{"1.6": schema16, "1.7": schema17} {
		doc, err := report(t, s, version, FormatJSON)
		if err != nil {
			t.Fatal(err)
		}
		testutil.ValidateJSON(t, "testdata/schema", schema, doc)
	}
}

// families must be the list of the schema.
func TestFamilies(t *testing.T) {
	var schema struct {
		Definitions struct {
			Family struct{ Enum []string } `json:"algorithmFamiliesEnum"`
		}
	}
	if err := json.Unmarshal(testdata(t, "testdata/schema/cryptography-defs.schema.json"), &schema); err != nil {
		t.Fatal(err)
	}
	want := schema.Definitions.Family.Enum
	if len(want) == 0 {
		t.Fatal("no families in the schema")
	}
	for _, f := range families {
		if !slices.Contains(want, f) {
			t.Errorf("%s is not in the schema", f)
		}
	}
	for _, f := range want {
		if !slices.Contains(families, f) {
			t.Errorf("%s of the schema is missing", f)
		}
	}
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
