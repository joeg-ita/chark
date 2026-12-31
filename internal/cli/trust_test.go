package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/api"
)

// trustFiles writes an authority, a service with a certificate of it, and a client that trusts
// it. The service has a copy of the key of the authority, which it should not.
func trustFiles(t *testing.T) {
	t.Helper()
	key := func() (*ecdsa.PrivateKey, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	caKey, caPEM := key()
	leafKey, leafPEM := key()
	end := time.Date(2040, 5, 6, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Acme Root"}, IsCA: true, BasicConstraintsValid: true, NotAfter: end}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "shop.acme.example"}, NotAfter: end}
	cert := func(c *x509.Certificate, k *ecdsa.PrivateKey) string {
		der, err := x509.CreateCertificate(rand.Reader, c, ca, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	caCert := cert(ca, caKey)
	for name, text := range map[string]string{"authority/ca.key": caPEM, "authority/ca.crt": caCert, "service/tls.key": leafPEM, "service/tls.crt": cert(leaf, leafKey), "service/ca.key": caPEM, "client/ca.crt": caCert} {
		dir, _, _ := strings.Cut(name, "/")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, name, text)
	}
}

func TestTrust(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "acme")
	ok(t, "", "project", "create", "empty")
	refused(t, "no such project", "trust", "acmee")
	if code, _, errs := run(t, "trust"); code != ExitOK || !strings.Contains(errs, "nothing to show in the last results of 0 targets") {
		t.Errorf("%d %s", code, errs)
	}
	trustFiles(t)
	for _, d := range []string{"authority", "service", "client"} {
		ok(t, "", "-p", "acme", "scan", d)
	}
	trust := func(args ...string) (m api.TrustMap) {
		t.Helper()
		if err := json.Unmarshal([]byte(ok(t, "", append([]string{"--json", "trust"}, args...)...)), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for deadline := time.Now().Add(10 * time.Second); trust().Coverage.NotIndexed > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not indexed")
		}
	}
	m := trust()
	if len(m.Groups) != 1 || !m.EveryProject || m.ScanAgain != 0 || len(m.Groups[0].Links) != 1 || !m.Groups[0].Links[0].Verified {
		t.Fatalf("%+v", m)
	}
	root := m.Groups[0].Keys[0].Fingerprint
	out := ok(t, "", "trust")
	for _, want := range []string{"GROUP 1: the same private key is in more targets", "Acme Root " + root[:8], "EC-P-256", "vulnerable", "2040-05-06", "acme/authority, acme/service", "accept", "retire"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if len(trust("empty").Groups) != 0 || len(trust("acme").Groups) != 1 || len(trust("--fingerprint", root).Groups) != 1 || len(trust("--fingerprint", strings.Repeat("0", 64)).Groups) != 0 {
		t.Error("the filters do not work")
	}
	refused(t, "SHA-256", "trust", "--fingerprint", "ab")
}

func TestShowTrust(t *testing.T) {
	var out, errs bytes.Buffer
	c := &CLI{Stdout: &out, Stderr: &errs}
	place := func(target string) api.SearchPlace { return api.SearchPlace{Project: "p", Target: target} }
	m := api.TrustMap{Hidden: 2, More: 3, UnknownKeys: 4, ScanAgain: 5, Unchecked: 6, Groups: []api.TrustGroup{{
		Keys:  []api.TrustKey{{Fingerprint: "aaaaaaaaaa", Name: "ca", Quantum: "vulnerable", Holders: []api.TrustHolder{{SearchPlace: place("x"), Development: true}}}, {Fingerprint: "bb", Name: "evil\x1b[2J"}},
		Links: []api.TrustLink{{Issuer: "aaaaaaaaaa", Subject: "bb"}, {Issuer: "aaaaaaaaaa", Subject: "bb"}},
		Order: []api.TrustStep{{Action: "replace", Keys: []string{"aaaaaaaaaa"}, Missing: []string{"aaaaaaaaaa"}}}}, {}}}
	if err := c.showTrust(m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"p/x (dev)", "ca aaaaaaaa (by name)  ", "not known for ca aaaaaaaa", "GROUP 2"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") || strings.Count(errs.String(), "note:") != 6 {
		t.Errorf("%s%s", out.String(), errs.String())
	}
}
