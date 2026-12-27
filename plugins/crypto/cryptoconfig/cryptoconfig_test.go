package cryptoconfig

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// detect returns the assets as "name@lines", the protocols with their suites.
func detect(t *testing.T, name, content string) (string, *model.Partial) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := p.(plugin.CryptoDetector)
	in := plugintest.NewInput(name, []byte(content), nil)
	if !d.Match(in.File()) {
		t.Fatalf("%s not matched", name)
	}
	part, err := d.Detect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	s := model.New()
	s.Merge(part)
	s.Normalize()
	var out []string
	for _, a := range s.CryptoAssets {
		x := a.Name
		if a.Protocol != nil {
			for _, c := range a.Protocol.CipherSuites {
				x += "+" + c.Name
			}
		}
		out = append(out, x)
	}
	slices.Sort(out)
	return strings.Join(out, " "), part
}

func TestFormats(t *testing.T) {
	for name, c := range map[string]struct{ file, in, want string }{
		"nginx": {"nginx.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3; # not TLSv1\n  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:!RC4:HIGH';\n  ssl_ecdh_curve X25519:secp384r1;\n  #ssl_protocols SSLv3;\n}",
			"AES-128-GCM ECDH ECDH-P-384 RSA-PKCS1-1.5 SHA-256 TLS 1.2+ECDHE-RSA-AES128-GCM-SHA256 TLS 1.3 X25519"},
		"apache":  {"ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 +TLSv1.2\n", "TLS 1.2"},
		"openssl": {"openssl.cnf", "[req]\ndefault_md = sha256\ndefault_bits = 2048 # x\nMinProtocol = TLSv1.2\ndefault_md = default\ndefault_bits = x\n", "RSA-2048 SHA-256 TLS 1.2"},
		"sshd": {"sshd_config", "# Ciphers aes256-cbc\nCiphers aes256-gcm@openssh.com,unknown\nMACs -hmac-md5\n",
			"AES-256-GCM SSH 2.0+aes256-gcm@openssh.com"},
		"spring": {"application.properties", "server.ssl.enabled-protocols=TLSv1.3\nserver.ssl.ciphers=TLS_AES_256_GCM_SHA384\nspring.kafka.protocol=TLSv1\n",
			"AES-256-GCM HKDF-SHA-384 TLS 1.3+TLS_AES_256_GCM_SHA384"},
		"yaml": {"application.yml", "server:\n  ssl:\n    enabled-protocols: [TLSv1.2, TLSv1.1]\n    ciphers: >\n      TLS_RSA_WITH_AES_128_CBC_SHA\n---\ntls:\n  minVersion: VersionTLS12\n--- {{ broken",
			"AES-128-CBC HMAC-SHA-1 RSA-PKCS1-1.5 TLS 1.1+TLS_RSA_WITH_AES_128_CBC_SHA TLS 1.2+TLS_RSA_WITH_AES_128_CBC_SHA"},
		"tomcat":                  {"server.xml", "<Connector>\n<SSLHostConfig protocols=\"TLSv1.2+TLSv1.3\"\n ciphers=\"TLS_AES_128_GCM_SHA256\">", "AES-128-GCM HKDF-SHA-256 TLS 1.2 TLS 1.3+TLS_AES_128_GCM_SHA256"},
		"suite without a version": {"haproxy.cfg", "ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256\n", "AES-128-GCM HKDF-SHA-256 TLS+TLS_AES_128_GCM_SHA256"},
		"nothing":                 {"a.conf", "protocol TLSv1\nname value\n\nx", ""},
	} {
		if got, _ := detect(t, c.file, c.in); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

func TestEvidence(t *testing.T) {
	_, p := detect(t, "etc/ssh/sshd_config", "Port 22\nCiphers aes128-ctr,aes256-ctr\nMACs hmac-sha2-256\n")
	for _, a := range p.CryptoAssets {
		e := a.Evidence[0]
		if e.Location != "etc/ssh/sshd_config" || e.FoundBy != Name || e.Line < 2 || e.Symbol == "" {
			t.Errorf("%s: %+v", a.Name, e)
		}
		if a.Protocol != nil && (len(a.Evidence) != 2 || len(a.Protocol.CipherSuites) != 3) {
			t.Errorf("protocol: %+v", a)
		}
	}
}

func TestMatchAndConfig(t *testing.T) {
	for _, name := range []string{"a.txt", "pom.xml", "x.json"} {
		if (detector{}).Match(plugintest.NewInput(name, []byte("x"), nil).File()) {
			t.Errorf("%s matches", name)
		}
	}
	if (detector{}).Match(plugintest.NewInput("a.conf", nil, nil).File()) {
		t.Error("an empty file matches")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
	// Nested without an end: no overflow of the stack.
	detect(t, "a.yaml", strings.Repeat("- ", 5000)+"x")
}
