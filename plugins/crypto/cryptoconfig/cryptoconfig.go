// Package cryptoconfig reads the versions of TLS, the cipher suites, the curves and the
// algorithms of SSH that configuration files enable: OpenSSH, OpenSSL, nginx, Apache, HAProxy,
// Tomcat, and the properties and YAML files of applications. What a file disables, and what it
// chooses with words such as HIGH, is not reported.
package cryptoconfig

import (
	"bytes"
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "crypto-config"

const maxSize = 2 << 20

// Factory creates the detector.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return detector{}, nil
}

type detector struct{}

func (detector) Name() string  { return Name }
func (detector) Offline() bool { return true }

func (detector) Match(f plugin.FileInfo) bool {
	if f.Size == 0 || f.Size > maxSize {
		return false
	}
	switch f.Name() {
	case "sshd_config", "ssh_config", "server.xml":
		return true
	}
	switch f.Ext() {
	case ".conf", ".cnf", ".cfg", ".properties", ".yml", ".yaml":
		return true
	}
	return false
}

func (detector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := &settings{location: in.File().Location}
	switch in.File().Ext() {
	case ".yml", ".yaml":
		f.yaml(b)
	case ".xml":
		f.xml(b)
	case ".properties":
		f.lines(b, property)
	default:
		f.lines(b, func(key string) kind { return directives[strings.ToLower(key)] })
	}
	return f.report(), nil
}

// kind of a setting.
type kind int

const (
	none kind = iota
	protocols
	suites
	groups
	sshNames
	digest
	bits
)

// directives of the servers, in lower case.
var directives = map[string]kind{
	// OpenSSH
	"ciphers": sshNames, "macs": sshNames, "kexalgorithms": sshNames, "hostkeyalgorithms": sshNames, "pubkeyacceptedalgorithms": sshNames,
	"pubkeyacceptedkeytypes": sshNames, "casignaturealgorithms": sshNames,
	// nginx
	"ssl_protocols": protocols, "ssl_ciphers": suites, "ssl_ecdh_curve": groups, "proxy_ssl_protocols": protocols, "proxy_ssl_ciphers": suites,
	// Apache
	"sslprotocol": protocols, "sslciphersuite": suites, "sslproxyprotocol": protocols, "sslproxyciphersuite": suites,
	// HAProxy
	"ssl-default-bind-ciphers": suites, "ssl-default-bind-ciphersuites": suites, "ssl-default-server-ciphers": suites, "ssl-default-server-ciphersuites": suites,
	"ssl-default-bind-curves": groups,
	// OpenSSL
	"minprotocol": protocols, "cipherstring": suites, "ciphersuites": suites, "groups": groups, "curves": groups, "default_md": digest, "default_bits": bits,
}

// property recognizes a key of an application: server.ssl.enabled-protocols, ssl.cipher.suites,
// spring.ssl.bundle.jks.x.options.ciphers, tls.minVersion.
func property(key string) kind {
	k := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(key))
	if !strings.Contains(k, "ssl") && !strings.Contains(k, "tls") {
		return none
	}
	for _, s := range []struct {
		suffix string
		kind   kind
	}{
		{"protocol", protocols}, {"protocols", protocols}, {"minversion", protocols}, {"maxversion", protocols}, {"tlsversion", protocols},
		{"ciphers", suites}, {"ciphersuites", suites}, {"ciphersuite", suites}, {"curvepreferences", groups}, {"namedgroups", groups},
	} {
		if strings.HasSuffix(k, s.suffix) {
			return s.kind
		}
	}
	return none
}

type setting struct {
	kind   kind
	key    string
	values []string
	line   int
}

type settings struct {
	location string
	list     []setting
}

// split separates the values of a list. Tomcat joins the protocols with "+".
func split(k kind, s string) []string {
	separators := " \t\r\n,:;\"'[]{}"
	if k == protocols {
		separators += "+"
	}
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(separators, r) })
}

func (f *settings) add(k kind, key, value string, line int) {
	if k == none {
		return
	}
	s := setting{kind: k, key: key, line: line}
	for _, v := range split(k, value) {
		if v[0] == '!' || v[0] == '-' || v[0] == '\\' { // disabled, or the end of a line that goes on
			continue
		}
		if v = strings.TrimLeft(v, "+^"); v != "" {
			s.values = append(s.values, v)
		}
	}
	if len(s.values) > 0 {
		f.list = append(f.list, s)
	}
}

var directiveRE = regexp.MustCompile(`^\s*([\w.\-\[\]/]+)(?:\s*[=:]\s*|\s+)(.+?)\s*;?\s*$`)

// lines reads the formats with a key and a value on each line.
func (f *settings) lines(b []byte, classify func(key string) kind) {
	for i, line := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(line); t == "" || t[0] == '#' || t[0] == '!' || t[0] == ';' {
			continue
		}
		line, _, _ = strings.Cut(line, " #")
		m := directiveRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k := classify(m[1])
		if k == sshNames && strings.HasPrefix(m[2], "-") {
			continue // the whole list is removed from the default one
		}
		f.add(k, m[1], m[2], i+1)
	}
}

func (f *settings) yaml(b []byte) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			return // the end, or a template that is not YAML: what was read before stays
		}
		f.node(&n, "", 0)
	}
}

func (f *settings) node(n *yaml.Node, key string, depth int) {
	if depth > 100 {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			f.node(c, key, depth+1)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			f.node(n.Content[i+1], strings.TrimPrefix(key+"."+n.Content[i].Value, "."), depth+1)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			f.node(c, key, depth+1)
		}
	case yaml.ScalarNode:
		f.add(property(key), key, n.Value, n.Line)
	}
}

var attributeRE = regexp.MustCompile(`\b(sslEnabledProtocols|sslProtocol|protocols|ciphers|cipherSuites)\s*=\s*"([^"]*)"`)

// xml reads the attributes of the connectors of Tomcat.
func (f *settings) xml(b []byte) {
	for i, line := range strings.Split(string(b), "\n") {
		for _, m := range attributeRE.FindAllStringSubmatch(line, -1) {
			k := protocols
			if strings.HasPrefix(m[1], "cipher") {
				k = suites
			}
			f.add(k, m[1], m[2], i+1)
		}
	}
}

func (f *settings) report() *model.Partial {
	p := &model.Partial{}
	evidence := func(s setting, value string) model.Evidence {
		return model.Evidence{Location: f.location, Symbol: s.key, Line: s.line, Context: value, FoundBy: Name}
	}
	algorithms := func(as []kb.Algorithm, ev model.Evidence) (ids []string) {
		for _, a := range as {
			ids = append(ids, p.AddAsset(a.Asset(ev)).ID)
		}
		return ids
	}
	var versions []*model.CryptoAsset // enabled in this file
	for _, s := range f.list {
		if s.kind != protocols {
			continue
		}
		for _, v := range s.values {
			// VersionTLS12 is the name in Go and Kubernetes.
			if a, ok := kb.TLS(strings.TrimPrefix(v, "Version")); ok {
				a.Evidence = []model.Evidence{evidence(s, v)}
				versions = append(versions, p.AddAsset(a))
			}
		}
	}
	// attach adds a suite to the versions that can have it, or to TLS without a version.
	attach := func(s setting, name string, ids []string) {
		suite := model.CipherSuite{Name: name, Algorithms: ids}
		only13 := strings.HasPrefix(name, "TLS_") && !strings.Contains(name, "_WITH_")
		found := false
		for _, v := range versions {
			if (v.Protocol.Version == "1.3") == only13 {
				v.Protocol.CipherSuites = append(v.Protocol.CipherSuites, suite)
				found = true
			}
		}
		if !found {
			a, _ := kb.TLS("TLS")
			a.Protocol.CipherSuites = []model.CipherSuite{suite}
			a.Evidence = []model.Evidence{evidence(s, name)}
			p.AddAsset(a)
		}
	}
	var ssh *model.CryptoAsset
	for _, s := range f.list {
		for _, v := range s.values {
			ev := evidence(s, v)
			switch s.kind {
			case sshNames:
				as, ok := kb.SSH(v)
				if !ok {
					continue
				}
				if ssh == nil {
					ssh = p.AddAsset(kb.SSHProtocol())
				}
				ssh.Evidence = append(ssh.Evidence, evidence(s, ""))
				ssh.Protocol.CipherSuites = append(ssh.Protocol.CipherSuites, model.CipherSuite{Name: v, Algorithms: algorithms(as, ev)})
			case suites:
				if as, ok := kb.Suite(v); ok {
					attach(s, v, algorithms(as, ev))
				}
			case groups:
				if as, ok := kb.Group(v); ok {
					algorithms(as, ev)
				}
			case digest:
				if a, ok := kb.Find(v); ok && a.Primitive == "hash" {
					algorithms([]kb.Algorithm{a}, ev)
				}
			case bits:
				if n, err := strconv.Atoi(v); err == nil && n >= 512 {
					a, _ := kb.Find("RSA")
					algorithms([]kb.Algorithm{a.WithSize(n)}, ev)
				}
			}
		}
	}
	if ssh != nil {
		ssh.Evidence = slices.CompactFunc(ssh.Evidence, func(a, b model.Evidence) bool { return a.Line == b.Line })
	}
	return p
}
