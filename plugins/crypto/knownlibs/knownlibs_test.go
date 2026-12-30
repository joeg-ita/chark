package knownlibs

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestAnalyze(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	s := model.New()
	s.Components = []*model.Component{
		{ID: "old", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70"},
		{ID: "new", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.79"},
		{ID: "py", Ecosystem: "pypi", Name: "cryptography", Version: "42.0.0"},
		{ID: "other", Ecosystem: "maven", Group: "junit", Name: "junit", Version: "4.13"},
	}
	if err := p.(plugin.Analyzer).Analyze(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	provides := map[string]bool{}
	for _, r := range s.Relationships {
		if r.Type != model.RelProvides {
			t.Errorf("relationship %+v", r)
		}
		provides[r.From+" "+s.Asset(r.To).Name] = true
	}
	for name, want := range map[string]bool{"old AES": true, "new AES": true, "new ML-KEM-768": true, "old ML-KEM-768": false, "py RSA-PSS": true, "other AES": false} {
		if provides[name] != want {
			t.Errorf("%s: %v, want %v", name, provides[name], want)
		}
	}
	for _, a := range s.CryptoAssets {
		if len(a.Evidence) > 0 {
			t.Errorf("%s: evidence without a use", a.Name)
		}
	}
	if len(s.Metadata.Warnings) > 0 {
		t.Errorf("warnings: %+v", s.Metadata.Warnings)
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

// What suggests cryptography and is not known is said, once for each package.
func TestUnknown(t *testing.T) {
	s := model.New()
	for i, c := range []model.Component{
		{Ecosystem: "npm", Name: "my-crypto", Version: "1"}, {Ecosystem: "npm", Name: "my-crypto", Version: "2"},
		{Ecosystem: "maven", Group: "org.example", Name: "jwt-tools"}, {Ecosystem: "golang", Name: "github.com/example/chacha"},
		// Known, with and without algorithms of their own.
		{Ecosystem: "npm", Name: "jsonwebtoken"}, {Ecosystem: "npm", Name: "express-jwt"}, {Ecosystem: "golang", Name: "github.com/golang-jwt/jwt/v5"},
		// Not about cryptography.
		{Ecosystem: "npm", Name: "description"}, {Ecosystem: "npm", Name: "shallow-equal"}, {Ecosystem: "npm", Name: "desktop"}, {Ecosystem: "npm", Name: "md5000"},
		{Ecosystem: "github", Name: "example/setup-openssl"}, {Name: "crypto.jar"},
	} {
		c.ID = fmt.Sprint(i)
		s.Components = append(s.Components, &c)
	}
	if err := (analyzer{}).Analyze(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if w := s.Metadata.Warnings; len(w) != 1 || w[0].Plugin != Name || !strings.HasSuffix(w[0].Message, ": golang github.com/example/chacha, maven org.example/jwt-tools, npm my-crypto") {
		t.Errorf("warnings: %+v", w)
	}
	var many []string
	for i := range maxNames + 3 {
		many = append(many, fmt.Sprintf("n%d", i))
	}
	if msg := unknownMessage(many); !strings.HasSuffix(msg, ", n19 and 3 more") {
		t.Error(msg)
	}
}
