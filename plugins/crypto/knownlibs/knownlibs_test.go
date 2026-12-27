package knownlibs

import (
	"context"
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
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
