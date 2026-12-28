package engine

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// cryptoOf returns, for each .pem file, a certificate, a key or a private key, by its name.
type cryptoOf struct{ fakeDetector }

func (cryptoOf) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	a := &model.CryptoAsset{ID: f.Name(), Name: f.Name(), AssetType: model.AssetCertificate, Evidence: []model.Evidence{{Location: f.Location}}}
	p := &model.Partial{CryptoAssets: []*model.CryptoAsset{a}}
	switch f.Name() {
	case "public.pem":
		a.AssetType, a.Material = model.AssetMaterial, &model.Material{Type: model.MaterialPublicKey}
	case "private.pem":
		a.AssetType, a.Material = model.AssetMaterial, &model.Material{Type: model.MaterialPrivateKey}
	}
	return p, nil
}

func TestInstalledFiles(t *testing.T) {
	db := fakeCataloger{name: "packages", ext: ".db", fn: func(in plugin.Input) (*model.Partial, error) {
		p := &model.Partial{}
		c := p.AddComponent(&model.Component{Type: model.TypeLibrary, Ecosystem: "deb", Name: "python3-six", Version: "1", PURL: "pkg:deb/debian/python3-six@1", Locations: []string{in.File().Location}})
		p.Files = map[string]string{"usr/six.lib": c.ID, "ca/authority.pem": c.ID, "ca/public.pem": c.ID, "ca/private.pem": c.ID, "status.db": c.ID}
		return p, nil
	}}
	lib := fakeCataloger{name: "libs", ext: ".lib", fn: func(in plugin.Input) (*model.Partial, error) {
		p := &model.Partial{}
		p.AddComponent(&model.Component{Type: model.TypeLibrary, Ecosystem: "pypi", Name: in.File().Name(), Version: "1", PURL: "pkg:pypi/" + in.File().Name() + "@1", Locations: []string{in.File().Location}})
		return p, nil
	}}
	s := scan(t, newEngine(t, nil, db, lib, cryptoOf{}), target(t, map[string][]byte{"status.db": []byte("x"), "usr/six.lib": []byte("x"), "app/own.lib": []byte("x"),
		"ca/authority.pem": []byte("x"), "ca/public.pem": []byte("x"), "ca/private.pem": []byte("x"), "app/server.pem": []byte("x")}))
	by := map[string]*model.Component{}
	for _, c := range s.Components {
		by[c.Name] = c
	}
	owner := by["python3-six"]
	if owner == nil || by["six.lib"] == nil || by["own.lib"] == nil {
		t.Fatalf("components %v", by)
	}
	if by["six.lib"].Properties[model.PropInstalledBy] == "" || by["own.lib"].Properties[model.PropInstalledBy] != "" || owner.Properties[model.PropInstalledBy] != "" {
		t.Errorf("installed by: %v, %v, %v", by["six.lib"].Properties, by["own.lib"].Properties, owner.Properties)
	}
	contained := false
	for _, r := range s.Relationships {
		contained = contained || r.From == owner.ID && r.To == by["six.lib"].ID && r.Type == model.RelContains
	}
	if !contained {
		t.Errorf("relationships %v", s.Relationships)
	}
	got := map[string]bool{}
	for _, a := range s.CryptoAssets {
		got[a.Name] = true
	}
	// Those of the distribution are left out, but not its private keys.
	if len(got) != 2 || !got["private.pem"] || !got["server.pem"] || s.Component(RootID).Properties[PropTrusted] != "2" {
		t.Errorf("crypto %v, root %v", got, s.Component(RootID).Properties)
	}
}

func TestDescribeOption(t *testing.T) {
	s, err := newEngine(t, nil).Run(context.Background(), Options{Target: target(t, map[string][]byte{"a": []byte("x")}),
		Describe: func(s *model.Scan) { s.Component(s.Metadata.Target.Root).Type = model.TypeContainer }})
	if err != nil || s.Component(RootID).Type != model.TypeContainer {
		t.Errorf("%v %v", s, err)
	}
}
