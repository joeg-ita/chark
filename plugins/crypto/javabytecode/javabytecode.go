// Package javabytecode finds the cryptography that compiled Java code uses: the names given to
// the Java API (Cipher.getInstance("AES/GCM/NoPadding")), the sizes and curves of the keys it
// generates, the versions of TLS it enables, what it takes from the libraries for cryptography.
package javabytecode

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "java-crypto"

const maxSize = 16 << 20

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
	// A copy for another version of Java, in a multi-release jar, is matched too: it can differ.
	return f.Ext() == ".class" && f.HasMagic([]byte{0xca, 0xfe, 0xba, 0xbe}) && !kb.JavaLibrary(strings.TrimPrefix(f.Path, "/")) && path.Base(f.Path) != "module-info.class"
}

// hints are the names that a class using cryptography must have among its constants.
var hints = [][]byte{[]byte("javax/crypto/"), []byte("java/security/"), []byte("javax/net/ssl/"), []byte("bouncycastle/"), []byte(tink)}

func (detector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(hints, func(h []byte) bool { return bytes.Contains(b, h) }) && !kb.HasJavaAPI(b) {
		return nil, nil
	}
	c, err := parseClass(b)
	if err != nil {
		return nil, err
	}
	if kb.JavaLibrary(c.name) {
		return nil, nil
	}
	i := run(c)
	p := report(i, in.File().Location)
	if i.work > maxWork {
		return p, errors.New("too complex: only a part of the class was analyzed")
	}
	return p, nil
}

func report(in *interpreter, location string) *model.Partial {
	p := &model.Partial{}
	evidence := func(o *object, context string) model.Evidence {
		return model.Evidence{Location: location, Symbol: strings.ReplaceAll(in.class.name, "/", ".") + "." + o.method.name, Line: o.line, Context: context, API: strings.ReplaceAll(o.api, "/", "."), FoundBy: Name}
	}
	for _, key := range slices.Sorted(maps.Keys(in.objects)) {
		o := in.objects[key]
		if o.service == "" {
			continue // a specification: it is in the object that uses it
		}
		partial := false
		for _, part := range o.parts {
			for _, a := range kb.JavaPart(o.service, part) {
				p.AddAsset(a.Asset(evidence(o, o.service+" "+part+"…")))
				partial = true
			}
		}
		if len(o.names) == 0 {
			if !partial && !o.quiet && o.service != suitesService && !(o.byParam && o.method.private && in.called[o.method.name+o.method.desc]) {
				p.AddAsset(kb.Unresolved(o.service, evidence(o, "")))
			}
			continue
		}
		for _, name := range o.names {
			ev := evidence(o, o.service+" "+name)
			switch {
			case o.as != "" && o.as != kb.APITLS:
				for _, a := range kb.Names(o.as, name) {
					p.AddAsset(a.Asset(ev))
				}
			case o.service == tlsService || o.as == kb.APITLS:
				if a, ok := kb.TLS(name); ok {
					a.Evidence = []model.Evidence{ev}
					p.AddAsset(a)
				}
			case o.service == suitesService:
				as, _ := kb.Suite(name)
				for _, a := range as {
					p.AddAsset(a.Asset(evidence(o, "cipher suite "+name)))
				}
			default:
				for _, a := range kb.Java(o.service, name) {
					for _, x := range variants(a, o) {
						p.AddAsset(x.Asset(ev))
					}
				}
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(in.uses)) {
		o := in.uses[key]
		for _, a := range o.algs {
			p.AddAsset(a.Asset(evidence(o, strings.ReplaceAll(o.names[0], "/", "."))))
		}
		if a, ok := kb.JavaClass(o.names[0]); ok {
			p.AddAsset(a.Asset(evidence(o, strings.ReplaceAll(o.names[0], "/", "."))))
		}
	}
	return p
}

// variants applies the sizes and the curves set on a generator of keys.
func variants(a kb.Algorithm, o *object) []kb.Algorithm {
	var out []kb.Algorithm
	for _, c := range o.curves {
		if b := a.WithCurve(c); b.Name != a.Name {
			out = append(out, b)
		}
	}
	for _, n := range o.sizes {
		if b := a.WithSize(n); b.Name != a.Name {
			out = append(out, b)
		}
	}
	if out == nil {
		return []kb.Algorithm{a}
	}
	return out
}
