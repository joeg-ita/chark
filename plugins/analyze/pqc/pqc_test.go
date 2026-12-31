package pqc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestAnalyze(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "acme.yaml")
	if err := os.WriteFile(custom, []byte("id: acme\ntitle: Acme\nrules: [{match: {vulnerable: true}, phases: [{after: 2028-06-30, status: disallowed}]}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Factory(map[string]any{"profile_files": []any{custom}}, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	a := p.(*Analyzer)
	s := testutil.AddCrypto(testutil.SampleScan())
	if err := a.Analyze(context.Background(), s); err != nil || len(s.PQC.Profiles) != 2 || s.PQC.Asset("k-cert").Deadline != "2035-12-31" {
		t.Errorf("%v, %+v", err, s.PQC)
	}
	if err := a.Assess(s, []string{"acme", "cnsa2", "acme"}, s.Metadata.StartedAt, pqc.Context{}); err != nil || len(s.PQC.Profiles) != 2 || s.PQC.Asset("k-cert").Deadline != "2028-06-30" {
		t.Errorf("%v, %+v", err, s.PQC)
	}
	if err := a.Assess(s, []string{"x"}, s.Metadata.StartedAt, pqc.Context{}); err == nil || !strings.Contains(err.Error(), "acme, bsi-tr-02102, cnsa2") {
		t.Errorf("unknown profile: %v", err)
	}
	if len(a.Requires()) == 0 || len(a.Provides()) == 0 {
		t.Error("order of the analysis not declared")
	}
}

func TestConfig(t *testing.T) {
	for _, cfg := range []map[string]any{{"x": 1}, {"profiles": []any{"x"}}, {"profiles": []any{}}, {"profile_files": []any{"/missing"}}} {
		if _, err := Factory(cfg, nil); err == nil {
			t.Errorf("%v accepted", cfg)
		}
	}
}

func TestWrite(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := p.(*Analyzer)
	s := testutil.AddCrypto(testutil.SampleScan())
	var b strings.Builder
	if err := a.Write(context.Background(), s, Format, &b); err == nil {
		t.Error("report without an assessment")
	}
	s.CryptoAssets[0].Evidence[0].Context = model.EvidenceLinked // AES-256-GCM
	s.Components = append(s.Components, &model.Component{ID: "bc", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70"},
		&model.Component{ID: "bc2", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70"})
	s.Asset("k-cert").Name = "evil\x1b[31m\nname"
	if err := a.Assess(s, []string{"nist-ir8547", "cnsa2"}, s.Metadata.StartedAt, pqc.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Write(context.Background(), s, a.Formats()[0], &b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"on 2026-12-01", "cnsa2: NSA CNSA 2.0", "2 quantum-vulnerable", "only linked in binaries; first deadline 2031-12-31, deprecated after 2026-12-31", "MIGRATION PLAN",
		"certificate: Replace the certificates with ML-DSA-87", "TO REPLACE REGARDLESS", "ML-DSA-87", "upgrade to 1.79", "deprecated after 2030-12-31, ends 2035-12-31", "linked only"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Count(out, "\nbcprov-jdk18on ") != 1 {
		t.Errorf("output:\n%s", out)
	}
	if got := list([]string{"a", "b", "c"}, 2); got != "a, b and 1 more" {
		t.Error(got)
	}
	if When(model.PQCDeprecated, "2030-12-31", "2035-12-31") != "deprecated, allowed until 2035-12-31" || When(model.PQCDisallowed, "", "2020-12-31") != "disallowed" || When(model.PQCTransition, "", "2030-12-31") != "allowed until 2030-12-31" {
		t.Error("When")
	}
}

// Copies of a component are a line, and the same work is explained once.
func TestWriteContext(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := p.(*Analyzer)
	s := testutil.AddCrypto(testutil.SampleScan())
	say := func(asset, purpose, lifetime, exposure, expires string) pqc.Statement {
		return pqc.Statement{Document: "main", CryptoStatement: api.CryptoStatement{Asset: asset, Paths: []string{"app.ear!/**"}, Purpose: purpose, Lifetime: lifetime, Exposure: exposure, Reason: "evil\x1b", Expires: expires}}
	}
	c := pqc.Context{Statements: []pqc.Statement{say("example.org", "unused", "", "", "9999-12-31"), say("EC-P-256 private key", "", "30y", "internet", "9999-12-31"), say("TLS 1.3", "checksum", "", "", "9999-12-31"),
		say("x", "", "1m", "", "9999-12-31"), say("*", "unused", "", "", "2020-01-01")}}
	if err := a.Assess(s, nil, s.Metadata.StartedAt, c); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := a.Write(context.Background(), s, Format, &b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"DECLARED TO PROTECT NOTHING", "late: what it protects today must stay secret beyond the deadline; exposed: internet", "DECLARED BY THE PROJECT", "secret for 30y, internet", "applied to 1 use",
		"matches nothing", "only a hash function", "expired", "1 of these declared to protect nothing", "1 protect data that must stay secret beyond the deadline"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("the reason controls the terminal")
	}
	if got := Urgency(model.PQCStep{ActBy: "2030-01-01"}, "2026-01-01"); got != "change it by 2030-01-01, by the lifetime of the data" {
		t.Error(got)
	}
}

func TestGroups(t *testing.T) {
	s := &model.Scan{Components: []*model.Component{{ID: "a", Name: "x"}, {ID: "b", Name: "x"}, {ID: "c", Name: "y"}}, CryptoAssets: []*model.CryptoAsset{{ID: "k", Name: "RSA"}, {ID: "l", Name: "RSA"}}}
	s.PQC = &model.PQC{Plan: []model.PQCStep{{Component: "a", Kind: "signature", Action: "A", Assets: []string{"k", "l"}}, {Component: "b", Kind: "signature", Action: "A", Assets: []string{"k"}},
		{Component: "c", Kind: "signature", Action: "A", Assets: []string{"k"}}, {Component: "c", Kind: "signature", Action: "A", How: []string{"h"}, Assets: []string{"k"}}}}
	g := Groups(s)
	if len(g) != 2 || len(g[0].Components) != 2 || g[0].Components[0].Count != 2 || len(g[0].Components[0].Assets) != 1 {
		t.Errorf("%+v", g)
	}
}
