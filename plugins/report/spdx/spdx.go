// Package spdx writes the scan as an SPDX 2.3 JSON document.
package spdx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/license"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "spdx"

// FormatJSON is the format handled.
const FormatJSON = "spdx-json"

// Factory creates the reporter.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return reporter{}, nil
}

type reporter struct{}

func (reporter) Name() string      { return Name }
func (reporter) Offline() bool     { return true }
func (reporter) Formats() []string { return []string{FormatJSON} }

type document struct {
	SPDXVersion       string         `json:"spdxVersion"`
	DataLicense       string         `json:"dataLicense"`
	SPDXID            string         `json:"SPDXID"`
	Name              string         `json:"name"`
	DocumentNamespace string         `json:"documentNamespace"`
	CreationInfo      creationInfo   `json:"creationInfo"`
	DocumentDescribes []string       `json:"documentDescribes"`
	Packages          []pkg          `json:"packages"`
	Relationships     []relationship `json:"relationships"`
}

type creationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type pkg struct {
	Name                  string        `json:"name"`
	SPDXID                string        `json:"SPDXID"`
	VersionInfo           string        `json:"versionInfo,omitempty"`
	Supplier              string        `json:"supplier,omitempty"`
	DownloadLocation      string        `json:"downloadLocation"`
	FilesAnalyzed         bool          `json:"filesAnalyzed"`
	LicenseConcluded      string        `json:"licenseConcluded"`
	LicenseDeclared       string        `json:"licenseDeclared"`
	CopyrightText         string        `json:"copyrightText"`
	Checksums             []checksum    `json:"checksums,omitempty"`
	ExternalRefs          []externalRef `json:"externalRefs,omitempty"`
	PrimaryPackagePurpose string        `json:"primaryPackagePurpose,omitempty"`
	SourceInfo            string        `json:"sourceInfo,omitempty"`
	Comment               string        `json:"comment,omitempty"`
}

type checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type externalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type relationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

var idRe = regexp.MustCompile(`[^A-Za-z0-9.-]`)

func spdxID(id string) string { return "SPDXRef-" + idRe.ReplaceAllString(id, "-") }

func (reporter) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	name := s.Metadata.Target.Name
	if name == "" {
		name = "chark-scan"
	}
	doc := document{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              name,
		DocumentNamespace: "https://spdx.org/spdxdocs/chark/" + idRe.ReplaceAllString(name, "-") + "-" + randomHex(),
		CreationInfo: creationInfo{
			Created:  s.Metadata.Date().UTC().Format(time.RFC3339),
			Creators: []string{"Tool: " + s.Metadata.Tool.Name + "-" + s.Metadata.Tool.Version},
		},
		DocumentDescribes: []string{spdxID(s.Metadata.Target.Root)},
		Packages:          []pkg{},
		Relationships:     []relationship{},
	}
	for _, c := range s.Components {
		doc.Packages = append(doc.Packages, convert(c))
	}
	doc.Relationships = append(doc.Relationships, relationship{"SPDXRef-DOCUMENT", "DESCRIBES", spdxID(s.Metadata.Target.Root)})
	for _, r := range s.Relationships {
		typ := ""
		switch r.Type {
		case model.RelContains:
			typ = "CONTAINS"
		case model.RelDependsOn:
			typ = "DEPENDS_ON"
		default:
			continue
		}
		doc.Relationships = append(doc.Relationships, relationship{spdxID(r.From), typ, spdxID(r.To)})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func convert(c *model.Component) pkg {
	p := pkg{
		Name:             c.Name,
		SPDXID:           spdxID(c.ID),
		VersionInfo:      c.Version,
		DownloadLocation: "NOASSERTION",
		LicenseConcluded: "NOASSERTION",
		LicenseDeclared:  declared(c.Licenses),
		CopyrightText:    "NOASSERTION",
		SourceInfo:       "found by chark plugin " + c.FoundBy + " at " + strings.Join(c.Locations, ", "),
	}
	if c.Group != "" {
		p.Name = c.Group + ":" + c.Name
	}
	for _, alg := range []string{"SHA-1", "SHA-256", "SHA-384", "SHA-512"} {
		if v, ok := c.Hashes[alg]; ok {
			p.Checksums = append(p.Checksums, checksum{strings.ReplaceAll(alg, "-", ""), v})
		}
	}
	if c.PURL != "" {
		p.ExternalRefs = append(p.ExternalRefs, externalRef{"PACKAGE-MANAGER", "purl", c.PURL})
	}
	for _, cpe := range c.CPEs {
		p.ExternalRefs = append(p.ExternalRefs, externalRef{"SECURITY", "cpe23Type", cpe})
	}
	switch c.Type {
	case model.TypeApplication:
		p.PrimaryPackagePurpose = "APPLICATION"
	case model.TypeFramework:
		p.PrimaryPackagePurpose = "FRAMEWORK"
	case model.TypeFile:
		p.PrimaryPackagePurpose = "FILE"
	case model.TypeOS:
		p.PrimaryPackagePurpose = "OPERATING-SYSTEM"
	case model.TypeContainer:
		p.PrimaryPackagePurpose = "CONTAINER"
	default:
		p.PrimaryPackagePurpose = "LIBRARY"
	}
	return p
}

// declared returns an SPDX expression only from known identifiers: a free-text name would
// make the document invalid.
func declared(licenses []string) string {
	var ids []string
	for _, l := range licenses {
		id, ok := license.SPDX(l)
		if !ok {
			return "NOASSERTION"
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	switch len(ids) {
	case 0:
		return "NOASSERTION"
	case 1:
		return ids[0]
	}
	return strings.Join(ids, " AND ")
}

func randomHex() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
