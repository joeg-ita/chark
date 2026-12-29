package java

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"regexp"
	"strings"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

const maxManifestSize = 16 << 20

type pomXML struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Packaging  string `xml:"packaging"`
	Parent     struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
		// RelativePath is nil for the default, and empty for a parent that is not in the repository.
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	Modules    []string `xml:"modules>module"`
	Properties struct {
		Entries []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Licenses []struct {
		Name string `xml:"name"`
	} `xml:"licenses>license"`
	DependencyManagement []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	Dependencies         []pomDep `xml:"dependencies>dependency"`
}

type pomDep struct {
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Version    string   `xml:"version"`
	Scope      string   `xml:"scope"`
	Optional   string   `xml:"optional"`
	Type       string   `xml:"type"`
	Exclusions []pomDep `xml:"exclusions>exclusion"`
}

var propRe = regexp.MustCompile(`\$\{([^}]+)\}`)

// catalogPOM lists the project and its declared dependencies. Versions that come from a parent
// or a BOM that is not in the repository stay unresolved (empty version, property
// chark:unresolved), unless resolve_transitive downloads them: chark does not run builds.
func (c *cataloger) catalogPOM(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	if locks.Here(in.Tree(), ".", "META-INF/MANIFEST.MF") {
		return nil, nil // the pom.xml that some builds put at the root of a jar: it describes the build
	}
	b, err := plugin.ReadAll(in, maxManifestSize)
	if err != nil {
		return nil, err
	}
	p, err := parsePOM(b)
	if err != nil {
		return nil, err
	}
	e := c.effective(ctx, &project{pomXML: p, tree: in.Tree(), prefix: strings.TrimSuffix(f.Location, f.Path), path: f.Path}, nil)
	part := &model.Partial{}
	if strings.Contains(e.group+e.artifact, "${") || e.artifact == "" {
		return nil, nil // a template
	}
	if strings.Contains(e.version, "${") {
		e.version = ""
	}
	project := &model.Component{
		Type:       model.TypeApplication,
		Ecosystem:  "maven",
		Group:      e.group,
		Name:       e.artifact,
		Version:    e.version,
		PURL:       purl(e.group, e.artifact, e.version),
		Locations:  []string{f.Location},
		FoundBy:    Name,
		Identified: model.Identification{Method: model.IDManifest, Confidence: 0.8, Evidence: "pom.xml"},
	}
	for _, l := range p.Licenses {
		if n := strings.TrimSpace(l.Name); n != "" {
			project.Licenses = append(project.Licenses, n)
		}
	}
	part.AddComponent(project)

	var roots []node
	var unnamed error
	for _, d := range e.dependencies[:e.own] { // the inherited ones are listed by the parent
		managed := e.managed[d.GroupID+":"+d.ArtifactID]
		scope := firstNonEmpty(d.Scope, managed.Scope)
		if scope == "test" && !c.cfg.IncludeTestScope {
			continue
		}
		if d.ArtifactID == "" || strings.Contains(d.GroupID+d.ArtifactID, "${") {
			unnamed = errPlaceholder
			continue
		}
		raw := firstNonEmpty(strings.TrimSpace(d.Version), managed.Version)
		v, ok := e.resolve(raw)
		dep := &model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "maven",
			Group:      d.GroupID,
			Name:       d.ArtifactID,
			Scope:      mavenScope(scope, firstNonEmpty(d.Optional, managed.Optional)),
			Locations:  []string{f.Location},
			FoundBy:    Name,
			Identified: model.Identification{Method: model.IDManifest, Confidence: 0.7, Evidence: "pom.xml"},
		}
		if ok && v != "" && !isVersionRange(v) {
			dep.Version = v
		} else {
			dep.Properties = map[string]string{"chark:unresolved": firstNonEmpty(raw, "inherited")}
			dep.Identified.Confidence = 0.4
		}
		if scope != "" {
			if dep.Properties == nil {
				dep.Properties = map[string]string{}
			}
			dep.Properties["maven:scope"] = scope
		}
		dep.PURL = purl(dep.Group, dep.Name, dep.Version)
		part.AddComponent(dep)
		part.Relate(project.ID, dep.ID, model.RelDependsOn)
		d.Exclusions = append(d.Exclusions[:len(d.Exclusions):len(d.Exclusions)], managed.Exclusions...)
		roots = append(roots, node{component: dep, dep: d})
	}
	if c.repository != nil {
		c.transitive(ctx, e, roots, f.Location, part)
		unnamed = errors.Join(unnamed, c.repository.warning())
	}
	return part, unnamed
}

func mavenScope(scope, optional string) string {
	switch {
	case scope == "test":
		return "excluded"
	case scope == "provided", scope == "system", strings.TrimSpace(optional) == "true":
		return "optional"
	}
	return "required"
}

func isVersionRange(v string) bool { return strings.ContainsAny(v, "[](),") }

// catalogGradleLock reads a gradle.lockfile: "group:artifact:version=configurations".
func catalogGradleLock(in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxManifestSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	part := &model.Partial{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, confs, _ := strings.Cut(line, "=")
		parts := strings.Split(coord, ":")
		if len(parts) != 3 {
			continue
		}
		scope := "excluded"
		for _, c := range strings.Split(confs, ",") {
			if !strings.Contains(strings.ToLower(c), "test") {
				scope = "required"
				break
			}
		}
		part.AddComponent(&model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "maven",
			Group:      parts[0],
			Name:       parts[1],
			Version:    parts[2],
			PURL:       purl(parts[0], parts[1], parts[2]),
			Scope:      scope,
			Locations:  []string{f.Location},
			FoundBy:    Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: "gradle.lockfile"},
			Properties: map[string]string{"gradle:configurations": confs},
		})
	}
	return part, sc.Err()
}
