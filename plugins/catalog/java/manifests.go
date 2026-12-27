package java

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"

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
	} `xml:"parent"`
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
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
	Type       string `xml:"type"`
}

var propRe = regexp.MustCompile(`\$\{([^}]+)\}`)

// catalogPOM lists the project and its declared dependencies. Versions coming from a parent
// or a BOM not in the file stay unresolved (empty version, property chark:unresolved): only
// a build resolves them, and chark does not run builds.
func (c *cataloger) catalogPOM(in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxManifestSize)
	if err != nil {
		return nil, err
	}
	var p pomXML
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parsing pom.xml: %w", err)
	}
	props := map[string]string{}
	for _, e := range p.Properties.Entries {
		props[e.XMLName.Local] = strings.TrimSpace(e.Value)
	}
	group := firstNonEmpty(p.GroupID, p.Parent.GroupID)
	ver := firstNonEmpty(p.Version, p.Parent.Version)
	props["project.groupId"], props["pom.groupId"] = group, group
	props["project.version"], props["pom.version"] = ver, ver
	props["project.artifactId"] = p.ArtifactID
	props["project.parent.version"] = p.Parent.Version
	resolve := func(s string) (string, bool) {
		s = strings.TrimSpace(s)
		for range 5 { // properties may refer to other properties
			if !strings.Contains(s, "${") {
				return s, true
			}
			s = propRe.ReplaceAllStringFunc(s, func(m string) string {
				if v, ok := props[m[2:len(m)-1]]; ok {
					return v
				}
				return m
			})
		}
		return s, !strings.Contains(s, "${")
	}

	f := in.File()
	part := &model.Partial{}
	group, _ = resolve(group)
	ver, _ = resolve(ver)
	project := &model.Component{
		Type:       model.TypeApplication,
		Ecosystem:  "maven",
		Group:      group,
		Name:       p.ArtifactID,
		Version:    ver,
		PURL:       purl(group, p.ArtifactID, ver),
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

	managed := map[string]string{}
	for _, d := range p.DependencyManagement {
		managed[d.GroupID+":"+d.ArtifactID] = d.Version
	}
	for _, d := range p.Dependencies {
		scope := strings.TrimSpace(d.Scope)
		if scope == "test" && !c.cfg.IncludeTestScope {
			continue
		}
		g, _ := resolve(d.GroupID)
		a, _ := resolve(d.ArtifactID)
		raw := d.Version
		if raw == "" {
			raw = managed[d.GroupID+":"+d.ArtifactID]
		}
		v, ok := resolve(raw)
		dep := &model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "maven",
			Group:      g,
			Name:       a,
			Scope:      mavenScope(scope, d.Optional),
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
	}
	return part, nil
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
