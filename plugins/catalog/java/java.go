// Package java catalogs Java components: archives (jar, war, ear and the other zip-based
// formats, nested at any level, including jars shaded into a fat jar), pom.xml and
// gradle.lockfile.
package java

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 is the identifier used by Maven Central, not a security control.
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"io/fs"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "java"

// Config of the plugin.
type Config struct {
	// IncludeTestScope also lists the test dependencies of pom.xml (scope "excluded").
	IncludeTestScope bool `yaml:"include_test_scope"`
	// Groups adds artifactId → groupId rules for archives without Maven metadata, before
	// the built-in table. A key ending with "*" is a prefix: {"acme-*": "com.acme"}.
	Groups map[string]string `yaml:"groups"`
	// CentralLookup asks a Maven index for the archives without Maven metadata, by SHA-1. It
	// is off by default because it uses the network: the index learns the hashes.
	CentralLookup bool   `yaml:"central_lookup"`
	CentralURL    string `yaml:"central_url"`
	// ResolveTransitive downloads the pom.xml of the dependencies of a pom.xml, to list also
	// what they depend on. It is off by default because it uses the network.
	ResolveTransitive bool   `yaml:"resolve_transitive"`
	RepositoryURL     string `yaml:"repository_url"`
}

// Factory creates the cataloger.
func Factory(cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
	c := Config{IncludeTestScope: true, CentralURL: defaultCentral, RepositoryURL: defaultRepository}
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	out := &cataloger{cfg: c, logger: logger}
	if c.CentralLookup {
		var err error
		if out.central, err = newCentral(c.CentralURL); err != nil {
			return nil, err
		}
	}
	if c.ResolveTransitive {
		var err error
		if out.repository, err = newRepository(c.RepositoryURL); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type cataloger struct {
	cfg    Config
	logger *slog.Logger
	// central is nil if the lookup is off.
	central *central
	// repository is nil if the dependencies of the dependencies are not looked for.
	repository *repository
	poms       poms
}

func (*cataloger) Name() string    { return Name }
func (c *cataloger) Offline() bool { return c.central == nil && c.repository == nil }

var archiveExt = map[string]string{
	".jar": model.TypeLibrary, ".war": model.TypeApplication, ".ear": model.TypeApplication,
	".sar": model.TypeApplication, ".par": model.TypeLibrary, ".jpi": model.TypeLibrary,
	".hpi": model.TypeLibrary, ".kar": model.TypeApplication, ".nar": model.TypeLibrary,
	".aar": model.TypeLibrary,
}

func (*cataloger) Match(f plugin.FileInfo) bool {
	if _, ok := archiveExt[f.Ext()]; ok {
		return f.IsZip()
	}
	switch f.Name() {
	case "pom.xml":
		// The pom.xml copied by Maven inside an archive describes the archive itself,
		// which is cataloged from pom.properties; so does the one at its root.
		_, inside := archiveExt[strings.ToLower(path.Ext(model.ParentLocation(f.Location)))]
		return !inside && !strings.HasPrefix(f.Path, "META-INF/maven/")
	case "gradle.lockfile":
		return true
	}
	return false
}

func (c *cataloger) Catalog(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	switch f.Name() {
	case "pom.xml":
		return c.catalogPOM(ctx, in)
	case "gradle.lockfile":
		return catalogGradleLock(in)
	}
	return c.catalogArchive(ctx, in)
}

// pomProps is the content of a META-INF/maven/<g>/<a>/pom.properties.
type pomProps struct {
	group, artifact, version, path string
}

// catalogArchive can return components together with an error, which becomes a warning.
func (c *cataloger) catalogArchive(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	zfs, err := in.Archive()
	if err != nil {
		return nil, err
	}
	poms := readPomProperties(zfs)
	manifest := readManifest(zfs)
	hashes, err := archiveHashes(in)
	if err != nil {
		return nil, err
	}
	stem := strings.TrimSuffix(f.Name(), path.Ext(f.Name()))
	fnName, fnVersion := splitFilename(stem)

	primary := choosePrimary(poms, fnName, fnVersion, stem)
	part := &model.Partial{}
	comp := &model.Component{
		Type:      archiveExt[f.Ext()],
		Ecosystem: "maven",
		Hashes:    hashes,
		Locations: []string{f.Location},
		FoundBy:   Name,
	}
	if comp.Type == "" {
		comp.Type = model.TypeLibrary
	}
	var known *artifact
	var lookupErr error
	if primary == nil && c.central != nil {
		var found []artifact
		found, lookupErr = c.central.lookup(ctx, hashes["SHA-1"])
		known = choose(found, stem)
	}
	switch {
	case known != nil:
		comp.Group, comp.Name, comp.Version = known.Group, known.Name, known.Version
		comp.Identified = model.Identification{Method: model.IDFingerprint, Confidence: 0.99, Evidence: "SHA-1 in the Maven index"}
	case primary != nil:
		comp.Group, comp.Name, comp.Version = primary.group, primary.artifact, primary.version
		comp.Identified = model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: primary.path}
	default:
		fillFromManifest(comp, manifest, fnName, fnVersion, stem)
		// A manifest has no groupId, only names that often are not it: com.sun.jna is
		// net.java.dev.jna, and that of tomcat-embed-core ends at org.apache. An artifact that the
		// table names exactly is certain.
		if g, exact := guessGroup(comp.Name, comp.Version, c.cfg.Groups); g != "" && g != comp.Group {
			if comp.Group == "" || exact || strings.HasPrefix(g, comp.Group+".") {
				comp.Group = g
				comp.Identified.Evidence = strings.TrimPrefix(comp.Identified.Evidence+"; groupId from the known-artifacts table", "; ")
			}
		}
	}
	rename(comp, manifest)
	if lic := manifest["Bundle-License"]; lic != "" {
		comp.Licenses = []string{lic}
	}
	comp.Properties = manifestProperties(manifest)
	comp.PURL = purl(comp.Group, comp.Name, comp.Version)
	part.AddComponent(comp)

	// The other pom.properties are libraries shaded into this archive.
	for _, p := range poms {
		if p == primary {
			continue
		}
		emb := &model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "maven",
			Group:      p.group,
			Name:       p.artifact,
			Version:    p.version,
			PURL:       purl(p.group, p.artifact, p.version),
			Locations:  []string{f.Location + model.LocationSep + p.path},
			FoundBy:    Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: p.path},
			Properties: map[string]string{"chark:embedded": "shaded"},
		}
		part.AddComponent(emb)
		part.Relate(comp.ID, emb.ID, model.RelContains)
	}
	for _, r := range relocated(zfs, f.Location, poms) {
		part.AddComponent(r)
		part.Relate(comp.ID, r.ID, model.RelContains)
	}
	return part, lookupErr
}

// choosePrimary returns the pom.properties describing the archive itself: the only one, or
// the one whose artifactId matches the file name. With several and no match (a fat jar
// renamed), none: the archive is identified from its manifest. The only one is not of the
// archive either if the file has another name and another version: it is of a library inside.
func choosePrimary(poms []*pomProps, fnName, fnVersion, stem string) *pomProps {
	if len(poms) == 1 && (fnVersion == "" || poms[0].artifact == fnName || strings.HasPrefix(fnVersion, poms[0].version)) {
		return poms[0]
	}
	var best *pomProps
	for _, p := range poms {
		if p.artifact == fnName || p.artifact == stem {
			if best == nil || (p.artifact+"-"+p.version == stem) {
				best = p
			}
		}
	}
	return best
}

func readPomProperties(zfs fs.FS) []*pomProps {
	matches, _ := fs.Glob(zfs, "META-INF/maven/*/*/pom.properties")
	slices.Sort(matches)
	var out []*pomProps
	for _, m := range matches {
		b, err := fs.ReadFile(zfs, m)
		if err != nil {
			continue
		}
		props := parseProperties(b)
		p := &pomProps{group: props["groupId"], artifact: props["artifactId"], version: props["version"], path: m}
		if p.artifact == "" || strings.Contains(p.group+p.artifact, "${") {
			continue
		}
		if strings.Contains(p.version, "${") {
			p.version = "" // the build did not replace it
		}
		out = append(out, p)
	}
	return out
}

// parseProperties reads a Java .properties file (the subset used by pom.properties).
func parseProperties(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			k, v, ok = strings.Cut(line, ":")
		}
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// readManifest reads the main section of META-INF/MANIFEST.MF.
func readManifest(zfs fs.FS) map[string]string {
	b, err := fs.ReadFile(zfs, "META-INF/MANIFEST.MF")
	if err != nil {
		return map[string]string{}
	}
	return parseManifest(b)
}

func parseManifest(b []byte) map[string]string {
	out := map[string]string{}
	var key string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break // end of the main section
		}
		if strings.HasPrefix(line, " ") && key != "" {
			out[key] += line[1:]
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(k)
		out[key] = strings.TrimSpace(v)
	}
	return out
}

func fillFromManifest(c *model.Component, m map[string]string, fnName, fnVersion, stem string) {
	// The file name "artifact-version.jar" is the most reliable artifactId: titles are often
	// descriptive ("Apache Commons Lang") or generic ("jar").
	name := fnName
	if fnVersion == "" {
		name = firstNonEmpty(artifactLike(m["Implementation-Title"]), artifactLike(m["Bundle-Name"]), fnName, stem)
	}
	symbolic, _, _ := strings.Cut(m["Bundle-SymbolicName"], ";")
	symbolic = strings.TrimSpace(symbolic)
	c.Name = name
	c.Version = firstNonEmpty(firstWord(m["Implementation-Version"]), firstWord(m["Bundle-Version"]), fnVersion)
	// Maven and Gradle write the published version in the name of the file, and the manifest can
	// have another (1.6.21-release-334, or that of the parent project). After a dash there can
	// be a classifier instead: jffi-1.3.13-native.jar.
	if fnVersion != "" && !strings.HasPrefix(fnVersion, c.Version+"-") {
		c.Version = fnVersion
	}
	c.Group = m["Implementation-Vendor-Id"]
	method, conf := model.IDManifest, 0.6
	evidence := "META-INF/MANIFEST.MF"
	if m["Implementation-Version"] == "" && m["Bundle-Version"] == "" {
		method, conf, evidence = model.IDFilename, 0.4, ""
	}
	// With a Bundle-SymbolicName "org.example.foo" and a file "foo-1.0.jar" the group is
	// the prefix of the symbolic name.
	if c.Group == "" && symbolic != "" && fnName != "" && strings.HasSuffix(symbolic, "."+fnName) {
		c.Group = strings.TrimSuffix(symbolic, "."+fnName)
		if !strings.Contains(c.Group, ".") { // org.objenesis is the group, "org" is not
			c.Group = symbolic
		}
		c.Name = fnName
	}
	c.Identified = model.Identification{Method: method, Confidence: conf, Evidence: evidence}
}

// firstWord leaves out what some projects write after the version: "5.13.0 (b0)".
func firstWord(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), " ")
	return s
}

// artifactLike returns s if it can be an artifactId: no spaces and not a generic word.
func artifactLike(s string) string {
	switch strings.ToLower(s) {
	case "", "jar", "war", "ear", "library", "lib", "main", "app", "application":
		return ""
	}
	if strings.ContainsAny(s, " \t") {
		return ""
	}
	return s
}

func manifestProperties(m map[string]string) map[string]string {
	keys := []string{"Implementation-Vendor", "Bundle-SymbolicName", "Automatic-Module-Name", "Main-Class", "Created-By", "Build-Jdk-Spec", "Spring-Boot-Version"}
	out := map[string]string{}
	for _, k := range keys {
		if v := m[k]; v != "" {
			out["java:manifest:"+k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var versionRe = regexp.MustCompile(`^(.+?)-(\d[\w.\-+]*)$`)

// splitFilename splits "commons-lang3-3.12.0" into name and version.
func splitFilename(stem string) (string, string) {
	m := versionRe.FindStringSubmatch(stem)
	if m == nil {
		return stem, ""
	}
	return m[1], m[2]
}

func archiveHashes(in plugin.Input) (map[string]string, error) {
	ra, size, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	s1, s256 := sha1.New(), sha256.New() //nolint:gosec
	if _, err := io.Copy(io.MultiWriter(s1, s256), io.NewSectionReader(ra, 0, size)); err != nil {
		return nil, err
	}
	return map[string]string{"SHA-1": hexSum(s1), "SHA-256": hexSum(s256)}, nil
}

func hexSum(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

func purl(group, name, version string) string {
	if group == "" || name == "" {
		return ""
	}
	return packageurl.NewPackageURL(packageurl.TypeMaven, group, name, version, nil, "").ToString()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
