package java

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
)

// A pom.xml says little by itself: the versions are often in its parent, or in a list of
// versions (BOM) that it imports. Those of the same repository are read; the others only if
// resolve_transitive is on, because they have to be downloaded.

const (
	maxParents = 20
	maxModules = 5000
)

// poms are the files read in a scan: each parent is needed by all its modules.
type poms struct {
	mu      sync.Mutex
	files   map[string]*pomXML           // by location; nil if it cannot be read
	modules map[string]map[string]string // by location of the root: group:artifact → path
}

func parsePOM(b []byte) (*pomXML, error) {
	p := &pomXML{}
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // the names are ASCII
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("parsing pom.xml: %w", err)
	}
	return p, nil
}

// project is a pom.xml with where it is; tree is nil if it was downloaded.
type project struct {
	*pomXML
	tree   fs.FS
	prefix string // of the locations in the tree
	path   string
}

// read returns a pom.xml of the tree, nil if it is not there or cannot be read: who scans it
// gives the warning.
func (c *cataloger) read(tree fs.FS, prefix, file string) *project {
	if !fs.ValidPath(file) {
		return nil
	}
	c.poms.mu.Lock()
	p, ok := c.poms.files[prefix+file]
	c.poms.mu.Unlock()
	if !ok {
		if f, err := tree.Open(file); err == nil {
			b, err := io.ReadAll(io.LimitReader(f, maxManifestSize))
			f.Close()
			if err == nil {
				p, _ = parsePOM(b)
			}
		}
		c.poms.mu.Lock()
		if c.poms.files == nil {
			c.poms.files = map[string]*pomXML{}
		}
		c.poms.files[prefix+file] = p
		c.poms.mu.Unlock()
	}
	if p == nil {
		return nil
	}
	return &project{pomXML: p, tree: tree, prefix: prefix, path: file}
}

// parent returns that of a project: the one in the repository, or a downloaded one.
func (c *cataloger) parent(ctx context.Context, p *project, resolve func(string) (string, bool)) *project {
	if p.Parent.ArtifactID == "" {
		return nil
	}
	if p.tree != nil {
		rel := "../pom.xml"
		if p.Parent.RelativePath != nil {
			rel = strings.TrimSpace(*p.Parent.RelativePath)
		}
		if rel != "" {
			file := path.Join(path.Dir(p.path), rel)
			if path.Ext(file) != ".xml" {
				file = path.Join(file, "pom.xml")
			}
			if up := c.read(p.tree, p.prefix, file); up != nil && strings.TrimSpace(up.ArtifactID) == strings.TrimSpace(p.Parent.ArtifactID) {
				return up
			}
		}
	}
	version, ok := resolve(p.Parent.Version)
	if !ok {
		return nil
	}
	return c.download(ctx, p.Parent.GroupID, p.Parent.ArtifactID, version)
}

func (c *cataloger) download(ctx context.Context, group, artifact, version string) *project {
	if c.repository == nil {
		return nil
	}
	if p := c.repository.pom(ctx, strings.TrimSpace(group), strings.TrimSpace(artifact), strings.TrimSpace(version)); p != nil {
		return &project{pomXML: p}
	}
	return nil
}

// effective is a project with what it inherits.
type effective struct {
	group, artifact, version string
	props                    map[string]string
	managed                  map[string]pomDep // the versions by group:artifact
	dependencies             []pomDep          // also the inherited ones, resolved
	own                      int               // how many of them are in the file itself
}

// resolve replaces the properties; ok is false if some are not known.
func (e *effective) resolve(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for range 8 { // properties may refer to other properties
		if !strings.Contains(s, "${") {
			return s, true
		}
		if len(s) > 4096 { // that grow without end
			break
		}
		s = propRe.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := e.props[strings.TrimSpace(m[2:len(m)-1])]; ok {
				return v
			}
			return m
		})
	}
	return s, !strings.Contains(s, "${")
}

func (e *effective) dependency(d pomDep) pomDep {
	d.GroupID, _ = e.resolve(d.GroupID)
	d.ArtifactID, _ = e.resolve(d.ArtifactID)
	d.Scope, _ = e.resolve(d.Scope)
	d.Optional, _ = e.resolve(d.Optional)
	return d
}

// effective joins a project with its parents and with the lists of versions that they import.
// seen has the lists that are being read: they can import each other.
func (c *cataloger) effective(ctx context.Context, p *project, seen []string) *effective {
	chain := []*project{p}
	e := &effective{props: map[string]string{}, managed: map[string]pomDep{}}
	collect := func(q *project) {
		for _, x := range q.Properties.Entries {
			if _, ok := e.props[x.XMLName.Local]; !ok { // the nearest wins
				e.props[x.XMLName.Local] = strings.TrimSpace(x.Value)
			}
		}
	}
	collect(p)
	for len(chain) < maxParents {
		up := c.parent(ctx, chain[len(chain)-1], e.resolve)
		if up == nil {
			break
		}
		collect(up)
		chain = append(chain, up)
	}
	for _, q := range chain {
		e.group = firstNonEmpty(e.group, strings.TrimSpace(q.GroupID), strings.TrimSpace(q.Parent.GroupID))
		e.version = firstNonEmpty(e.version, strings.TrimSpace(q.Version), strings.TrimSpace(q.Parent.Version))
	}
	e.artifact = strings.TrimSpace(p.ArtifactID)
	for k, v := range map[string]string{"groupId": e.group, "artifactId": e.artifact, "version": e.version, "parent.version": p.Parent.Version, "parent.groupId": p.Parent.GroupID} {
		for _, prefix := range []string{"project.", "pom."} {
			e.props[prefix+k] = strings.TrimSpace(v)
		}
	}
	e.group, _ = e.resolve(e.group)
	e.artifact, _ = e.resolve(e.artifact)
	e.version, _ = e.resolve(e.version)
	var imports []pomDep
	for _, q := range chain {
		for _, raw := range q.DependencyManagement {
			d := e.dependency(raw)
			if d.Scope == "import" {
				imports = append(imports, d)
				continue
			}
			key := d.GroupID + ":" + d.ArtifactID
			if v, ok := e.resolve(d.Version); ok {
				d.Version = v
			}
			if old, ok := e.managed[key]; !ok || old.Version == "" {
				e.managed[key] = d
			}
		}
	}
	for _, d := range imports { // what is written wins over what is imported, the first list over the next
		version, ok := e.resolve(d.Version)
		key := d.GroupID + ":" + d.ArtifactID
		if !ok || len(seen) >= maxParents || slices.Contains(seen, key) {
			continue
		}
		bom := c.module(chain[len(chain)-1], d.GroupID, d.ArtifactID)
		if bom == nil {
			bom = c.download(ctx, d.GroupID, d.ArtifactID, version)
		}
		if bom == nil {
			continue
		}
		for k, v := range c.effective(ctx, bom, append(seen[:len(seen):len(seen)], key)).managed {
			if _, ok := e.managed[k]; !ok {
				e.managed[k] = v
			}
		}
	}
	for i, q := range chain {
		for _, d := range q.Dependencies {
			e.dependencies = append(e.dependencies, e.dependency(d))
		}
		if i == 0 {
			e.own = len(e.dependencies)
		}
	}
	return e
}

// module returns the project of the same repository with a name: root is the first of them.
func (c *cataloger) module(root *project, group, artifact string) *project {
	if root.tree == nil {
		return nil
	}
	key := root.prefix + root.path
	c.poms.mu.Lock()
	index, ok := c.poms.modules[key]
	c.poms.mu.Unlock()
	if !ok {
		index = map[string]string{}
		n := 0
		var walk func(p *project, group string)
		walk = func(p *project, group string) {
			group = firstNonEmpty(strings.TrimSpace(p.GroupID), strings.TrimSpace(p.Parent.GroupID), group)
			index[group+":"+strings.TrimSpace(p.ArtifactID)] = p.path
			for _, m := range p.Modules {
				if n++; n > maxModules {
					return
				}
				file := path.Join(path.Dir(p.path), strings.TrimSpace(m))
				if path.Ext(file) != ".xml" {
					file = path.Join(file, "pom.xml")
				}
				if q := c.read(p.tree, p.prefix, file); q != nil && !containsPath(index, file) {
					walk(q, group)
				}
			}
		}
		walk(root, "")
		c.poms.mu.Lock()
		if c.poms.modules == nil {
			c.poms.modules = map[string]map[string]string{}
		}
		c.poms.modules[key] = index
		c.poms.mu.Unlock()
	}
	if file := index[group+":"+artifact]; file != "" {
		return c.read(root.tree, root.prefix, file)
	}
	return nil
}

func containsPath(index map[string]string, file string) bool {
	for f := range maps.Values(index) {
		if f == file {
			return true
		}
	}
	return false
}

var errPlaceholder = errors.New("dependencies whose name is only known by the build are not listed")
