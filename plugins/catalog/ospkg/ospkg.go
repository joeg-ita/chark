// Package ospkg catalogs the packages of a Linux distribution, as recorded in the file system
// of an image: dpkg, apk and RPM.
package ospkg

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"iter"
	"log/slog"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/rpmdb"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "os-packages"

const maxSize = 256 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

// Where the distributions write what is installed, from the root of the file system.
var (
	releases  = []string{"usr/lib/os-release", "etc/os-release"} // the second is often a link to the first
	databases = map[string]string{
		"var/lib/dpkg/status":               "deb",
		"lib/apk/db/installed":              "apk",
		"usr/lib/apk/db/installed":          "apk",
		"var/lib/rpm/Packages":              "rpm",
		"var/lib/rpm/Packages.db":           "rpm",
		"var/lib/rpm/rpmdb.sqlite":          "rpm",
		"usr/lib/sysimage/rpm/Packages":     "rpm",
		"usr/lib/sysimage/rpm/Packages.db":  "rpm",
		"usr/lib/sysimage/rpm/rpmdb.sqlite": "rpm",
	}
)

// statusDir has a file for each package in the images without dpkg ("distroless").
const statusDir = "var/lib/dpkg/status.d"

// at returns the root of the file system if p is that file of it: "" or "some/dir/".
func at(p, file string) (root string, ok bool) {
	root, ok = strings.CutSuffix(p, file)
	return root, ok && (root == "" || strings.HasSuffix(root, "/"))
}

// find says what a path is: "os", or the type of the packages.
func find(p string) (root, kind string) {
	for _, r := range releases {
		if root, ok := at(p, r); ok {
			return root, "os"
		}
	}
	if d, name := path.Split(p); !strings.Contains(name, ".md5sums") {
		if root, ok := at(strings.TrimSuffix(d, "/"), statusDir); ok {
			return root, "deb"
		}
	}
	for file, kind := range databases {
		if root, ok := at(p, file); ok {
			return root, kind
		}
	}
	return "", ""
}

func (cataloger) Match(f plugin.FileInfo) bool {
	_, kind := find(f.Path)
	return kind != "" && f.Size > 0
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	root, kind := find(f.Path)
	c := &catalog{tree: in.Tree(), root: root, location: f.Location, prefix: strings.TrimSuffix(f.Location, f.Path) + root,
		part: &model.Partial{Files: map[string]string{}}}
	if kind == "rpm" {
		c.os, _ = readRelease(c.tree, root)
		r, size, err := in.ReaderAt()
		if err != nil {
			return nil, err
		}
		ps, err := rpmdb.Read(r, size)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			c.rpm(p)
		}
		return c.part, nil
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	if kind == "os" {
		if o, from := readRelease(c.tree, root); from == f.Path && o.id != "" {
			c.system(o)
		}
		return c.part, nil
	}
	c.os, _ = readRelease(c.tree, root)
	if kind == "apk" {
		c.apk(b)
	} else {
		c.deb(b, path.Base(path.Dir(f.Path)) == "status.d")
	}
	return c.part, nil
}

// release is a distribution at a version, as in os-release.
type release struct{ id, version, name string }

func readRelease(tree fs.FS, root string) (r release, from string) {
	for _, p := range releases {
		b, err := fs.ReadFile(tree, root+p)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(b[:min(len(b), 64<<10)])) {
			k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
			v = strings.ToValidUTF8(strings.Trim(v, `"'`), "?")
			switch k {
			case "ID":
				r.id = strings.ToLower(v)
			case "VERSION_ID":
				r.version = v
			case "PRETTY_NAME":
				r.name = v
			}
		}
		return r, root + p
	}
	return r, ""
}

type catalog struct {
	tree                   fs.FS
	root, location, prefix string // the prefix of the locations of the files installed
	os                     release
	part                   *model.Partial
}

// system adds the distribution itself.
func (c *catalog) system(o release) {
	m := &model.Component{Type: model.TypeOS, Name: o.id, Version: o.version, Locations: []string{c.location}, FoundBy: Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 1, Evidence: "os-release"}}
	if o.name != "" {
		m.Properties = map[string]string{"prettyName": o.name}
	}
	c.part.AddComponent(m)
}

// vendor is the namespace of the purls: the ID of os-release, but for Red Hat.
func (c *catalog) vendor() string {
	if c.os.id == "rhel" {
		return "redhat"
	}
	return c.os.id
}

// add adds a package. upstream is what it was built from, "" if it has the same name: the
// distributions publish the vulnerabilities by source.
func (c *catalog) add(typ, name, version, arch, upstream string, epoch uint32, licenses []string, module string) *model.Component {
	var q packageurl.Qualifiers
	for _, kv := range [][2]string{{"arch", arch}, {"distro", strings.Trim(c.os.id+"-"+c.os.version, "-")}, {"modularity", module}, {"upstream", upstream}} {
		if kv[1] != "" {
			q = append(q, packageurl.Qualifier{Key: kv[0], Value: kv[1]})
		}
	}
	shown := version
	if epoch > 0 {
		e := strconv.FormatUint(uint64(epoch), 10)
		q, shown = append(q, packageurl.Qualifier{Key: "epoch", Value: e}), e+":"+version
	}
	slices.SortFunc(q, func(a, b packageurl.Qualifier) int { return strings.Compare(a.Key, b.Key) })
	return c.part.AddComponent(&model.Component{Type: model.TypeLibrary, Ecosystem: typ, Name: name, Version: shown, Licenses: licenses,
		PURL:      packageurl.NewPackageURL(typ, c.vendor(), name, version, q, "").ToString(),
		Locations: []string{c.location}, FoundBy: Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 1, Evidence: path.Base(c.location)}})
}

// merged are the directories that many distributions have turned into links to those in usr.
var merged = []string{"bin/", "sbin/", "lib/", "lib32/", "lib64/"}

// owns records that a package installed a file.
func (c *catalog) owns(m *model.Component, file string) {
	if file = strings.TrimLeft(path.Clean("/"+file), "/"); file == "" {
		return
	}
	c.part.Files[c.prefix+file] = m.ID
	if slices.ContainsFunc(merged, func(d string) bool { return strings.HasPrefix(file, d) }) {
		c.part.Files[c.prefix+"usr/"+file] = m.ID
	}
}

// paragraphs reads fields like "Name: value", in groups separated by empty lines. The lines
// that go on with the previous field are left out.
func paragraphs(b []byte) iter.Seq[map[string]string] {
	return func(yield func(map[string]string) bool) {
		p := map[string]string{}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(nil, maxSize)
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			if line == "" {
				if len(p) > 0 && !yield(p) {
					return
				}
				p = map[string]string{}
			} else if k, v, ok := strings.Cut(line, ":"); ok && line[0] != ' ' && line[0] != '\t' {
				p[k] = strings.ToValidUTF8(strings.TrimSpace(v), "?")
			}
		}
		if len(p) > 0 {
			yield(p)
		}
	}
}

// deb reads the database of dpkg. Alone is the file of a single package.
func (c *catalog) deb(b []byte, alone bool) {
	for p := range paragraphs(b) {
		name, version := p["Package"], p["Version"]
		if name == "" || version == "" || !alone && !strings.HasSuffix(p["Status"], " installed") {
			continue
		}
		source, in, _ := strings.Cut(p["Source"], " ") // "openssl (3.0.1-1)", if the version is another one
		upstream := source
		if in = strings.Trim(in, "()"); in != "" {
			upstream += "@" + in
		}
		if upstream == name {
			upstream = ""
		}
		m := c.add("deb", name, version, p["Architecture"], upstream, 0, nil, "")
		if alone {
			for line := range c.lines(statusDir + "/" + path.Base(c.location) + ".md5sums") {
				if _, file, ok := strings.Cut(line, " "); ok {
					c.owns(m, strings.TrimSpace(file))
				}
			}
			continue
		}
		for _, f := range []string{name + ".list", name + ":" + p["Architecture"] + ".list"} {
			for line := range c.lines("var/lib/dpkg/info/" + f) {
				c.owns(m, line)
			}
		}
	}
}

// lines reads a file of the tree; nothing if it is not there.
func (c *catalog) lines(p string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !fs.ValidPath(c.root + p) {
			return
		}
		f, err := c.tree.Open(c.root + p)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if !yield(sc.Text()) {
				return
			}
		}
	}
}

// apk reads the database of Alpine: a letter for each field, F and R for the files.
func (c *catalog) apk(b []byte) {
	var m *model.Component
	fields, dir := map[string]string{}, ""
	flush := func() {
		if m == nil && fields["P"] != "" && fields["V"] != "" {
			upstream := fields["o"]
			if upstream == fields["P"] {
				upstream = ""
			}
			var licenses []string
			if l := fields["L"]; l != "" {
				licenses = []string{l}
			}
			m = c.add("apk", fields["P"], fields["V"], fields["A"], upstream, 0, licenses, "")
		}
	}
	for line := range strings.Lines(string(b)) {
		line = strings.ToValidUTF8(strings.TrimRight(line, "\r\n"), "?")
		k, v, _ := strings.Cut(line, ":")
		switch k {
		case "": // the end of a package
			flush()
			m, fields, dir = nil, map[string]string{}, ""
		case "F":
			flush() // the files come last
			dir = v
		case "R":
			if m != nil {
				c.owns(m, path.Join(dir, v))
			}
		default:
			fields[k] = v
		}
	}
	flush()
}

func (c *catalog) rpm(p rpmdb.Package) {
	var licenses []string
	if p.License != "" {
		licenses = []string{p.License}
	}
	m := c.add("rpm", p.Name, p.Version+"-"+p.Release, p.Arch, p.SourceRPM, p.Epoch, licenses, p.Module)
	for _, f := range p.Files {
		c.owns(m, f)
	}
}
