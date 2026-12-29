package dotnet

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// maxResources limits the section with the version.
const maxResources = 16 << 20

func isAssembly(f plugin.FileInfo) bool {
	n := strings.ToLower(f.Name())
	return strings.HasSuffix(n, ".dll") && !strings.HasSuffix(n, ".resources.dll") && f.HasMagic([]byte("MZ"))
}

// published are the assemblies with the name of their package, and who signs them: for the
// others the package is not known, and a wrong one would be worse.
var published = []struct{ name, company string }{
	{"System.*", "microsoft"}, {"Microsoft.*", "microsoft"},
	{"Newtonsoft.Json", "newtonsoft"}, {"Newtonsoft.Json.Bson", "newtonsoft"}, {"log4net", "apache"}, {"NLog", "nlog"}, {"Serilog", ""}, {"Serilog.*", "serilog"},
	{"AutoMapper", ""}, {"Dapper", ""}, {"RestSharp", ""}, {"BouncyCastle.Cryptography", ""}, {"YamlDotNet", ""}, {"CsvHelper", ""}, {"HtmlAgilityPack", ""},
	{"Polly", ""}, {"Npgsql", ""}, {"MailKit", ""}, {"MimeKit", ""}, {"StackExchange.Redis", ""}, {"Castle.Core", ""}, {"FluentValidation", ""}, {"Autofac", ""},
}

// productRe is the version of a package, before the commit that some builds add.
var productRe = regexp.MustCompile(`^(\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)(?:\+.*)?$`)

// catalogAssembly lists a library of .NET that was copied beside a program, if nothing else
// says what it is.
func catalogAssembly(in plugin.Input) (*model.Partial, error) {
	f := in.File()
	if named(in.Tree(), path.Dir(f.Path)) {
		return nil, nil
	}
	r, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	info, err := versionInfo(r)
	if err != nil || info == nil {
		return nil, nil //nolint:nilerr // a damaged library, or one that is not of .NET
	}
	name := strings.TrimSuffix(f.Name(), path.Ext(f.Name()))
	if n := info["InternalName"]; strings.EqualFold(strings.TrimSuffix(strings.ToLower(n), ".dll"), name) && n != "" {
		name = strings.TrimSuffix(strings.TrimSuffix(n, ".dll"), ".DLL")
	}
	c := component(f, name, "", model.IDMetadata, 0.5)
	c.Identified.Evidence = "version of the assembly"
	c.PURL = ""
	if m := productRe.FindStringSubmatch(info["ProductVersion"]); m != nil {
		c.Version = m[1]
	}
	company := strings.ToLower(info["CompanyName"] + " " + info["LegalCopyright"])
	if c.Version != "" && slices.ContainsFunc(published, func(p struct{ name, company string }) bool {
		ok, _ := path.Match(strings.ToLower(p.name), strings.ToLower(name)) // the patterns are valid
		return ok && strings.Contains(company, p.company)
	}) {
		c.PURL = component(f, name, c.Version, "", 0).PURL
		c.Identified.Confidence = 0.7
	}
	part := &model.Partial{}
	part.AddComponent(c)
	return part, nil
}

// named reports whether a file says the packages of a directory: that of a published
// application, or that of the package that the directory is a part of.
func named(tree fs.FS, dir string) bool {
	for i := 0; i < 5; i++ {
		entries, err := fs.ReadDir(tree, dir)
		if err != nil {
			return false
		}
		for _, e := range entries {
			n := strings.ToLower(e.Name())
			if i == 0 && strings.HasSuffix(n, ".deps.json") || strings.HasSuffix(n, ".nuspec") {
				return true
			}
		}
		if dir == "." || dir == "/" {
			return false
		}
		dir = path.Dir(dir)
	}
	return false
}

// versionInfo returns the texts of the version of an assembly; nil if it is not of .NET.
func versionInfo(r io.ReaderAt) (map[string]string, error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return nil, err
	}
	var dirs []pe.DataDirectory
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dirs = h.DataDirectory[:]
	case *pe.OptionalHeader64:
		dirs = h.DataDirectory[:]
	}
	if len(dirs) <= pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR || dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size == 0 {
		return nil, nil
	}
	s := f.Section(".rsrc")
	if s == nil {
		return map[string]string{}, nil
	}
	b, err := io.ReadAll(io.LimitReader(s.Open(), maxResources))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	out := map[string]string{}
	i := bytes.Index(b, wide("VS_VERSION_INFO"))
	if i < 0 {
		return out, nil
	}
	b = b[i:]
	for _, key := range []string{"ProductVersion", "CompanyName", "InternalName", "LegalCopyright"} {
		k := append(wide(key), 0, 0)
		// Before the key: the length of the block, that of the value in characters, and 1 for a text.
		i := bytes.Index(b, k)
		if i < 6 {
			continue
		}
		n := int(binary.LittleEndian.Uint16(b[i-4:]))
		start := (i + len(k)) // the value is aligned to four bytes from the start of the block
		if (start-(i-6))%4 != 0 {
			start += 2
		}
		if end := start + 2*n; n > 0 && end <= len(b) {
			out[key] = strings.TrimSpace(strings.TrimRight(narrow(b[start:end]), "\x00"))
		}
	}
	return out, nil
}

func wide(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

func narrow(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
