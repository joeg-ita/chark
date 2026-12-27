package java

import (
	"archive/zip"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
)

// relocatable are the packages of libraries often copied into others under a new name, as
// with the relocations of the Maven Shade Plugin. The package is one that only that artifact
// has. Those published under
// several names have no purl (noPURL).
var relocatable = []struct {
	pkg, group, artifact string
	noPURL               bool
}{
	{"org/bouncycastle/crypto", "org.bouncycastle", "bcprov", true},
	{"com/google/crypto/tink", "com.google.crypto.tink", "tink", false},
	{"org/conscrypt", "org.conscrypt", "conscrypt", true},
	{"com/nimbusds/jose", "com.nimbusds", "nimbus-jose-jwt", false},
	{"io/netty/util/concurrent", "io.netty", "netty-common", false},
	{"io/netty/buffer", "io.netty", "netty-buffer", false},
	{"io/netty/channel/nio", "io.netty", "netty-transport", false},
	{"io/netty/handler/ssl", "io.netty", "netty-handler", false},
	{"io/netty/handler/codec/http", "io.netty", "netty-codec-http", false},
	{"io/netty/handler/codec/http2", "io.netty", "netty-codec-http2", false},
	{"io/netty/handler/codec/dns", "io.netty", "netty-codec-dns", false},
	{"com/google/common/collect", "com.google.guava", "guava", false},
	{"com/google/protobuf", "com.google.protobuf", "protobuf-java", false},
	{"com/google/gson/internal", "com.google.code.gson", "gson", false},
	{"com/fasterxml/jackson/core/json", "com.fasterxml.jackson.core", "jackson-core", false},
	{"com/fasterxml/jackson/databind", "com.fasterxml.jackson.core", "jackson-databind", false},
	{"org/yaml/snakeyaml", "org.yaml", "snakeyaml", false},
	{"com/thoughtworks/xstream", "com.thoughtworks.xstream", "xstream", false},
	{"org/apache/logging/log4j/core", "org.apache.logging.log4j", "log4j-core", false},
	{"ch/qos/logback/core", "ch.qos.logback", "logback-core", false},
	{"org/apache/http/impl/client", "org.apache.httpcomponents", "httpclient", false},
	{"org/apache/hc/client5/http", "org.apache.httpcomponents.client5", "httpclient5", false},
	{"okhttp3/internal", "com.squareup.okhttp3", "okhttp", false},
	{"org/apache/commons/lang3", "org.apache.commons", "commons-lang3", false},
	{"org/apache/commons/text", "org.apache.commons", "commons-text", false},
	{"org/apache/commons/compress", "org.apache.commons", "commons-compress", false},
	{"org/apache/commons/collections4", "org.apache.commons", "commons-collections4", false},
	{"org/apache/commons/collections/functors", "commons-collections", "commons-collections", false},
	{"org/apache/commons/beanutils", "commons-beanutils", "commons-beanutils", false},
	{"org/apache/commons/fileupload", "commons-fileupload", "commons-fileupload", false},
	{"org/apache/commons/io", "commons-io", "commons-io", false},
	{"org/apache/commons/codec", "commons-codec", "commons-codec", false},
	{"org/eclipse/jetty/server", "org.eclipse.jetty", "jetty-server", false},
	{"org/objectweb/asm", "org.ow2.asm", "asm", false},
	{"org/apache/avro", "org.apache.avro", "avro", false},
	{"org/apache/thrift", "org.apache.thrift", "libthrift", false},
	{"org/xerial/snappy", "org.xerial.snappy", "snappy-java", false},
	{"org/jsoup", "org.jsoup", "jsoup", false},
}

// classRoots are the directories where the packages of an archive start.
var classRoots = regexp.MustCompile(`^(META-INF/versions/\d+|WEB-INF/classes|BOOT-INF/classes)/`)

// relocated returns the known libraries that an archive holds under another package, except
// those whose metadata says more. Their version is seldom known.
func relocated(zfs fs.FS, location string, poms []*pomProps) []*model.Component {
	zr, ok := zfs.(*zip.Reader)
	if !ok {
		return nil
	}
	dirs := map[string]bool{} // with the root
	for _, f := range zr.File {
		if path.Ext(f.Name) == ".class" {
			dirs[path.Dir(f.Name)] = true
		}
	}
	var out []*model.Component
	seen := map[string]bool{}
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		pkg := classRoots.ReplaceAllString(dir+"/", "")
		for _, r := range relocatable {
			i := strings.Index(pkg, "/"+r.pkg+"/")
			if i < 0 || seen[r.artifact] || slices.ContainsFunc(poms, func(p *pomProps) bool {
				return p.group == r.group && (p.artifact == r.artifact || r.noPURL && strings.HasPrefix(p.artifact, r.artifact))
			}) {
				continue
			}
			seen[r.artifact] = true
			c := &model.Component{
				Type: model.TypeLibrary, Ecosystem: "maven", Group: r.group, Name: r.artifact,
				Locations: []string{location + model.LocationSep + pkg[:i+1] + r.pkg}, FoundBy: Name,
				Identified: model.Identification{Method: model.IDPackage, Confidence: 0.6, Evidence: pkg[:i+1] + r.pkg},
				Properties: map[string]string{"chark:embedded": "relocated", "chark:relocated:prefix": strings.ReplaceAll(pkg[:i], "/", ".")},
			}
			if r.group == "io.netty" {
				c.Version = nettyVersion(zfs)
			}
			if !r.noPURL {
				c.PURL = purl(c.Group, c.Name, c.Version)
			}
			out = append(out, c)
		}
	}
	return out
}

// nettyVersion reads the file that every netty jar has and that relocations keep. Its keys
// are artifacts of the same release; with more than one release there is no answer.
func nettyVersion(zfs fs.FS) string {
	b, err := fs.ReadFile(zfs, "META-INF/io.netty.versions.properties")
	if err != nil {
		return ""
	}
	version := ""
	for k, v := range parseProperties(b) {
		if !strings.HasSuffix(k, ".version") {
			continue
		}
		if version != "" && v != version {
			return ""
		}
		version = v
	}
	return version
}
