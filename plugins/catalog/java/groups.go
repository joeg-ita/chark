package java

import (
	"strconv"
	"strings"
)

// groupRule assigns a groupId to an artifactId when the archive carries no Maven metadata.
// Pattern is an exact artifactId or a prefix ending with "*". With MinMajor > 0 the rule
// applies only from that major version (projects that changed groupId, e.g. Groovy 4).
type groupRule struct {
	Pattern  string
	Group    string
	MinMajor int
}

// knownGroups is a curated table of widespread libraries, crypto libraries first because
// they matter most for the CBOM and the PQC analysis. More specific rules come first: the
// first match wins. It is a fallback: a SHA-1 lookup against a Maven index (milestone M2)
// replaces it when available.
var knownGroups = []groupRule{
	// Cryptography
	{"bcprov-*", "org.bouncycastle", 0}, {"bcpkix-*", "org.bouncycastle", 0}, {"bcutil-*", "org.bouncycastle", 0},
	{"bcpg-*", "org.bouncycastle", 0}, {"bctls-*", "org.bouncycastle", 0}, {"bcmail-*", "org.bouncycastle", 0},
	{"bcjmail-*", "org.bouncycastle", 0}, {"bcfips", "org.bouncycastle", 0}, {"bc-fips", "org.bouncycastle", 0},
	{"tink", "com.google.crypto.tink", 0}, {"tink-*", "com.google.crypto.tink", 0},
	{"conscrypt-*", "org.conscrypt", 0}, {"jbcrypt", "org.mindrot", 0},
	{"nimbus-jose-jwt", "com.nimbusds", 0}, {"jjwt", "io.jsonwebtoken", 0}, {"jjwt-*", "io.jsonwebtoken", 0},
	{"jasypt", "org.jasypt", 0}, {"spring-security-*", "org.springframework.security", 0},
	{"wildfly-openssl*", "org.wildfly.openssl", 0}, {"netty-tcnative*", "io.netty", 0},
	// Frameworks and common libraries
	{"spring-boot*", "org.springframework.boot", 0}, {"spring-data-*", "org.springframework.data", 0},
	{"spring-cloud-*", "org.springframework.cloud", 0}, {"spring-*", "org.springframework", 0},
	{"jackson-databind", "com.fasterxml.jackson.core", 0}, {"jackson-core", "com.fasterxml.jackson.core", 0},
	{"jackson-annotations", "com.fasterxml.jackson.core", 0},
	{"log4j-over-slf4j", "org.slf4j", 0}, {"log4j-*", "org.apache.logging.log4j", 2}, {"log4j", "log4j", 0},
	{"slf4j-*", "org.slf4j", 0}, {"logback-*", "ch.qos.logback", 0},
	{"netty-*", "io.netty", 0}, {"guava", "com.google.guava", 0}, {"gson", "com.google.code.gson", 0},
	{"guice", "com.google.inject", 0}, {"asm", "org.ow2.asm", 0}, {"asm-*", "org.ow2.asm", 0},
	{"commons-lang3", "org.apache.commons", 0}, {"commons-text", "org.apache.commons", 0},
	{"commons-compress", "org.apache.commons", 0}, {"commons-collections4", "org.apache.commons", 0},
	{"commons-io", "commons-io", 0}, {"commons-codec", "commons-codec", 0},
	{"commons-collections", "commons-collections", 0}, {"commons-beanutils", "commons-beanutils", 0},
	{"commons-fileupload", "commons-fileupload", 0}, {"commons-logging", "commons-logging", 0},
	{"httpclient", "org.apache.httpcomponents", 0}, {"httpcore", "org.apache.httpcomponents", 0},
	{"httpclient5", "org.apache.httpcomponents.client5", 0}, {"httpcore5", "org.apache.httpcomponents.core5", 0},
	{"ant", "org.apache.ant", 0}, {"ant-*", "org.apache.ant", 0}, {"dom4j", "org.dom4j", 0},
	{"groovy*", "org.apache.groovy", 4}, {"groovy*", "org.codehaus.groovy", 0},
	{"jetty-*", "org.eclipse.jetty", 0}, {"tomcat-embed-*", "org.apache.tomcat.embed", 0},
	{"snakeyaml", "org.yaml", 0}, {"xstream", "com.thoughtworks.xstream", 0},
	{"okhttp", "com.squareup.okhttp3", 3}, {"okio", "com.squareup.okio", 0},
	{"javax.inject", "javax.inject", 0}, {"jcip-annotations", "net.jcip", 0},
	{"spotbugs-annotations", "com.github.spotbugs", 0}, {"xpp3", "xpp3", 0},
	{"relaxngDatatype", "relaxngDatatype", 0}, {"h2", "com.h2database", 0},
	{"postgresql", "org.postgresql", 0}, {"mysql-connector-j", "com.mysql", 0},
	{"hibernate-core", "org.hibernate.orm", 6}, {"hibernate-core", "org.hibernate", 0},
}

// guessGroup returns the groupId of an artifactId from the user rules, then the table.
func guessGroup(artifact, version string, user map[string]string) string {
	if g, ok := user[artifact]; ok {
		return g
	}
	for p, g := range user {
		if strings.HasSuffix(p, "*") && strings.HasPrefix(artifact, strings.TrimSuffix(p, "*")) {
			return g
		}
	}
	major := majorVersion(version)
	for _, r := range knownGroups {
		if !matchPattern(r.Pattern, artifact) {
			continue
		}
		if r.MinMajor > 0 && major < r.MinMajor {
			continue
		}
		return r.Group
	}
	return ""
}

func matchPattern(p, s string) bool {
	if prefix, ok := strings.CutSuffix(p, "*"); ok {
		return strings.HasPrefix(s, prefix)
	}
	return p == s
}

func majorVersion(v string) int {
	end := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	if end == 0 {
		return 0
	}
	if end > 0 {
		v = v[:end]
	}
	n, _ := strconv.Atoi(v)
	return n
}
