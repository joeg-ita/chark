package java

import (
	"strconv"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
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
// first match wins. It is a fallback for when central_lookup is off or finds nothing.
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
	{"spring-cloud-*", "org.springframework.cloud", 0},
	{"spring-session-*", "org.springframework.session", 0},
	{"spring-statemachine-*", "org.springframework.statemachine", 0},
	{"spring-kafka", "org.springframework.kafka", 0}, {"spring-batch-*", "org.springframework.batch", 0},
	{"spring-integration-*", "org.springframework.integration", 0},
	{"spring-amqp", "org.springframework.amqp", 0}, {"spring-rabbit", "org.springframework.amqp", 0},
	{"spring-retry", "org.springframework.retry", 0}, {"spring-ws-*", "org.springframework.ws", 0},
	{"spring-xml", "org.springframework.ws", 0}, {"spring-hateoas", "org.springframework.hateoas", 0},
	{"spring-ldap-core", "org.springframework.ldap", 0},
	{"spring-graphql", "org.springframework.graphql", 0},
	{"spring-plugin-core", "org.springframework.plugin", 0},
	{"spring-vault-core", "org.springframework.vault", 0},
	{"spring-shell-*", "org.springframework.shell", 0},
	{"spring-modulith-*", "org.springframework.modulith", 0},
	{"spring-restdocs-*", "org.springframework.restdocs", 0}, {"spring-aop", "org.springframework", 0},
	{"spring-aspects", "org.springframework", 0}, {"spring-beans", "org.springframework", 0},
	{"spring-context", "org.springframework", 0}, {"spring-context-indexer", "org.springframework", 0},
	{"spring-context-support", "org.springframework", 0}, {"spring-core", "org.springframework", 0},
	{"spring-core-test", "org.springframework", 0}, {"spring-expression", "org.springframework", 0},
	{"spring-instrument", "org.springframework", 0}, {"spring-jcl", "org.springframework", 0},
	{"spring-jdbc", "org.springframework", 0}, {"spring-jms", "org.springframework", 0},
	{"spring-messaging", "org.springframework", 0}, {"spring-orm", "org.springframework", 0},
	{"spring-oxm", "org.springframework", 0}, {"spring-r2dbc", "org.springframework", 0},
	{"spring-test", "org.springframework", 0}, {"spring-tx", "org.springframework", 0},
	{"spring-web", "org.springframework", 0}, {"spring-webflux", "org.springframework", 0},
	{"spring-webmvc", "org.springframework", 0}, {"spring-websocket", "org.springframework", 0},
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
	{"jdom2", "org.jdom", 0}, {"xmlpull", "xmlpull", 0},
	{"groovy*", "org.apache.groovy", 4}, {"groovy*", "org.codehaus.groovy", 0},
	{"jetty-jakarta-servlet-api", "org.eclipse.jetty.toolchain", 0}, {"jetty-jakarta-websocket-api", "org.eclipse.jetty.toolchain", 0},
	{"jetty-javax-websocket-api", "org.eclipse.jetty.toolchain", 0}, {"jetty-servlet-api", "org.eclipse.jetty.toolchain", 0},
	{"mortbay-apache-el", "org.mortbay.jasper", 0}, {"mortbay-apache-jsp", "org.mortbay.jasper", 0},
	{"ecj", "org.eclipse.jdt", 0}, {"org.eclipse.osgi", "org.eclipse.platform", 0}, {"wiremock-standalone", "org.wiremock", 0},
	{"jetty-*", "org.eclipse.jetty", 0}, {"tomcat-embed-*", "org.apache.tomcat.embed", 0},
	{"snakeyaml", "org.yaml", 0}, {"xstream", "com.thoughtworks.xstream", 0},
	{"okhttp", "com.squareup.okhttp3", 3}, {"okio", "com.squareup.okio", 0},
	{"javax.inject", "javax.inject", 0}, {"jcip-annotations", "net.jcip", 0},
	{"spotbugs-annotations", "com.github.spotbugs", 0}, {"xpp3", "xpp3", 0},
	{"relaxngDatatype", "relaxngDatatype", 0}, {"h2", "com.h2database", 0},
	{"postgresql", "org.postgresql", 0}, {"mysql-connector-j", "com.mysql", 0},
	// Built with Gradle, which writes no pom.properties
	{"armeria", "com.linecorp.armeria", 0}, {"armeria-*", "com.linecorp.armeria", 0},
	{"brave", "io.zipkin.brave", 0}, {"brave-context-*", "io.zipkin.brave", 0},
	{"brave-instrumentation-*", "io.zipkin.brave", 0}, {"checker-qual", "org.checkerframework", 0},
	{"concurrency-limits-*", "com.netflix.concurrency-limits", 0}, {"jffi", "com.github.jnr", 0},
	{"jna", "net.java.dev.jna", 0}, {"jna-platform", "net.java.dev.jna", 0},
	{"kafka-clients", "org.apache.kafka", 0}, {"kafka-streams", "org.apache.kafka", 0},
	{"libthrift", "org.apache.thrift", 0}, {"lz4-java", "org.lz4", 0},
	{"micrometer-commons", "io.micrometer", 0}, {"micrometer-core", "io.micrometer", 0},
	{"micrometer-observation", "io.micrometer", 0}, {"micrometer-registry-*", "io.micrometer", 0},
	{"reactive-streams", "org.reactivestreams", 0}, {"zipkin-lens", "io.zipkin", 0},
	{"zipkin-server", "io.zipkin", 0}, {"zipkin", "io.zipkin.zipkin2", 0},
	{"zipkin-collector*", "io.zipkin.zipkin2", 0}, {"zipkin-storage-*", "io.zipkin.zipkin2", 0},
	{"caffeine", "com.github.ben-manes.caffeine", 0}, {"kotlin-stdlib*", "org.jetbrains.kotlin", 0},
	{"kotlin-reflect", "org.jetbrains.kotlin", 0}, {"kotlinx-coroutines-*", "org.jetbrains.kotlinx", 0},
	{"kotlinx-serialization-*", "org.jetbrains.kotlinx", 0}, {"reactor-core", "io.projectreactor", 0},
	{"reactor-netty-*", "io.projectreactor.netty", 0}, {"grpc-api", "io.grpc", 0},
	{"grpc-context", "io.grpc", 0}, {"grpc-core", "io.grpc", 0}, {"grpc-netty", "io.grpc", 0},
	{"grpc-netty-shaded", "io.grpc", 0}, {"grpc-okhttp", "io.grpc", 0}, {"grpc-protobuf", "io.grpc", 0},
	{"grpc-protobuf-lite", "io.grpc", 0}, {"grpc-stub", "io.grpc", 0}, {"grpc-util", "io.grpc", 0},
	{"lucene-*", "org.apache.lucene", 0}, {"elasticsearch", "org.elasticsearch", 0},
	{"mockito-core", "org.mockito", 0}, {"lombok", "org.projectlombok", 0},
	{"opentelemetry-api", "io.opentelemetry", 0}, {"opentelemetry-context", "io.opentelemetry", 0},
	{"opentelemetry-sdk", "io.opentelemetry", 0},
	{"protobuf-java", "com.google.protobuf", 0}, {"protobuf-java-util", "com.google.protobuf", 0},
	{"aspectjweaver", "org.aspectj", 0}, {"aspectjrt", "org.aspectj", 0}, {"aopalliance", "aopalliance", 0},
	{"antlr", "antlr", 0}, {"antlr4-runtime", "org.antlr", 0}, {"json-path", "com.jayway.jsonpath", 0},
	{"okio-jvm", "com.squareup.okio", 0}, {"logging-interceptor", "com.squareup.okhttp3", 0},
	{"okhttp-*", "com.squareup.okhttp3", 0}, {"rsocket-*", "io.rsocket", 0},
	{"micrometer-tracing", "io.micrometer", 0}, {"micrometer-tracing-bridge-*", "io.micrometer", 0},
	{"micrometer-jakarta9", "io.micrometer", 0}, {"context-propagation", "io.micrometer", 0},
	{"reactor-netty", "io.projectreactor.netty", 0}, {"re2j", "com.google.re2j", 0},
	{"wire-*", "com.squareup.wire", 0}, {"kotlinpoet", "com.squareup", 0},
	{"automaton", "dk.brics.automaton", 0}, {"prometheus-rsocket-*", "io.micrometer.prometheus", 0},
	{"zt-zip", "org.zeroturnaround", 0}, {"org.eclipse.sisu.inject", "org.eclipse.sisu", 0},
	{"android-json", "com.vaadin.external.google", 0},
	{"hibernate-jpa-2.1-api", "org.hibernate.javax.persistence", 0},
	{"hibernate-commons-annotations", "org.hibernate.common", 0},
	{"hibernate-validator", "org.hibernate.validator", 0}, {"hibernate-envers", "org.hibernate.orm", 0},
	{"freemarker", "org.freemarker", 0}, {"tomcat-*", "org.apache.tomcat", 0},
	{"objenesis", "org.objenesis", 0},
	{"hibernate-core", "org.hibernate.orm", 6}, {"hibernate-core", "org.hibernate", 0},
}

// artifactNames are the published names: some projects write in the manifest, or give to the file, a name that is not
// the one of the artifact.
var artifactNames = map[string]artifact{
	"org.mortbay.jasper.mortbay-apache-el":  {Group: "org.mortbay.jasper", Name: "mortbay-apache-el"},
	"org.mortbay.jasper.mortbay-apache-jsp": {Group: "org.mortbay.jasper", Name: "mortbay-apache-jsp"},
	"catalina-ant":                          {Group: "org.apache.tomcat", Name: "tomcat-catalina-ant"},
	"org.tanukisoftware.wrapper":            {Group: "tanukisoft", Name: "wrapper"},
}

// rename corrects the identity taken from a manifest.
func rename(c *model.Component, manifest map[string]string) {
	if c.Identified.Method != model.IDManifest && c.Identified.Method != model.IDFilename {
		return
	}
	if a, ok := artifactNames[c.Name]; ok && c.Group != a.Group {
		c.Group, c.Name = a.Group, a.Name
	}
	// Tomcat names the file of the compiler of Eclipse after the release of Eclipse, 4.41; the
	// artifact has the version of the manifest, 3.46.100.v20260826-1225, without the date.
	if v, _, ok := strings.Cut(manifest["Bundle-Version"], ".v"); ok && c.Name == "ecj" && c.Group == "org.eclipse.jdt" && majorVersion(c.Version) == 4 {
		c.Version = v
	}
	// The wrapper of Gradle downloads Gradle: it is a tool of the build, not an artifact of Maven.
	if len(c.Locations) > 0 && strings.HasSuffix(c.Locations[0], "gradle-wrapper.jar") {
		c.Ecosystem, c.Group, c.Name, c.Scope = "", "", "gradle-wrapper", model.ScopeExcluded
	}
}

// guessGroup returns the groupId of an artifactId from the user rules, then the table, and
// whether it is certain: a rule of the user, or one without "*".
func guessGroup(artifact, version string, user map[string]string) (group string, exact bool) {
	if g, ok := user[artifact]; ok {
		return g, true
	}
	for p, g := range user {
		if strings.HasSuffix(p, "*") && strings.HasPrefix(artifact, strings.TrimSuffix(p, "*")) {
			return g, true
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
		return r.Group, !strings.HasSuffix(r.Pattern, "*")
	}
	return "", false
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
