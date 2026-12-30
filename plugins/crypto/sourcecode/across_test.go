package sourcecode

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// across returns what is found in the first of the files, as "line name".
func across(t *testing.T, name string, files map[string]string) []string {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return found(t, p.(plugin.CryptoDetector), name, files)
}

func found(t *testing.T, d plugin.CryptoDetector, name string, files map[string]string) []string {
	t.Helper()
	tree := map[string][]byte{}
	for n, src := range files {
		tree[n] = []byte(src)
	}
	out, err := d.Detect(context.Background(), plugintest.NewInput(name, tree[name], tree))
	if err != nil {
		t.Error(err)
		return nil
	}
	got := []string{}
	for _, a := range out.CryptoAssets {
		for _, e := range a.Evidence {
			if e.Location != name {
				t.Errorf("%s: evidence in %s", name, e.Location)
			}
			got = append(got, fmt.Sprintf("%d %s", e.Line, a.Name))
		}
	}
	slices.Sort(got)
	return got
}

const (
	jsCall   = "import {createHash} from 'crypto';\n"
	digestTS = jsCall + "export function digest(alg: string, data: Buffer) { return createHash(alg).update(data).digest() }\n"
	hashJava = "package org.a.util;\nimport java.security.MessageDigest;\npublic class Hashes {\n  public static byte[] of(String alg, byte[] b) { return MessageDigest.getInstance(alg).digest(b); }\n}\n"
	hashPHP  = "<?php\nnamespace App\\Util;\nclass Hashes {\n  public static function of(string $alg, $b) { return hash($alg, $b); }\n}\n"
)

func TestAcross(t *testing.T) {
	const run = "MessageDigest chosen at run time"
	for name, c := range map[string]struct {
		files map[string]string // that with "main" in its name is read
		want  []string
	}{
		"enumeration": {map[string]string{
			"src/main.ts":           jsCall + "import {HashType as H} from './types/hash.std.js';\ncreateHash(H.size256)",
			"src/types/hash.std.ts": "export enum Other { size256 = 'md5' }\nexport enum HashType { size256 = 'sha256' }",
		}, []string{"3 SHA-256"}},
		"object": {map[string]string{
			"main.js": "const {createHash} = require('crypto'); const c = require('./conf');\ncreateHash(c.ALGS.main)",
			"conf.js": "const ALGS = Object.freeze({main: 'sha512'}); const x = {main: 'md5'}; module.exports = {ALGS}",
		}, []string{"2 SHA-512"}},
		"passed on": {map[string]string{
			"main.ts":      jsCall + "import {ALG, B} from './lib'; import * as all from './lib';\ncreateHash(ALG); createHash(all.ALG);\ncreateHash(B)",
			"lib/index.ts": "export * from './none'\nexport * from './a'\nexport {C as B} from './a'",
			"lib/a.ts":     "export const ALG = 'sha384'\nexport const C = 'md5'",
		}, []string{"3 SHA-384", "4 MD5"}},
		"function": {map[string]string{
			"main.ts": "import {digest} from './util'; import * as u from './util'; import {digest as other} from 'util';\ndigest('sha256', b)\nu.digest(cond ? 'md5' : 'sha1', b)\nother('sha512', b)\ndigest(name, b)",
			"util.ts": digestTS,
		}, []string{"2 SHA-256", "3 MD5", "3 SHA-1"}},
		"constant to a function": {map[string]string{
			"main.ts": "import {digest} from './util'; import {ALG} from './conf';\ndigest(ALG, b)",
			"util.ts": digestTS, "conf.ts": "export const ALG = 'sha256'",
		}, []string{"2 SHA-256"}},
		"arrow and object": {map[string]string{
			"main.ts": "import {hashes, short} from './util';\nhashes.of('sha256')\nshort('md5')\nhashes.short('sha1')",
			"util.ts": jsCall + "export const short = async (alg: string) => { return createHash(alg) }\nexport const hashes = { of(alg) { return createHash(alg) } }",
		}, []string{"2 SHA-256", "3 MD5"}},
		"inner function": {map[string]string{ // it cannot be called from another file
			"main.ts": "import {digest} from './util';\ndigest('sha256')",
			"util.ts": jsCall + "function f() { function digest(alg) { return createHash(alg) } }",
		}, []string{}},
		"same file": {map[string]string{
			"main.ts": jsCall + "function digest(alg, b) { return createHash(alg) }\ndigest('sha256', b)\nx.digest('md5', b)",
		}, []string{"2 " + run, "3 SHA-256", "4 MD5"}}, // the last one because it is near
		"python": {map[string]string{
			"pkg/main.py": "import hashlib\nfrom .util import digest as d, Hashes\nfrom .. import conf\nfrom pkg.conf import ALG\nd(b, 'sha256')\nd(b, alg='md5')\nhashlib.new(conf.ALG)\nhashlib.new(ALG)\nhashlib.new(Hashes.MAIN)\nd(b, other='sha1')",
			"pkg/util.py": "import hashlib\ndef digest(b, alg, other=None):\n    return hashlib.new(alg, b)\nclass Hashes:\n    MAIN = 'sha384'\nclass Others:\n    MAIN = 'md5'\n",
			"conf.py":     "ALG = 'sha512'\n", "pkg/conf.py": "ALG = 'sha224'\n",
		}, []string{"5 SHA-256", "6 MD5", "7 SHA-512", "8 SHA-224", "9 SHA-384"}},
		"python modules": {map[string]string{
			"src/a/main.py":       "import hashlib, a.b.conf, a.b as c\nfrom a.b import *\nhashlib.new(a.b.conf.ALG)\nhashlib.new(c.TOP)\n",
			"src/a/b/__init__.py": "TOP = 'md5'\n", "src/a/b/conf.py": "ALG = 'sha256'\n",
		}, []string{"3 SHA-256", "4 MD5"}},
		"java": {map[string]string{
			"app/src/main/java/org/a/Main.java":        "package org.a;\nimport org.a.util.Hashes; import org.b.Conf; import static org.b.Conf.ALG;\nimport java.security.MessageDigest;\nclass Main { void f() {\nHashes.of(\"SHA-256\", b);\nMessageDigest.getInstance(Conf.ALG);\nMessageDigest.getInstance(\"SHA-\" + Conf.Sizes.BIG);\nMessageDigest.getInstance(Near.X);\nMessageDigest.getInstance(ALG);\n} }",
			"lib/src/main/java/org/a/util/Hashes.java": hashJava,
			"lib/src/main/java/org/b/Conf.java":        "package org.b;\npublic interface Conf { String ALG = \"SHA-512\"; class Sizes { static final String BIG = \"384\"; } }",
			"old/src/main/java/org/c/Conf.java":        "package org.c;\npublic interface Conf { String ALG = \"MD5\"; }",
			"app/src/main/java/org/a/Near.java":        "package org.a;\nclass Near { static final String X = \"SHA-1\"; }",
		}, []string{"5 SHA-256", "6 SHA-512", "7 SHA-384", "8 SHA-1", "9 SHA-512"}},
		"two classes with the same name": {map[string]string{
			"main.java":         "import org.b.Conf;\nclass Main { Object f() { return java.security.MessageDigest.getInstance(Conf.ALG); } }",
			"a/org/b/Conf.java": "class Conf { static final String ALG = \"SHA-512\"; }", "b/org/b/Conf.java": "class Conf { static final String ALG = \"MD5\"; }",
		}, []string{"2 " + run}},
		"overloads": {map[string]string{ // another function has three parameters
			"org/a/main.java":        "import org.a.util.Hashes;\nclass M { void f() { Hashes.of(\"DES\", 1, 2); } }",
			"org/a/util/Hashes.java": hashJava,
		}, []string{}},
		"kotlin": {map[string]string{
			"a/main.kt":     "package a\nimport org.b.Conf\nimport java.security.MessageDigest\nfun f() { MessageDigest.getInstance(Conf.ALG) }",
			"org/b/Conf.kt": "package org.b\nclass Conf { companion object { const val ALG = \"SHA-256\" } }",
		}, []string{"4 SHA-256"}},
		"php": {map[string]string{
			"src/main.php":        "<?php\nnamespace App;\nuse App\\Util\\Hashes; use App\\Conf\\Alg;\nHashes::of('sha256', $b);\nhash(Alg::MAIN, $b);\nhash(Alg::Other->value, $b);",
			"src/Util/Hashes.php": hashPHP,
			"src/Conf/Alg.php":    "<?php\nnamespace App\\Conf;\nenum Alg: string { const MAIN = 'sha512';\n case Other = 'md5'; }",
		}, []string{"4 SHA-256", "5 SHA-512", "6 MD5"}},
		"not only a text": {map[string]string{
			"main.ts": jsCall + "import {A, B, C, D} from './conf';\ncreateHash(A)\ncreateHash(B)\ncreateHash(C)\ncreateHash(D)",
			"conf.ts": "export let A = 'md5'\nA = 'sha256'\nexport const B = `sha${n}`\nexport const C = f('md5')\nfunction g() { const D = 'md5' }",
		}, []string{"3 " + run, "4 " + run, "5 " + run, "6 " + run}},
		"dependencies": {map[string]string{
			"main.js": jsCall + "import {A} from './node_modules/x/a';\ncreateHash(A)", "node_modules/x/a.js": "export const A = 'md5'",
		}, []string{"3 " + run}},
		"missing": {map[string]string{
			"a/main.ts": jsCall + "import {A} from './no'; import {B} from '../../../b'; import C from './c'; import {D} from '.';\ncreateHash(A); createHash(B); createHash(C); createHash(D)",
			"b.ts":      "export const B = 'md5'", "a/c.ts": "export default 'md5'",
		}, []string{"3 " + run}},
		"circles": {map[string]string{
			"main.ts": jsCall + "import {A, B} from './a';\ncreateHash(A); createHash(B)",
			"a.ts":    "export * from './b'; export * from './a'; export {B} from './b'", "b.ts": "export * from './a'; export {B} from './a'",
		}, []string{"3 " + run}},
	} {
		t.Run(name, func(t *testing.T) {
			main := ""
			for n := range c.files {
				if strings.HasPrefix(strings.ToLower(n[strings.LastIndexByte(n, '/')+1:]), "main.") {
					main = n
				}
			}
			if got := across(t, main, c.files); !slices.Equal(got, c.want) {
				t.Errorf("got %q\nwant %q", got, c.want)
			}
		})
	}
}

// The evidence says where the name goes.
func TestAcrossEvidence(t *testing.T) {
	p, _ := Factory(nil, nil)
	in := plugintest.NewInput("src/a.ts", []byte("import {digest} from './b';\ndigest('md5', x)"), map[string][]byte{"src/b.ts": []byte(digestTS)}).WithLocation("app.zip!/src/a.ts")
	out, err := p.(plugin.CryptoDetector).Detect(context.Background(), in)
	if err != nil || len(out.CryptoAssets) != 1 {
		t.Fatalf("%v %+v", err, out)
	}
	if e := out.CryptoAssets[0].Evidence[0]; e.Context != "digest md5, given to crypto.createHash in app.zip!/src/b.ts:2" || e.Location != "app.zip!/src/a.ts" || e.Line != 2 {
		t.Errorf("%+v", e)
	}
}

// The files are read at the same time, in any order, by files that refer to each other.
func TestAcrossTogether(t *testing.T) {
	files := map[string]string{"util.ts": digestTS + "import {A} from './conf'\ncreateHash(A)", "conf.ts": "import {digest} from './util'\nexport const A = 'sha256'\ndigest('sha1', b)"}
	for n := range 20 {
		files[fmt.Sprintf("f%d.ts", n)] = "import {digest} from './util'; import {A} from './conf';\ndigest(A, b)"
	}
	p, _ := Factory(nil, nil)
	var wg sync.WaitGroup
	for n := range files {
		wg.Go(func() {
			want := []string{"2 SHA-256"}
			switch n {
			case "util.ts":
				want = []string{"2 MessageDigest chosen at run time", "4 SHA-256"}
			case "conf.ts":
				want = []string{"3 SHA-1"}
			}
			if got := found(t, p.(plugin.CryptoDetector), n, files); !slices.Equal(got, want) {
				t.Errorf("%s: %q", n, got)
			}
		})
	}
	wg.Wait()
}

type broken struct {
	fs.FS
	open bool
}

func (b broken) Open(name string) (fs.File, error) {
	if b.open || strings.HasSuffix(name, "conf.ts") {
		return nil, errors.New("damaged")
	}
	return b.FS.Open(name)
}

func (b broken) Stat(name string) (fs.FileInfo, error) { return fs.Stat(b.FS, name) }

type brokenInput struct {
	*plugintest.Input
	open bool
}

func (b brokenInput) Tree() fs.FS { return broken{b.Input.Tree(), b.open} }

// A file that cannot be read, or that is too long, is not known.
func TestAcrossUnreadable(t *testing.T) {
	src := []byte(jsCall + "import {A} from './conf';\ncreateHash(A)")
	java := []byte("import org.b.Conf;\nclass M { Object f() { return java.security.MessageDigest.getInstance(Conf.ALG); } }")
	files := map[string][]byte{"conf.ts": []byte("export const A = 'md5' // " + strings.Repeat("x", 200)), "org/b/Conf.java": []byte("class Conf { static final String ALG = \"MD5\"; }")}
	for name, c := range map[string]struct {
		cfg map[string]any
		in  plugin.Input
	}{
		"damaged":  {nil, brokenInput{plugintest.NewInput("a.ts", src, files), false}},
		"no tree":  {nil, brokenInput{plugintest.NewInput("a.java", java, files), true}},
		"too long": {map[string]any{"max_size": 150}, plugintest.NewInput("a.ts", src, files)},
	} {
		p, err := Factory(c.cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, err := p.(plugin.CryptoDetector).Detect(context.Background(), c.in)
		if err != nil || len(out.CryptoAssets) != 1 || !strings.HasSuffix(out.CryptoAssets[0].Name, "at run time") {
			t.Errorf("%s: %v %+v", name, err, out)
		}
	}
}

func TestParameters(t *testing.T) {
	for _, c := range []struct{ language, src, want string }{
		{"Java", "void f(final Map<String, List<Integer>> a, String b, byte[] c) {}", "a b c"},
		{"JavaScript", "function f(a: Map<string, X>, {b, c}, private readonly d = g(1, 2), e?: string) {}", "a  d e"},
		{"Python", "def f(self, a, b='x', *, c: str = 'y'):\n  pass", "a b  c"},
		{"PHP", "function f(string $a, ?int $b = 1) {}", "a b"},
	} {
		f := parse(c.src, c.language)
		if len(f.regions) != 1 {
			t.Errorf("%s: %d functions", c.language, len(f.regions))
			continue
		}
		if got := strings.Join(f.parameters(f.regions[0].params), " "); got != c.want || f.function(f.regions[0]) != "f" {
			t.Errorf("%s: %q of %q", c.language, got, f.function(f.regions[0]))
		}
	}
}

// The first constant of a class of Python is a constant.
func TestFirstOfClass(t *testing.T) {
	check(t, "a.py", "import hashlib\nclass A:\n    MAIN = 'md5'\n    def f(self):\n        hashlib.new(self.MAIN) # want: MD5")
}

// The checksums that are not for cryptography are not a choice made at run time.
func TestChecksums(t *testing.T) {
	check(t, "a.php", "<?php\nhash('xxh128', $x);\nhash('crc32b', $x);\nhash($a ? 'xxh3' : 'md5', $x); // want: MD5\nhash($x, $y); // want: MessageDigest chosen at run time")
}
