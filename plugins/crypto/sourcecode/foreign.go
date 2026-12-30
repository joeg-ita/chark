package sourcecode

import (
	"regexp"

	"github.com/joeg-ita/chark/internal/srclang"
)

var identifier = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// foreign reads the functions of C that a class of C# declares: static extern int
// crypto_secretbox_easy(...), or [DllImport("x", EntryPoint = "mbedtls_md5_ret")].
func (m *matcher) foreign() {
	if m.language != srclang.CSharp {
		return
	}
	for i, t := range m.tokens {
		name := ""
		switch {
		case m.is(i, "EntryPoint") && m.is(i+1, "=") && m.at(i+2).kind == str:
			name = m.at(i + 2).text
		case m.is(i, "extern"):
			for k := i + 2; k < i+10; k++ { // the type is before the name
				if m.is(k, "(") {
					name = m.at(k - 1).text
					break
				}
			}
		}
		if !identifier.MatchString(name) {
			continue
		}
		c := newMatcher("void f(void) { x = "+name+"(a, b); }", srclang.C, srclang.C)
		c.run()
		for _, a := range c.out.CryptoAssets {
			m.add(a, t.line, name+", a function of C", "")
		}
	}
}
