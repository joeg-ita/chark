package prompt

import (
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func TestSecretFromAPipe(t *testing.T) {
	for in, want := range map[string]string{"s3cret\nrest\n": "s3cret", "crlf\r\n": "crlf", "no end": "no end", "": "", " spaces \n": " spaces "} {
		var out strings.Builder
		if got, err := Secret(strings.NewReader(in), &out, "Password", true); got != want || err != nil || out.Len() != 0 {
			t.Errorf("%q: %q, %v, asked %q", in, got, err, out.String())
		}
	}
	if _, err := Secret(iotest.ErrReader(io.ErrClosedPipe), io.Discard, "Password", false); err == nil {
		t.Error("read error ignored")
	}
}

func TestSecretFromATerminal(t *testing.T) {
	oldIs, oldRead := isTerminal, readPassword
	t.Cleanup(func() { isTerminal, readPassword = oldIs, oldRead })
	isTerminal = func(int) bool { return true }
	for _, c := range []struct {
		typed   []string
		confirm bool
		want    string
		ok      bool
		asked   string
	}{
		{[]string{"a"}, false, "a", true, "Password: \n"},
		{[]string{"a", "a"}, true, "a", true, "Password: \nAgain: \n"},
		{[]string{"a", "b"}, true, "a", false, "Password: \nAgain: \n"},
		{nil, true, "", false, "Password: \n"},
	} {
		readPassword = func(int) ([]byte, error) {
			if len(c.typed) == 0 {
				return nil, io.EOF
			}
			s := c.typed[0]
			c.typed = c.typed[1:]
			return []byte(s), nil
		}
		var out strings.Builder
		if got, err := Secret(os.Stdin, &out, "Password", c.confirm); got != c.want || (err == nil) != c.ok || out.String() != c.asked {
			t.Errorf("%+v: %q, %v, asked %q", c, got, err, out.String())
		}
	}
}
