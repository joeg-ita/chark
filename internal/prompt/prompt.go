// Package prompt reads secrets. They are never command-line options, which other users of the
// machine can see.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Replaced by the tests, which have no terminal.
var (
	isTerminal   = term.IsTerminal
	readPassword = term.ReadPassword
)

// Secret asks for a secret on a terminal without showing it, twice if confirm; otherwise it
// reads one line.
func Secret(in io.Reader, out io.Writer, label string, confirm bool) (string, error) {
	f, ok := in.(*os.File)
	if !ok || !IsTerminal(f) {
		return Line(in)
	}
	ask := func(label string) (string, error) {
		fmt.Fprint(out, label+": ")
		b, err := readPassword(int(f.Fd()))
		fmt.Fprintln(out)
		return string(b), err
	}
	s, err := ask(label)
	if err != nil || !confirm {
		return s, err
	}
	again, err := ask("Again")
	if err == nil && again != s {
		err = errors.New("the two values do not match")
	}
	return s, err
}

// Line reads one line, without its end.
func Line(in io.Reader) (string, error) {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// IsTerminal reports whether somebody can answer.
func IsTerminal(f *os.File) bool { return isTerminal(int(f.Fd())) }
