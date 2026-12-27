package config

import (
	"os"
	"strings"
	"testing"
)

// The configuration in the documentation is the one written by "config init", in both languages.
func TestDocsSamples(t *testing.T) {
	for _, f := range []string{"configurazione.md", "configurazione.it.md"} {
		b, err := os.ReadFile("../../docs/content/operazioni/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for name, sample := range map[string]string{ServerFileName: ServerSample, FileName: ClientSample} {
			if !strings.Contains(string(b), "```yaml title=\""+name+"\"\n"+sample+"```") {
				t.Errorf("%s: the sample of %s is not the one of config init", f, name)
			}
		}
	}
}
