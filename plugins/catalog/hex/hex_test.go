package hex

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// Lines of real projects.
const mixLock = `%{
  "bandit": {:hex, :bandit, "1.15.0", "df5991a93535e83f9e939bee4af539e0ce17269a0d42fc63819daae60c7d23df", [:mix], [{:hpax, "~> 1.1", [hex: :hpax, repo: "hexpm", optional: false]}, {:plug, "~> 1.18", [hex: :plug, repo: "hexpm", optional: false]}], "hexpm", "e3b29c4a5107f4bf7dfaa263c50b9b97ddcc132622197c110e2e10a921641c44"},
  "bypass": {:hex, :bypass, "2.1.0", "909782781bf8e20ee86a9cabde36b259d44af8b9f38756173e8f5e2e1fabb9b1", [:mix], [{:plug, "~> 1.7", [hex: :plug, repo: "hexpm", optional: false]}, {:ranch, "~> 1.3", [hex: :ranch, repo: "hexpm", optional: false]}], "hexpm", "d9b5df8fa5b7a6efa08384e9bbecfe4ce61c77d28a4282f79e02f1ef78d96b80"},
  "hpax": {:hex, :hpax, "1.0.3", "ed67ef51ad4df91e75cc6a1494f851850c0bd98ebc0be6e81b026e765ee535aa", [:mix], [], "hexpm", "8eab6e1cfa8d5918c2ce4ba43588e894af35dbd8e91e6e55c817bca5847df34a"},
  "plug": {:hex, :plug, "1.18.1", "5067f26f7745b7e31bc3368bc1a2b818b9779faa959b49c934c17730efc911cf", [:mix], [{:plug_crypto, "~> 1.1.1 or ~> 1.2 or ~> 2.0", [hex: :plug_crypto_x, repo: "hexpm", optional: false]}, {:gone, "~> 1.0", [hex: :gone, repo: "hexpm", optional: true]}], "hexpm", "57a57db70df2b422b564437d2d33cf8d33cd16339c1edb190cd11b1a3a546cc2"},
  "plug_crypto": {:hex, :plug_crypto_x, "2.1.1", "19bda8184399cb24afa10be734f84a16ea0a2bc65054e23a62bb10f06bc89491", [:mix], [], "hexpm:acme", "6470bce6ffe41c8bd497612ffde1a7e4af67f36a15eea5f921af71cf3e11247c"},
  "ranch": {:hex, :ranch, "1.8.1", "208169e65292ac5d333d6cdbad49388c1ae198136e4697ae2f474697140f201c", [:make, :rebar3], [], "hexpm", "aed58910f4e21deea992a67bf51632b6d60114895eb03bb392bb733064594dd0"},
}
`

func catalog(t *testing.T, name, lock string, siblings map[string]string) (*model.Partial, map[string]*model.Component) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for k, v := range siblings {
		files[k] = []byte(v)
	}
	in := plugintest.NewInput(name, []byte(lock), files)
	if !p.(cataloger).Match(in.File()) {
		t.Fatalf("%s is not read", name)
	}
	part, err := p.(cataloger).Catalog(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*model.Component{}
	for _, c := range part.Components {
		out[c.Name] = c
	}
	return part, out
}

func excluded(cs map[string]*model.Component) string {
	var out []string
	for n, c := range cs {
		if c.Scope == model.ScopeExcluded {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestMix(t *testing.T) {
	exs := `defmodule A.MixProject do
  defp deps do
    [
      {:bandit, "~> 1.0"},
      # {:ranch, "~> 1.0"},
      {:bypass, "~> 2.1", [only: [:dev, :test]]} # only: :prod
    ]
  end
end`
	part, cs := catalog(t, "app/mix.lock", mixLock, map[string]string{"app/mix.exs": exs})
	if len(cs) != 6 || cs["bandit"].PURL != "pkg:hex/bandit@1.15.0" || cs["bandit"].Hashes["SHA-256"] != "e3b29c4a5107f4bf7dfaa263c50b9b97ddcc132622197c110e2e10a921641c44" ||
		cs["plug_crypto_x"].PURL != "pkg:hex/acme/plug_crypto_x@2.1.1" {
		t.Errorf("%+v", cs)
	}
	names := map[string]string{}
	for n, c := range cs {
		names[c.ID] = n
	}
	var needs []string
	for _, r := range part.Relationships {
		needs = append(needs, names[r.From]+">"+names[r.To])
	}
	slices.Sort(needs)
	if got := strings.Join(needs, " "); got != "bandit>hpax bandit>plug bypass>plug bypass>ranch plug>plug_crypto_x" {
		t.Errorf("relationships: %s", got)
	}
	if got := excluded(cs); got != "bypass ranch" {
		t.Errorf("only for development: %s", got)
	}
}

// What mix.exs does not explain is never left out of the product.
func TestDevelopmentNotSure(t *testing.T) {
	for name, exs := range map[string]string{
		"no mix.exs":    "",
		"an umbrella":   `[apps_path: "apps", deps: [{:bandit, "1"}, {:bypass, "1", only: :test}]]`,
		"one missing":   `[{:bypass, "1", only: :test}, {:plug, "1"}]`,
		"in production": `[{:bandit, "1"}, {:bypass, "1", only: [:test, :prod]}]`,
		"not a list":    `[{:bandit, "1"}, {:bypass, "1", only: environments()}]`,
		"twice":         `[{:bandit, "1"}, {:bypass, "1", only: :test}, {:bypass, "1"}]`,
		"cut":           `[{:bandit, "1"}, {:bypass, "1"`,
	} {
		files := map[string]string{"mix.exs": exs}
		if exs == "" {
			files = nil
		}
		if _, cs := catalog(t, "mix.lock", mixLock, files); excluded(cs) != "" {
			t.Errorf("%s: %s", name, excluded(cs))
		}
	}
	git := strings.Replace(mixLock, `"hpax": {:hex, :hpax, "1.0.3", "ed67ef51ad4df91e75cc6a1494f851850c0bd98ebc0be6e81b026e765ee535aa", [:mix], [], "hexpm", "8eab6e1cfa8d5918c2ce4ba43588e894af35dbd8e91e6e55c817bca5847df34a"}`,
		`"hpax": {:git, "https://example.com/hpax.git", "abc123", [branch: "main"]}`, 1)
	_, cs := catalog(t, "mix.lock", git, map[string]string{"mix.exs": `[{:bandit, "1"}, {:bypass, "1", only: :test}]`})
	if excluded(cs) != "" || cs["hpax"].PURL != "pkg:hex/hpax@abc123?vcs_url=git%2Bhttps:%2F%2Fexample.com%2Fhpax.git%40abc123" {
		t.Errorf("a repository: %s %+v", excluded(cs), cs["hpax"])
	}
}

func TestOldMix(t *testing.T) {
	_, cs := catalog(t, "mix.lock", `%{"cowboy": {:hex, :cowboy, "1.0.0"},
  "cowlib": {:hex, :cowlib, "1.0.0"}, "poison": {:hex, :poison, "2.2.0", "4763b69a8a77bd77d26f477d196428b741261a761257ff1cf92753a0d4d24a63", [:mix], []},
  "bad": {:git, :x, "1"}, "worse": {:hex, "x", "1"}, "poison": {:hex, :poison, "2.2.0"}}`, nil)
	if len(cs) != 3 || cs["cowlib"].Version != "1.0.0" || cs["poison"].PURL != "pkg:hex/poison@2.2.0" || cs["poison"].Hashes != nil {
		t.Errorf("%+v", cs)
	}
}

func TestRebar(t *testing.T) {
	_, cs := catalog(t, "rebar.lock", `{"1.2.0",
[{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.11.0">>},1},
 {<<"mine">>,{git,"https://example.com/mine.git",{ref,"abc"}},0},
 {<<"ranch">>,{pkg,<<"ranch">>,<<"1.8.0">>},0}]}.
[
{pkg_hash,[
 {<<"cowlib">>, <<"0B9FF9C346629256C42EBE1EEB769A83C6CB771A6EE5960BD110AB0B9B872063">>}]},
{pkg_hash_ext,[
 {<<"cowlib">>, <<"2B3E9DA0B21C4565751A6D4901C20D1B4CC25CBB7FD50D91D2AB6DD287BC86A9">>}]}
].`, nil)
	if len(cs) != 3 || cs["cowlib"].PURL != "pkg:hex/cowlib@2.11.0" || cs["cowlib"].Hashes["SHA-256"] != "2b3e9da0b21c4565751a6d4901c20d1b4cc25cbb7fd50d91d2ab6dd287bc86a9" ||
		cs["mine"].Version != "abc" || cs["ranch"].Hashes != nil {
		t.Errorf("%+v", cs)
	}
}

func TestPlugin(t *testing.T) {
	c := cataloger{}
	if c.Name() != Name || !c.Offline() || c.Match(plugintest.NewInput("mix.exs", nil, nil).File()) {
		t.Error("plugin")
	}
	if part, _ := catalog(t, "mix.lock", "%{", nil); len(part.Components) != 0 {
		t.Error("an empty file")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("an unknown option was accepted")
	}
}
