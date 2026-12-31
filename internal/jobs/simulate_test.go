package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/simulate"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestSimulate(t *testing.T) {
	f, ctx := setup(t, nil), context.Background()
	db := f.st.(*postgres.Store)
	stop := f.start(f.svc)
	pom := `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>
		<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`
	files := map[string]string{"api/pom.xml": pom, "web/requirements.txt": "Django==3.2.0\ncryptography==41.0.0\n",
		"web/key.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"}
	sc := f.finished(f.upload(store.KindDirectory, "app", targz(t, files), "{}").ID, store.Succeeded)
	stop()
	raw, err := f.st.ScanResult(ctx, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	run := func(req api.SimulationRequest, disabled ...string) *api.Simulation {
		t.Helper()
		out, err := f.svc.Simulate(ctx, f.project.ID, raw, disabled, pqc.Context{}, req)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := api.SimulationRequest{Suggest: []string{simulate.ForVulnerabilities, simulate.ForPQC}}
	versions := func(s *api.Simulation) string {
		var out []string
		for _, u := range s.Upgrades {
			out = append(out, u.Component+" "+u.To)
		}
		return strings.Join(out, ", ")
	}

	// Without data the plan is still there, and nothing looks solved.
	r := run(all)
	if versions(r) != "cryptography 49.0.0" || r.Before != nil || r.After != nil || len(r.Unchecked) == 0 || len(r.Vulnerabilities) != 0 || r.Upgrades[0].Enables != 1 {
		t.Errorf("no database: %+v", r)
	}
	if r := run(all, "pqc"); len(r.PQC) == 0 {
		t.Errorf("without the plugin the plan is that of the scan: %+v", r)
	}

	f.svc.Vulns = db
	if err := vulntest.New(t).Updater(t, db).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	r = run(all)
	// 2.15.0 solves the first vulnerability of log4j and has another one.
	if v := versions(r); !strings.Contains(v, "django 3.2.5") || !strings.Contains(v, "cryptography 49.0.0") || !strings.Contains(v, "log4j-core 2.") || strings.Contains(v, "log4j-core 2.15.0") {
		t.Errorf("upgrades: %s", v)
	}
	if r.Before.Critical == 0 || r.After.Critical != 0 || r.After.High != 0 || len(r.Left) != 0 {
		t.Errorf("before %+v, after %+v, left %+v", r.Before, r.After, r.Left)
	}
	for _, v := range r.Vulnerabilities {
		if v.Change != "resolved" || v.Cause != "components" {
			t.Errorf("%+v", v)
		}
	}
	r = run(api.SimulationRequest{Upgrades: []api.Upgrade{{Component: "log4j-core", Version: "2.15.0"}}})
	if u := r.Upgrades[0]; u.Resolves == 0 || r.After.Critical == 0 {
		t.Errorf("not enough: %+v, %+v", u, r.After)
	}
	if _, err := f.svc.Simulate(ctx, f.project.ID, raw, nil, pqc.Context{}, api.SimulationRequest{Upgrades: []api.Upgrade{{Component: "none", Version: "1"}}}); !errors.Is(err, simulate.ErrRequest) {
		t.Errorf("%v", err)
	}
	if _, err := f.svc.Simulate(ctx, f.project.ID, []byte("x"), nil, pqc.Context{}, all); err == nil {
		t.Error("damaged result accepted")
	}
	// Nothing was saved.
	if n := len(f.scans()); n != 1 {
		t.Errorf("%d scans", n)
	}
}
