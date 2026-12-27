package server

import (
	"testing"

	"github.com/joeg-ita/chark/internal/store"
)

func TestScanVulnerabilities(t *testing.T) {
	sc := store.Scan{Options: []byte("{}")}
	if v, err := toScan(sc); err != nil || v.Vulnerabilities != nil {
		t.Errorf("not looked for: %+v, %v", v.Vulnerabilities, err)
	}
	sc.Vulnerabilities = []byte(`{"critical":2,"unchecked":["npm"]}`)
	if v, err := toScan(sc); err != nil || v.Vulnerabilities.Critical != 2 || len(v.Vulnerabilities.Unchecked) != 1 {
		t.Errorf("%+v, %v", v.Vulnerabilities, err)
	}
	sc.Vulnerabilities = []byte("x")
	if _, err := toScan(sc); err == nil {
		t.Error("broken data accepted")
	}
}
