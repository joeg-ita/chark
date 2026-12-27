package engine_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestMatch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "requirements.txt")
	if err := os.WriteFile(file, []byte("flask==3.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := app.NewPlugins()
	if err := app.Activate(reg, config.Default(), app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	e := app.NewEngine(reg, config.Default(), slog.Default())
	s, err := e.Run(context.Background(), engine.Options{Target: file, Match: func(_ context.Context, s *model.Scan) error {
		for _, c := range s.Components {
			if c.Name == "flask" {
				s.Vulnerabilities = append(s.Vulnerabilities, &model.Vulnerability{ID: "B", Severity: model.SeverityLow}, &model.Vulnerability{ID: "A", Severity: model.SeverityLow},
					&model.Vulnerability{ID: "C", Severity: model.SeverityHigh})
			}
		}
		return nil
	}})
	if err != nil || len(s.Vulnerabilities) != 3 || s.Vulnerabilities[0].ID != "C" || s.Vulnerabilities[1].ID != "A" {
		t.Errorf("%+v, %v", s, err)
	}
	broken := errors.New("broken")
	if _, err := e.Run(context.Background(), engine.Options{Target: file, Match: func(context.Context, *model.Scan) error { return broken }}); !errors.Is(err, broken) {
		t.Errorf("%v", err)
	}
}
