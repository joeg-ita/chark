package cli

import (
	"testing"
	"time"
)

func TestParseAsOf(t *testing.T) {
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2026-12-20":                "2026-12-20T23:59:59Z",
		"2026-12-27":                "2026-12-27T15:00:00Z", // so far
		"2026-12-20T10:00:00+02:00": "2026-12-20T08:00:00Z",
	} {
		if got, err := parseAsOf(in, now); err != nil || got.UTC().Format(time.RFC3339) != want {
			t.Errorf("%s: %v, %v; want %s", in, got, err, want)
		}
	}
	if got, err := parseAsOf("", now); got != nil || err != nil {
		t.Errorf("no date: %v, %v", got, err)
	}
	for _, in := range []string{"2026-12-28", "2026-12-27T15:00:01Z", "yesterday"} {
		if got, err := parseAsOf(in, now); err == nil {
			t.Errorf("%s: %v", in, got)
		}
	}
}
