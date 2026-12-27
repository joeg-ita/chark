// Package sarif writes the vulnerabilities as SARIF 2.1.0, the format of code scanning tools.
package sarif

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "sarif"

// Format handled.
const Format = "sarif"

// Factory creates the reporter.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return reporter{}, nil
}

type reporter struct{}

func (reporter) Name() string      { return Name }
func (reporter) Offline() bool     { return true }
func (reporter) Formats() []string { return []string{Format} }

type (
	document struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	run struct {
		Tool        tool         `json:"tool"`
		Invocations []invocation `json:"invocations"`
		Results     []result     `json:"results"`
	}
	tool struct {
		Driver driver `json:"driver"`
	}
	driver struct {
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		URI     string `json:"informationUri"`
		Rules   []rule `json:"rules"`
	}
	rule struct {
		ID         string         `json:"id"`
		Short      text           `json:"shortDescription"`
		HelpURI    string         `json:"helpUri,omitempty"`
		Config     level          `json:"defaultConfiguration"`
		Properties ruleProperties `json:"properties"`
	}
	ruleProperties struct {
		Tags []string `json:"tags"`
		// SecuritySeverity is a score as a string: GitHub takes the severity from it.
		SecuritySeverity string `json:"security-severity,omitempty"`
	}
	text struct {
		Text string `json:"text"`
	}
	level struct {
		Level string `json:"level"`
	}
	invocation struct {
		Successful    bool           `json:"executionSuccessful"`
		Notifications []notification `json:"toolExecutionNotifications,omitempty"`
	}
	notification struct {
		Level   string `json:"level"`
		Message text   `json:"message"`
	}
	result struct {
		RuleID       string            `json:"ruleId"`
		RuleIndex    int               `json:"ruleIndex"`
		Level        string            `json:"level"`
		Message      text              `json:"message"`
		Locations    []location        `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
		Suppressions []suppression     `json:"suppressions,omitempty"`
	}
	suppression struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	}
	location struct {
		Physical physical `json:"physicalLocation"`
	}
	physical struct {
		Artifact artifact `json:"artifactLocation"`
		Region   region   `json:"region"`
	}
	artifact struct {
		URI string `json:"uri"`
	}
	region struct {
		StartLine int `json:"startLine"`
	}
)

func (reporter) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	r := run{Tool: tool{driver{Name: s.Metadata.Tool.Name, Version: s.Metadata.Tool.Version, URI: "https://github.com/joeg-ita/chark", Rules: []rule{}}},
		Invocations: []invocation{{Successful: true}}, Results: []result{}}
	notify := func(m string) {
		n := &r.Invocations[0].Notifications
		*n = append(*n, notification{"warning", text{m}})
	}
	if s.Metadata.VulnDB == nil { // no results must not look like no vulnerabilities
		notify("the vulnerabilities were not looked for")
	}
	for _, x := range s.Metadata.Warnings {
		m := x.Message
		if x.Location != "" {
			m = x.Location + ": " + m
		}
		notify(m)
	}
	comps := map[string]*model.Component{}
	for _, c := range s.Components {
		comps[c.ID] = c
	}
	for i, v := range s.Vulnerabilities {
		title := v.Summary
		if title == "" {
			title = v.ID
		}
		r.Tool.Driver.Rules = append(r.Tool.Driver.Rules, rule{ID: v.ID, Short: text{title}, HelpURI: v.URL, Config: level{levelOf(v.Severity)},
			Properties: ruleProperties{Tags: append([]string{"security", "vulnerability"}, v.CWEs...), SecuritySeverity: score(v)}})
		for _, a := range v.Affects {
			if c := comps[a.Component]; c != nil {
				r.Results = append(r.Results, finding(i, v, a, c))
			}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(document{"https://json.schemastore.org/sarif-2.1.0.json", "2.1.0", []run{r}})
}

func finding(index int, v *model.Vulnerability, a model.Affected, c *model.Component) result {
	name := c.Name
	if c.Group != "" {
		name = c.Group + ":" + name
	}
	msg := strings.TrimSpace(name+" "+c.Version) + " is affected by " + v.ID + " (" + v.Severity + ")"
	if v.Summary != "" {
		msg += ": " + strings.TrimRight(v.Summary, ".")
	}
	if v.Exploited != nil {
		msg += ". It is known to be exploited"
	}
	if len(a.Fixed) > 0 {
		msg += ". Fixed in " + strings.Join(a.Fixed, ", ")
	}
	res := result{RuleID: v.ID, RuleIndex: index, Level: levelOf(v.Severity), Message: text{msg + "."}, Locations: []location{}}
	if c.Scope == model.ScopeExcluded {
		res.Level, res.Message.Text = "note", res.Message.Text+" Only used for development."
	}
	if d := a.Describe(); a.Dismissed() {
		res.Suppressions = []suppression{{"external", strings.TrimSpace(d + ". " + a.Assessment.Statement)}}
	} else if d != "" {
		res.Message.Text += " Status: " + d + "."
	}
	place := ""
	for i, l := range c.Locations {
		if i == 0 {
			place = l
		}
		if i == 10 { // the first is what the tools show
			break
		}
		res.Locations = append(res.Locations, location{physical{artifact{(&url.URL{Path: l}).String()}, region{1}}})
	}
	// Without the version, so that an update that does not fix it is the same finding.
	h := sha256.Sum256(fmt.Appendf(nil, "%q %q %q", v.ID, name, place))
	res.Fingerprints = map[string]string{"charkVulnerability/v1": hex.EncodeToString(h[:16])}
	return res
}

func levelOf(severity string) string {
	switch severity {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityLow:
		return "note"
	}
	return "warning"
}

// score agrees with the severity, which may come from an advisory and not from the CVSS.
func score(v *model.Vulnerability) string {
	for _, c := range v.CVSS {
		if c.Severity() == v.Severity {
			return fmt.Sprintf("%.1f", c.Score)
		}
	}
	return map[string]string{model.SeverityCritical: "9.0", model.SeverityHigh: "7.0", model.SeverityMedium: "4.0", model.SeverityLow: "0.1"}[v.Severity]
}
