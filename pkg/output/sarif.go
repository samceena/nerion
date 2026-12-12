package output

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/samceena/nerion/pkg/analyzer"
)

// SARIF is the format GitHub code scanning reads. Only the fields we use
// are modeled here but the full spec is much larger.
// See spec here: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
// GitHub's subset: https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	toolURL      = "https://github.com/samceena/nerion"
	checksDocURL = toolURL + "/blob/main/docs/checks.md#"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

// sarifRule describes one check and GitHub shows it on every alert.
type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifLevel     `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	Precision        string   `json:"precision"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifLevel struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

// sarifResult is one finding.
type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// writeSARIF prints r as SARIF 2.1.0 for GitHub code scanning.
func writeSARIF(w io.Writer, r Report) error {
	checks := analyzer.AllChecks()
	rules := make([]sarifRule, 0, len(checks))
	ruleIndex := make(map[string]int, len(checks))
	for i, c := range checks {
		ruleIndex[c.ID()] = i
		rules = append(rules, sarifRule{
			ID:                   c.ID(),
			Name:                 c.Title(),
			ShortDescription:     sarifText{c.Title()},
			FullDescription:      sarifText{c.Description()},
			HelpURI:              CheckDocURL(c.ID()),
			Help:                 sarifText{c.Description() + " See " + CheckDocURL(c.ID())},
			DefaultConfiguration: sarifLevel{levelFor(c.Severity())},
			Properties: sarifRuleProps{
				Tags:             []string{"security", "kubernetes", "networkpolicy"},
				Precision:        "high",
				SecuritySeverity: securitySeverity(c.Severity()),
			},
		})
	}

	results := make([]sarifResult, 0, len(r.Findings))
	seen := map[string]int{}
	for _, f := range r.Findings {
		results = append(results, sarifResult{
			RuleID:              f.CheckID,
			RuleIndex:           ruleIndex[f.CheckID],
			Level:               levelFor(f.Severity),
			Message:             sarifText{fmt.Sprintf("%s. %s", f.Message, f.Recommendation)},
			Locations:           locationsFor(f),
			PartialFingerprints: map[string]string{"nerion/v1": fingerprint(f, seen)},
		})
	}

	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "Nerion", InformationURI: toolURL, Rules: rules}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(log); err != nil {
		return fmt.Errorf("writing SARIF: %w", err)
	}
	return nil
}

// levelFor maps a severity to a SARIF level which GitHub shows as Error, Warning or Note
func levelFor(s analyzer.Severity) string {
	switch {
	case s >= analyzer.SeverityHigh:
		return "error"
	case s >= analyzer.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity gives GitHub a score it maps back to our severity:
// over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
// Info gets no score, so GitHub doesn't rank it as a security issue.
func securitySeverity(s analyzer.Severity) string {
	switch s {
	case analyzer.SeverityCritical:
		return "9.5"
	case analyzer.SeverityHigh:
		return "8.0"
	case analyzer.SeverityMedium:
		return "5.5"
	case analyzer.SeverityLow:
		return "2.0"
	default:
		return ""
	}
}

// locationsFor points at the YAML the finding came from.
func locationsFor(f analyzer.Finding) []sarifLocation {
	if f.SourceFile == "" {
		return nil
	}
	line := max(f.SourceLine, 1) // SARIF lines start at 1
	return []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
		ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(filepath.Clean(f.SourceFile))},
		Region:           sarifRegion{StartLine: line},
	}}}
}

// fingerprint identifies a finding across runs, so an alert keeps its
// identity when unrelated lines move. One policy can have several findings
// for the same check (e.g. NR004 on two rules), so repeats get "/2", "/3".
// Findings are sorted, so the numbering is the same on every run.
func fingerprint(f analyzer.Finding, seen map[string]int) string {
	key := strings.Join([]string{f.CheckID, f.Namespace, f.ResourceKind, f.ResourceName}, "/")
	seen[key]++
	if n := seen[key]; n > 1 {
		return fmt.Sprintf("%s/%d", key, n)
	}
	return key
}

// CheckDocURL returns the link to a check's section in docs/checks.md.
func CheckDocURL(id string) string {
	return checksDocURL + strings.ToLower(id)
}
