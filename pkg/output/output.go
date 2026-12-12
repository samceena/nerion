// Package output turns findings into something to read or upload:
// a table, JSON, SARIF (for GitHub code scanning) or markdown (for PR comments).
package output

import (
	"fmt"
	"io"

	"github.com/samceena/nerion/pkg/analyzer"
)

// Format is the name of an output format, as given to --output.
type Format string

// The output formats Nerion supports.
const (
	FormatTable    Format = "table"
	FormatJSON     Format = "json"
	FormatSARIF    Format = "sarif"
	FormatMarkdown Format = "markdown"
)

// Formats lists every supported format, in the order help text shows them.
var Formats = []Format{FormatTable, FormatJSON, FormatSARIF, FormatMarkdown}

// Report holds everything a format needs to print one run.
type Report struct {
	Findings []analyzer.Finding
	// NotRun lists opt-in checks that were not turned on, e.g. NR006.
	NotRun []string
}

// ParseFormat turns a name like "json" into a Format.
// It returns an error listing the valid names if s is not one of them.
func ParseFormat(s string) (Format, error) {
	for _, f := range Formats {
		if string(f) == s {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown output format %q (want one of %v)", s, Formats)
}

// Write prints the report r to w in format f.
func Write(w io.Writer, f Format, r Report) error {
	switch f {
	case FormatTable:
		return writeTable(w, r)
	case FormatJSON:
		return writeJSON(w, r)
	case FormatMarkdown:
		return writeMarkdown(w, r)
	case FormatSARIF:
		return writeSARIF(w, r)
	default:
		return fmt.Errorf("unknown output format %q", f)
	}
}

func countBySeverity(findings []analyzer.Finding) map[analyzer.Severity]int {
	counts := make(map[analyzer.Severity]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}
