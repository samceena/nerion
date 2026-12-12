package analyzer

import (
	"fmt"
	"strings"
)

// Severity says how serious a finding is. A higher value is more serious.
type Severity int

// Severity levels, from least to most serious.
const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// String returns the severity's name in lowercase, e.g. "high".
func (s Severity) String() string {
	if s < SeverityInfo || s > SeverityCritical {
		return fmt.Sprintf("Severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity turns a name like "high" into a Severity.
// Case and surrounding spaces are ignored.
func ParseSeverity(v string) (Severity, error) {
	for i, name := range severityNames {
		if strings.EqualFold(strings.TrimSpace(v), name) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", v, strings.Join(severityNames[:], ", "))
}

// MarshalText writes the severity as its name, so JSON shows "high"
// instead of a number.
func (s Severity) MarshalText() ([]byte, error) {
	if s < SeverityInfo || s > SeverityCritical {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText reads a severity name back. It is the reverse of MarshalText.
func (s *Severity) UnmarshalText(b []byte) error {
	parsed, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// Finding is one problem a check found, in a namespace or a policy.
type Finding struct {
	CheckID        string   `json:"checkId"` // e.g. "NR001"
	Title          string   `json:"title"`
	Severity       Severity `json:"severity"`
	Namespace      string   `json:"namespace"`
	ResourceKind   string   `json:"resourceKind"` // "Namespace" or "NetworkPolicy"
	ResourceName   string   `json:"resourceName"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
	Remediation    string   `json:"remediation,omitempty"`
	SourceFile     string   `json:"sourceFile,omitempty"`
	SourceLine     int      `json:"sourceLine,omitempty"`
}

// Resource kinds used in Finding.ResourceKind.
const (
	KindNamespace     = "Namespace"
	KindNetworkPolicy = "NetworkPolicy"
)
