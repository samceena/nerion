package analyzer

// Check is one rule, for example NR001. It looks at the input and returns a finding for each problem it sees.
type Check interface {
	ID() string // e.g. "NR001"
	Title() string
	Severity() Severity
	Description() string
	DefaultEnabled() bool // false for opt-in checks like NR006
	Run(in Input) []Finding
}

// AllChecks returns every check including the opt-in ones in ID order.
func AllChecks() []Check {
	return []Check{
		noPoliciesCheck{},
		missingIngressDefaultDenyCheck{},
		policySelectsNoPodsCheck{},
		allowAllRuleCheck{},
		egressToInternetCheck{},
		missingEgressDefaultDenyCheck{},
		policyNotEvaluatedCheck{},
	}
}

func newFinding(c Check) Finding {
	return Finding{
		CheckID:  c.ID(),
		Title:    c.Title(),
		Severity: c.Severity(),
	}
}
