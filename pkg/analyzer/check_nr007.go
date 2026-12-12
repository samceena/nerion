package analyzer

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

type policyNotEvaluatedCheck struct{}

func (policyNotEvaluatedCheck) ID() string           { return "NR007" }
func (policyNotEvaluatedCheck) Title() string        { return "Policy not evaluated" }
func (policyNotEvaluatedCheck) Severity() Severity   { return SeverityInfo }
func (policyNotEvaluatedCheck) DefaultEnabled() bool { return true }
func (policyNotEvaluatedCheck) Description() string {
	return "This policy is not a Kubernetes NetworkPolicy (for example Calico, Cilium, AdminNetworkPolicy or AWS). Nerion detects it but does not evaluate it yet, so it may allow or deny traffic that other findings don't account for."
}

func (c policyNotEvaluatedCheck) Run(in Input) []Finding {
	var findings []Finding
	for _, u := range in.UnevaluatedPolicies {
		kind := schema.FromAPIVersionAndKind(u.APIVersion, u.Kind).GroupKind().String()

		f := newFinding(c)
		f.Namespace = u.Namespace
		f.ResourceKind = kind
		f.ResourceName = u.Name
		f.SourceFile = u.Source.File
		f.SourceLine = u.Source.Line
		if u.Namespace == "" {
			f.Message = fmt.Sprintf("%s %q is cluster-wide and not evaluated, so findings in every namespace may be wrong", kind, u.Name)
		} else {
			f.Message = fmt.Sprintf("%s %q is not evaluated, so findings in namespace %q (NR001, NR002, NR004-NR006) may be wrong", kind, u.Name, u.Namespace)
		}
		f.Recommendation = "Review this policy alongside Nerion's findings: it can allow or deny traffic that Kubernetes NetworkPolicies don't show."
		findings = append(findings, f)
	}
	return findings
}
