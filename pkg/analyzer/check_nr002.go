package analyzer

import (
	"fmt"

	networkingv1 "k8s.io/api/networking/v1"
)

type missingIngressDefaultDenyCheck struct{}

func (missingIngressDefaultDenyCheck) ID() string           { return "NR002" }
func (missingIngressDefaultDenyCheck) Title() string        { return "Missing ingress default-deny" }
func (missingIngressDefaultDenyCheck) Severity() Severity   { return SeverityMedium }
func (missingIngressDefaultDenyCheck) DefaultEnabled() bool { return true }

func (missingIngressDefaultDenyCheck) Description() string {
	return "Some pods in this namespace are not selected by any NetworkPolicy, so they still accept traffic from anywhere. A default-deny policy (podSelector: {}) closes that gap."
}

func (c missingIngressDefaultDenyCheck) Run(in Input) []Finding {
	var findings []Finding
	views := groupByNamespace(in)
	for _, name := range sortedNamespaceNames(views) {
		v := views[name]
		if len(v.Policies) == 0 || isolatesAllPods(v.Policies, dirIngress) {
			continue
		}
		f := newFinding(c)
		f.Namespace = name
		f.ResourceKind = KindNamespace
		f.ResourceName = name
		f.Message = fmt.Sprintf("namespace %q has %d NetworkPolicy object(s) but no ingress default-deny", name, len(v.Policies))
		f.Recommendation = "Add a default-deny ingress policy so pods not selected by any other policy are isolated too."
		f.Remediation = defaultDenyIngressYAML(name)
		findings = append(findings, f)
	}
	return findings
}

type direction int

const (
	dirIngress direction = iota
	dirEgress
)

func isolatesAllPods(policies []networkingv1.NetworkPolicy, dir direction) bool {
	for i := range policies {
		p := &policies[i]
		if !isEmptySelector(&p.Spec.PodSelector) {
			continue
		}
		ingress, egress := policyTypes(p)
		if (dir == dirIngress && ingress) || (dir == dirEgress && egress) {
			return true
		}
	}
	return false
}
