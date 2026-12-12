package analyzer

import (
	"fmt"
	"log/slog"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type policySelectsNoPodsCheck struct{}

func (policySelectsNoPodsCheck) ID() string           { return "NR003" }
func (policySelectsNoPodsCheck) Title() string        { return "Policy selects no pods" }
func (policySelectsNoPodsCheck) Severity() Severity   { return SeverityLow }
func (policySelectsNoPodsCheck) DefaultEnabled() bool { return true }
func (policySelectsNoPodsCheck) Description() string {
	return "This NetworkPolicy matches no pods in its namespace, usually because of a label typo. It protects nothing, and the pods it was meant for are not covered by it."
}

func (c policySelectsNoPodsCheck) Run(in Input) []Finding {
	var findings []Finding
	views := groupByNamespace(in)

	for _, name := range sortedNamespaceNames(views) {
		v := views[name]
		if len(v.Workloads) == 0 {
			continue
		}

		for i := range v.Policies {
			p := &v.Policies[i]
			if isEmptySelector(&p.Spec.PodSelector) {
				continue
			}
			matched, err := selectsAnyWorkload(p, v.Workloads)
			if err != nil {
				slog.Warn("skipping policy with an invalid podSelector", "namespace", name, "policy", p.Name, "error", err)
				continue
			}
			if matched {
				continue
			}
			f := newFinding(c)
			f.Namespace = name
			f.ResourceKind = KindNetworkPolicy
			f.ResourceName = p.Name
			f.Message = fmt.Sprintf("policy %q selects no pods: no workload in namespace %q has labels matching %q", p.Name, name, metav1.FormatLabelSelector(&p.Spec.PodSelector))
			f.Recommendation = "Check the podSelector against your pods' template labels, a typo here means the policy protects nothing."
			findings = append(findings, f)
		}
	}
	return findings
}

func selectsAnyWorkload(p *networkingv1.NetworkPolicy, worklods []Workload) (bool, error) {
	for _, w := range worklods {
		ok, err := policySelects(p, w)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}
