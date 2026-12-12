package analyzer

import (
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func workloadWithLabels(namespace, name string, labels map[string]string) Workload {
	w := workload(namespace, name)
	w.PodLabels = labels
	return w
}

func TestPolicySelectsNoPodsCheck(t *testing.T) {
	payments := workloadWithLabels("shop", "payments", map[string]string{"app": "payments", "tier": "backend"})

	withExpressions := policy("shop", "backend-only")
	withExpressions.Spec.PodSelector = metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend"}},
		},
	}

	invalid := policy("shop", "broken")
	invalid.Spec.PodSelector = metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "app", Operator: "NotAnOperator", Values: []string{"x"}},
		},
	}

	tests := []struct {
		name      string
		policies  []networkingv1.NetworkPolicy
		workloads []Workload
		want      []string // names of policies that should be flagged
	}{
		{
			name:      "selector matching a workload is fine",
			policies:  []networkingv1.NetworkPolicy{selecting("shop", "ok", map[string]string{"app": "payments"})},
			workloads: []Workload{payments},
		},
		{
			name:      "label typo is flagged",
			policies:  []networkingv1.NetworkPolicy{selecting("shop", "typo", map[string]string{"app": "payment"})},
			workloads: []Workload{payments},
			want:      []string{"typo"},
		},
		{
			name:      "empty podSelector is never flagged",
			policies:  []networkingv1.NetworkPolicy{policy("shop", "default-deny")},
			workloads: []Workload{payments},
		},
		{
			name:      "matchExpressions that match nothing are flagged",
			policies:  []networkingv1.NetworkPolicy{withExpressions},
			workloads: []Workload{payments},
			want:      []string{"backend-only"},
		},
		{
			name:     "namespace with no workloads is skipped (we can't know)",
			policies: []networkingv1.NetworkPolicy{selecting("shop", "typo", map[string]string{"app": "payment"})},
		},
		{
			name:      "a matching workload in another namespace does not count",
			policies:  []networkingv1.NetworkPolicy{selecting("shop", "elsewhere", map[string]string{"app": "payments"})},
			workloads: []Workload{workloadWithLabels("shop", "web", map[string]string{"app": "web"}), workloadWithLabels("other", "payments", map[string]string{"app": "payments"})},
			want:      []string{"elsewhere"},
		},
		{
			name:      "invalid selector is skipped, not flagged or crashed",
			policies:  []networkingv1.NetworkPolicy{invalid},
			workloads: []Workload{payments},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policySelectsNoPodsCheck{}.Run(Input{NetworkPolicies: tt.policies, Workloads: tt.workloads})

			var names []string
			for _, f := range got {
				names = append(names, f.ResourceName)
				if f.CheckID != "NR003" || f.ResourceKind != KindNetworkPolicy {
					t.Errorf("unexpected finding: %+v", f)
				}
			}
			if len(names) != len(tt.want) {
				t.Fatalf("flagged %v, want %v", names, tt.want)
			}
			for i := range names {
				if names[i] != tt.want[i] {
					t.Errorf("flagged %v, want %v", names, tt.want)
				}
			}
		})
	}
}
