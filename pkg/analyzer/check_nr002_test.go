package analyzer

import (
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func selecting(namespace, name string, labels map[string]string) networkingv1.NetworkPolicy {
	p := policy(namespace, name)
	p.Spec.PodSelector = metav1.LabelSelector{MatchLabels: labels}
	return p
}

func withTypes(p networkingv1.NetworkPolicy, types ...networkingv1.PolicyType) networkingv1.NetworkPolicy {
	p.Spec.PolicyTypes = types
	return p
}

func TestMissingIngressDefaultDenyCheck(t *testing.T) {
	allowAllIngress := policy("shop", "allow-all")
	allowAllIngress.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}

	tests := []struct {
		name     string
		policies []networkingv1.NetworkPolicy
		want     bool
	}{
		{
			name:     "catch-all with policyTypes [Ingress] covers the namespace",
			policies: []networkingv1.NetworkPolicy{withTypes(policy("shop", "deny"), networkingv1.PolicyTypeIngress)},
			want:     false,
		},
		{
			name:     "catch-all with policyTypes omitted still means Ingress",
			policies: []networkingv1.NetworkPolicy{policy("shop", "deny")},
			want:     false,
		},
		{
			name:     "egress-only catch-all does not cover ingress",
			policies: []networkingv1.NetworkPolicy{withTypes(policy("shop", "deny-egress"), networkingv1.PolicyTypeEgress)},
			want:     true,
		},
		{
			name:     "a policy selecting only some pods is not a catch-all",
			policies: []networkingv1.NetworkPolicy{selecting("shop", "api-only", map[string]string{"app": "api"})},
			want:     true,
		},
		{
			name:     "catch-all that allows all ingress still counts (NR004 flags the rule)",
			policies: []networkingv1.NetworkPolicy{allowAllIngress},
			want:     false,
		},
		{
			name:     "no policies at all is left to NR001",
			policies: nil,
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{
				NetworkPolicies: tt.policies,
				Workloads:       []Workload{workload("shop", "api")},
			}
			got := missingIngressDefaultDenyCheck{}.Run(in)

			if flagged := len(got) == 1; flagged != tt.want {
				t.Fatalf("flagged = %v, want %v (findingds: %+v)", flagged, tt.want, got)
			}
			if tt.want && (got[0].CheckID != "NR002" || got[0].Namespace != "shop" || got[0].Remediation == "") {
				t.Errorf("unexpected finding: %+v", got[0])
			}
		})
	}

}
