package analyzer

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

func workload(namespace, name string) Workload {
	return Workload{Kind: "Deployment", Name: name, Namespace: namespace}
}

func TestNoPoliciesCheck(t *testing.T) {
	tests := []struct {
		name           string
		in             Input
		wantNamespaces []string
	}{
		{
			name: "workloads and no policies is flagged",
			in: Input{
				Namespaces: []corev1.Namespace{ns("payments")},
				Workloads:  []Workload{workload("payments", "api")},
			},
			wantNamespaces: []string{"payments"},
		},
		{
			name: "a policy in the namespace means no finding",
			in: Input{
				Namespaces:      []corev1.Namespace{ns("shop")},
				NetworkPolicies: []networkingv1.NetworkPolicy{policy("shop", "deny-all")},
				Workloads:       []Workload{workload("shop", "api")},
			},
		},
		{
			name: "empty namespace is not flagged",
			in:   Input{Namespaces: []corev1.Namespace{ns("empty")}},
		},
		{
			name: "a policy in another namespace does not count",
			in: Input{
				Namespaces:      []corev1.Namespace{ns("a"), ns("b")},
				NetworkPolicies: []networkingv1.NetworkPolicy{policy("a", "deny-all")},
				Workloads:       []Workload{workload("b", "api")},
			},
			wantNamespaces: []string{"b"},
		},
		{
			name: "findings come out sorted by namespace",
			in: Input{
				Workloads: []Workload{workload("c", "x"), workload("a", "y"), workload("b", "z")},
			},
			wantNamespaces: []string{"a", "b", "c"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := noPoliciesCheck{}.Run(tt.in)

			if len(got) != len(tt.wantNamespaces) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tt.wantNamespaces), got)
			}
			for i, f := range got {
				if f.Namespace != tt.wantNamespaces[i] {
					t.Errorf("finding %d: namespace %q, want %q", i, f.Namespace, tt.wantNamespaces[i])
				}
				if f.CheckID != "NR001" || f.Severity != SeverityHigh || f.ResourceKind != "Namespace" {
					t.Errorf("finding %d: got %s/%s/%s, want NR001/high/Namespace", i, f.CheckID, f.Severity, f.ResourceKind)
				}
			}
		})
	}
}

func TestDefaultDenyIngressYAML(t *testing.T) {
	var p networkingv1.NetworkPolicy
	if err := yaml.UnmarshalStrict([]byte(defaultDenyIngressYAML("shop")), &p); err != nil {
		t.Fatalf("remediation is not valid YAML: %v", err)
	}
	if p.Kind != "NetworkPolicy" || p.Name != "default-deny-ingress" || p.Namespace != "shop" {
		t.Errorf("got kind=%q name=%q namespace=%q", p.Kind, p.Name, p.Namespace)
	}
	if len(p.Spec.PolicyTypes) != 1 || p.Spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress {
		t.Errorf("policyTypes = %v, want [Ingress]", p.Spec.PolicyTypes)
	}
	if !isEmptySelector(&p.Spec.PodSelector) {
		t.Errorf("podSelector should be {} (all pods)")
	}
}
