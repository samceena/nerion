package analyzer

import (
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
)

func TestPolicyNotEvaluatedCheck(t *testing.T) {
	src := SourceLocation{File: "policies.yaml", Line: 12}

	tests := []struct {
		name     string
		policy   UnevaluatedPolicy
		wantKind string
		wantMsg  string
	}{
		{"cluster-scoped Calico policy",
			UnevaluatedPolicy{APIVersion: "projectcalico.org/v3", Kind: "GlobalNetworkPolicy", Name: "deny-all", Source: src},
			"GlobalNetworkPolicy.projectcalico.org", "cluster-wide"},
		{"namespaced Calico policy is not mistaken for a core one",
			UnevaluatedPolicy{APIVersion: "projectcalico.org/v3", Kind: "NetworkPolicy", Name: "allow-web", Namespace: "shop", Source: src},
			"NetworkPolicy.projectcalico.org", `namespace "shop"`},
		{"Cilium policy",
			UnevaluatedPolicy{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Name: "l7-rules", Namespace: "shop", Source: src},
			"CiliumNetworkPolicy.cilium.io", `namespace "shop"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policyNotEvaluatedCheck{}.Run(Input{UnevaluatedPolicies: []UnevaluatedPolicy{tt.policy}})
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			f := got[0]
			if f.CheckID != "NR007" || f.Severity != SeverityInfo || f.ResourceKind != tt.wantKind ||
				f.Namespace != tt.policy.Namespace || f.SourceFile != src.File || f.SourceLine != src.Line ||
				!strings.Contains(f.Message, tt.wantMsg) {
				t.Errorf("unexpected finding: %+v\nwant kind %q and message containing %q", f, tt.wantKind, tt.wantMsg)
			}
		})
	}
}

func TestPolicyNotEvaluatedInAnalyze(t *testing.T) {
	in := Input{
		NetworkPolicies: []networkingv1.NetworkPolicy{policy("shop", "allow-web")},
		Workloads:       []Workload{workload("shop", "web")},
		PolicySources:   map[string]SourceLocation{"shop/allow-web": {File: "core.yaml", Line: 1}},
		UnevaluatedPolicies: []UnevaluatedPolicy{
			{APIVersion: "projectcalico.org/v3", Kind: "NetworkPolicy", Name: "allow-web", Namespace: "shop", Source: SourceLocation{File: "calico.yaml", Line: 5}},
			{APIVersion: "projectcalico.org/v3", Kind: "NetworkPolicy", Name: "allow-dns", Namespace: "kube-system"},
			{APIVersion: "projectcalico.org/v3", Kind: "GlobalNetworkPolicy", Name: "deny-all"},
		},
	}

	findings, err := Analyze(in, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	var nr007 []Finding
	for _, f := range findings {
		if f.CheckID == "NR007" {
			nr007 = append(nr007, f)
		}
	}

	if len(nr007) != 2 {
		t.Fatalf("want 2 NR007 findings (kube-system dropped, cluster-wide kept), got %d: %+v", len(nr007), nr007)
	}
	if nr007[0].ResourceName != "deny-all" {
		t.Errorf("cluster-wide policy should sort first, got %q", nr007[0].ResourceName)
	}
	if nr007[1].SourceFile != "calico.yaml" {
		t.Errorf("Calico policy points at %q, want calico.yaml (addSources must not use the core policy's location)", nr007[1].SourceFile)
	}
}
