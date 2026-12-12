package analyzer

import (
	"slices"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

func TestMissingEgressDefaultDenyCheck(t *testing.T) {
	emptyEgress := policy("shop", "deny")
	emptyEgress.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{}

	tests := []struct {
		name     string
		policies []networkingv1.NetworkPolicy
		want     bool
	}{
		{"catch-all with policyTypes [Egress] covers the namespace", []networkingv1.NetworkPolicy{withTypes(policy("shop", "deny-egress"),
			networkingv1.PolicyTypeEgress)}, false},
		{"catch-all with [Ingress, Egress] covers it", []networkingv1.NetworkPolicy{withTypes(policy("shop", "deny-all"), networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress)}, false},
		{"catch-all with egress rules and policyTypes omitted implies Egress", []networkingv1.NetworkPolicy{withEgress(networkingv1.NetworkPolicyEgressRule{})}, false},
		{"ingress-only default-deny does not cover egress", []networkingv1.NetworkPolicy{policy("shop", "deny")}, true},
		{"egress: [] with policyTypes omitted does not imply Egress", []networkingv1.NetworkPolicy{emptyEgress}, true},
		{"a policy selecting only some pods is not a catch-all", []networkingv1.NetworkPolicy{withTypes(selecting("shop", "api-only", map[string]string{"app": "api"}), networkingv1.PolicyTypeEgress)}, true},
		{"no policies at all is left to NR001", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{NetworkPolicies: tt.policies, Workloads: []Workload{workload("shop", "api")}}
			got := missingEgressDefaultDenyCheck{}.Run(in)

			if flagged := len(got) == 1; flagged != tt.want {
				t.Fatalf("flagged = %v, want %v (findings: %+v)",
					flagged, tt.want, got)
			}
			if tt.want && (got[0].CheckID != "NR006" || got[0].Namespace !=
				"shop" || got[0].Remediation == "") {
				t.Errorf("unexpected finding: %+v", got[0])
			}
		})
	}
}

func TestMissingEgressDefaultDenyIsOptIn(t *testing.T) {
	in := Input{
		NetworkPolicies: []networkingv1.NetworkPolicy{policy("shop", "deny")},
		Workloads:       []Workload{workload("shop", "api")},
	}
	hasNR006 := func(fs []Finding) bool {
		return slices.ContainsFunc(fs, func(f Finding) bool {
			return f.CheckID ==
				"NR006"
		})
	}

	off, err := Analyze(in, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if hasNR006(off) {
		t.Error("NR006 ran with default options; it should be opt-in")
	}

	on, err := Analyze(in, Options{EnabledChecks: []string{"NR006"}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasNR006(on) {
		t.Error("NR006 did not run with --enable-checks NR006")
	}
}

func TestDefaultDenyEgressYAML(t *testing.T) {
	var p networkingv1.NetworkPolicy
	if err := yaml.UnmarshalStrict([]byte(defaultDenyEgressYAML("shop")), &p); err !=
		nil {
		t.Fatalf("remediation is not valid YAML: %v", err)
	}
	if p.Name != "default-deny-egress" || p.Namespace != "shop" {
		t.Errorf("got name=%q namespace=%q", p.Name, p.Namespace)
	}
	if !isolatesAllPods([]networkingv1.NetworkPolicy{p}, dirEgress) {
		t.Error("remediation does not isolate all pods for egress")
	}
	if len(p.Spec.Egress) != 1 || len(p.Spec.Egress[0].Ports) != 2 {
		t.Errorf("want one rule allowing DNS on UDP and TCP 53, got %+v",
			p.Spec.Egress)
	}
	if got := (allowAllRuleCheck{}).Run(Input{NetworkPolicies: []networkingv1.NetworkPolicy{p}}); len(got) != 0 {
		t.Errorf("our own fix trips NR004: %+v", got)
	}
}
