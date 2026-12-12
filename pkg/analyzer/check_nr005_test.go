package analyzer

import (
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestEgressToInternetCheck(t *testing.T) {
	backend := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "backend"}}
	port443 := intstr.FromInt32(443)

	ipBlock := func(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
		return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
	}
	to := func(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyEgressRule {
		return networkingv1.NetworkPolicyEgressRule{To: peers}
	}

	tests := []struct {
		name   string
		policy networkingv1.NetworkPolicy
		want   string
	}{
		{"egress to 0.0.0.0/0", withEgress(to(ipBlock("0.0.0.0/0"))), "peer 0 allows ipBlock 0.0.0.0/0"},
		{"egress to ::/0", withEgress(to(ipBlock("::/0"))), "ipBlock ::/0"},
		{"except makes it not the whole internet", withEgress(to(ipBlock("0.0.0.0/0", "169.254.169.254/32"))), ""},
		{"a specific range is fine", withEgress(to(ipBlock("203.0.113.0/24"))), ""},
		{"no to is NR004's job", withEgress(to()), ""},
		{"ingress from 0.0.0.0/0 is NR004's job", withIngress(networkingv1.NetworkPolicyIngressRule{
			From: []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0")},
		}), ""},
		{"egress rules ignored when policyTypes is [Ingress]", withTypes(withEgress(to(ipBlock("0.0.0.0/0"))), networkingv1.PolicyTypeIngress), ""},
		{"peer index points at the ipBlock", withEgress(to(networkingv1.NetworkPolicyPeer{PodSelector: backend}, ipBlock("0.0.0.0/0"))), "peer 1"},
		{"rule index points at the bad rule", withEgress(to(networkingv1.NetworkPolicyPeer{PodSelector: backend}), to(ipBlock("0.0.0.0/0"))), "spec.egress[1]"},
		{"one finding per rule even with two any-IP peers", withEgress(to(ipBlock("0.0.0.0/0"), ipBlock("::/0"))), "peer 0"},
		{"ports are shown", withEgress(networkingv1.NetworkPolicyEgressRule{
			To:    []networkingv1.NetworkPolicyPeer{ipBlock("0.0.0.0/0")},
			Ports: []networkingv1.NetworkPolicyPort{{Port: &port443}},
		}), "(TCP/443)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := egressToInternetCheck{}.Run(Input{NetworkPolicies: []networkingv1.NetworkPolicy{tt.policy}})

			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no findings, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			if got[0].CheckID != "NR005" || got[0].Severity != SeverityMedium || !strings.Contains(got[0].Message, tt.want) {
				t.Errorf("unexpected finding: %+v\nwant message  containing %q", got[0], tt.want)
			}
		})
	}
}
