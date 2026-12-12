package analyzer

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func withIngress(rules ...networkingv1.NetworkPolicyIngressRule) networkingv1.NetworkPolicy {
	p := policy("shop", "test")
	p.Spec.Ingress = rules
	return p
}

func withEgress(rules ...networkingv1.NetworkPolicyEgressRule) networkingv1.NetworkPolicy {
	p := policy("shop", "test")
	p.Spec.Egress = rules
	return p
}

func TestAllowAllRuleCheck(t *testing.T) {
	everything := &metav1.LabelSelector{}
	frontend := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}}
	monitoring := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "monitoring"}}
	port8080 := intstr.FromInt32(8080)

	from := func(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyIngressRule {
		return networkingv1.NetworkPolicyIngressRule{From: peers}
	}
	to := func(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyEgressRule {
		return networkingv1.NetworkPolicyEgressRule{To: peers}
	}
	ipBlock := func(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
		return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
	}

	tests := []struct {
		name   string
		policy networkingv1.NetworkPolicy
		want   string // substring of the message; "" means no finding
	}{
		{"default-deny has no rules to flag", policy("shop", "test"), ""},
		{"ingress rule with no from", withIngress(from()), `spec.ingress[0] has no "from"`},
		{"no from but port-restricted still allows every source", withIngress(networkingv1.NetworkPolicyIngressRule{
			Ports: []networkingv1.NetworkPolicyPort{{Port: &port8080}},
		}), "(TCP/8080)"},
		{"specific pod peer is fine", withIngress(from(networkingv1.NetworkPolicyPeer{PodSelector: frontend})), ""},
		{"namespaceSelector {} with no podSelector", withIngress(from(networkingv1.NetworkPolicyPeer{NamespaceSelector: everything})), "peer 0 selects every namespace"},
		{"namespaceSelector {} with podSelector {}", withIngress(from(networkingv1.NetworkPolicyPeer{NamespaceSelector: everything, PodSelector: everything})), "selects every namespace"},
		{"namespaceSelector {} narrowed by a podSelector is fine", withIngress(from(networkingv1.NetworkPolicyPeer{NamespaceSelector: everything, PodSelector: monitoring})), ""},
		{"ingress from 0.0.0.0/0", withIngress(from(ipBlock("0.0.0.0/0"))), "ipBlock 0.0.0.0/0"},
		{"ingress from ::/0", withIngress(from(ipBlock("::/0"))), "ipBlock ::/0"},
		{"0.0.0.0/0 with except is not allow-all", withIngress(from(ipBlock("0.0.0.0/0", "10.0.0.0/8"))), ""},
		{"rule index points at the bad rule", withIngress(from(networkingv1.NetworkPolicyPeer{PodSelector: frontend}), from()), "spec.ingress[1]"},
		{"egress rule with no to", withEgress(to()), `spec.egress[0] has no "to"`},
		{"egress to 0.0.0.0/0 is left to NR005", withEgress(to(ipBlock("0.0.0.0/0"))), ""},
		{"egress rules ignored when policyTypes is [Ingress]", withTypes(withEgress(to()), networkingv1.PolicyTypeIngress), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := allowAllRuleCheck{}.Run(Input{NetworkPolicies: []networkingv1.NetworkPolicy{tt.policy}})

			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no findings, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			if got[0].CheckID != "NR004" || got[0].ResourceName != "test" || !strings.Contains(got[0].Message, tt.want) {
				t.Errorf("unexpected finding: %+v\nwant message containing  %q", got[0], tt.want)
			}
		})
	}
}

func TestDescribePorts(t *testing.T) {
	udp := corev1.ProtocolUDP
	p53 := intstr.FromInt32(53)
	p8080 := intstr.FromInt32(8080)
	named := intstr.FromString("http")
	p32000 := intstr.FromInt32(32000)
	end := int32(32768)

	tests := []struct {
		name  string
		ports []networkingv1.NetworkPolicyPort
		want  string
	}{
		{"no ports means every port", nil, "all ports"},
		{"protocol defaults to TCP", []networkingv1.NetworkPolicyPort{{Port: &p8080}}, "TCP/8080"},
		{"several ports, UDP set explicitly", []networkingv1.NetworkPolicyPort{{Port: &p8080}, {Protocol: &udp, Port: &p53}}, "TCP/8080, UDP/53"},
		{"named port", []networkingv1.NetworkPolicyPort{{Port: &named}}, "TCP/http"},
		{"protocol with no port means any port", []networkingv1.NetworkPolicyPort{{Protocol: &udp}}, "UDP/any"},
		{"port range", []networkingv1.NetworkPolicyPort{{Port: &p32000, EndPort: &end}}, "TCP/32000-32768"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describePorts(tt.ports); got != tt.want {
				t.Errorf("describePorts() = %q, want %q", got, tt.want)
			}
		})
	}
}
