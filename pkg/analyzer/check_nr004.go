package analyzer

import (
	"fmt"
	"net/netip"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
)

type allowAllRuleCheck struct{}

func (allowAllRuleCheck) ID() string           { return "NR004" }
func (allowAllRuleCheck) Title() string        { return "Allow-all rule" }
func (allowAllRuleCheck) Severity() Severity   { return SeverityHigh }
func (allowAllRuleCheck) DefaultEnabled() bool { return true }
func (allowAllRuleCheck) Description() string {
	return "A rule in this NetworkPolicy allows traffic from (or to) everything. The pods may look protected, but this rule opens them back up."
}

func (c allowAllRuleCheck) Run(in Input) []Finding {
	var findings []Finding

	for i := range in.NetworkPolicies {
		p := &in.NetworkPolicies[i]
		ingress, egress := policyTypes(p)

		if ingress {
			for j, rule := range p.Spec.Ingress {
				if reason, ok := allowAllReason(rule.From, dirIngress); ok {
					findings = append(findings, c.finding(p, "ingress", j, reason, rule.Ports))
				}
			}
		}
		if egress {
			for j, rule := range p.Spec.Egress {
				if reason, ok := allowAllReason(rule.To, dirEgress); ok {
					findings = append(findings, c.finding(p, "egress", j, reason, rule.Ports))
				}
			}
		}
	}
	return findings
}

func (c allowAllRuleCheck) finding(p *networkingv1.NetworkPolicy, dir string, index int, reason string, ports []networkingv1.NetworkPolicyPort) Finding {
	f := newFinding(c)
	f.Namespace = p.Namespace
	f.ResourceKind = KindNetworkPolicy
	f.ResourceName = p.Name
	f.Message = fmt.Sprintf("policy %q: spec.%s[%d] %s (%s)", p.Name, dir, index, reason, describePorts(ports))
	f.Recommendation = "Replace it with specific peers: a podSelector, a namespaceSelector for the namespaces you trust, or narrow ipBlock ranges."
	return f
}

func describePorts(ports []networkingv1.NetworkPolicyPort) string {
	if len(ports) == 0 {
		return "all ports"
	}
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		proto := "TCP"
		if port.Protocol != nil {
			proto = string(*port.Protocol)
		}
		switch {
		case port.Port == nil:
			parts = append(parts, proto+"/any")
		case port.EndPort != nil:
			parts = append(parts, fmt.Sprintf("%s/%s-%d", proto, port.Port.String(), *port.EndPort))
		default:
			parts = append(parts, proto+"/"+port.Port.String())
		}
	}
	return strings.Join(parts, ", ")
}

func allowAllReason(peers []networkingv1.NetworkPolicyPeer, dir direction) (string, bool) {
	if len(peers) == 0 {
		if dir == dirIngress {
			return `has no "from", so it allows traffic from every source`, true
		}
		return `has no "to", so it allows traffic to every destination`, true
	}

	for i, peer := range peers {
		if isEmptySelector(peer.NamespaceSelector) && (peer.PodSelector == nil || isEmptySelector(peer.PodSelector)) {
			return fmt.Sprintf("peer %d selects every namespace (namespaceSelector: {}) and every pod in them", i), true
		}
		if dir == dirIngress && allowsAnyIP(peer) {
			return fmt.Sprintf("peer %d allows ipBlock %s with no except, so it allows traffic from any IP address", i, peer.IPBlock.CIDR), true
		}
	}
	return "", false
}

func isAnyCIDR(cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	return err == nil && prefix.Bits() == 0
}

func allowsAnyIP(peer networkingv1.NetworkPolicyPeer) bool {
	return peer.IPBlock != nil && isAnyCIDR(peer.IPBlock.CIDR) && len(peer.IPBlock.Except) == 0
}
