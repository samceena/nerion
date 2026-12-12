package analyzer

import (
	"fmt"
	"slices"
)

type egressToInternetCheck struct{}

func (egressToInternetCheck) ID() string           { return "NR005" }
func (egressToInternetCheck) Title() string        { return "Egress to the whole internet" }
func (egressToInternetCheck) Severity() Severity   { return SeverityMedium }
func (egressToInternetCheck) DefaultEnabled() bool { return true }
func (egressToInternetCheck) Description() string {
	return "An egress rule allows traffic to any IP address (0.0.0.0/0 or ::/0) with no exceptions. That includes private ranges inside your network and the cloud metadata endpoint, which can hand out credentials."
}

func (c egressToInternetCheck) Run(in Input) []Finding {
	var findings []Finding

	for i := range in.NetworkPolicies {
		p := &in.NetworkPolicies[i]
		if _, egress := policyTypes(p); !egress {
			continue
		}
		for j, rule := range p.Spec.Egress {
			k := slices.IndexFunc(rule.To, allowsAnyIP)
			if k < 0 {
				continue
			}
			f := newFinding(c)
			f.Namespace = p.Namespace
			f.ResourceKind = KindNetworkPolicy
			f.ResourceName = p.Name
			f.Message = fmt.Sprintf("policy %q: spec.egress[%d] peer %d allows ipBlock %s with no except, so it can reach any IP address (%s)", p.Name, j, k, rule.To[k].IPBlock.CIDR, describePorts(rule.Ports))
			f.Recommendation = "Allow only the destinations these pods need, or add except entries to block your private network ranges and the cloud metadata endpoint."
			findings = append(findings, f)

		}
	}
	return findings
}
