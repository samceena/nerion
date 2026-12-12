package analyzer

import (
	"fmt"
)

type missingEgressDefaultDenyCheck struct{}

func (missingEgressDefaultDenyCheck) ID() string           { return "NR006" }
func (missingEgressDefaultDenyCheck) Title() string        { return "Missing egress default-deny" }
func (missingEgressDefaultDenyCheck) Severity() Severity   { return SeverityLow }
func (missingEgressDefaultDenyCheck) DefaultEnabled() bool { return false }
func (missingEgressDefaultDenyCheck) Description() string {
	return "Pods in this namespace can open connections to anywhere, because no policy denies egress by default. Off by default, since many teams control egress elsewhere (a cloud firewall or an egress gateway)."
}

func (c missingEgressDefaultDenyCheck) Run(in Input) []Finding {
	var findings []Finding
	views := groupByNamespace(in)
	for _, name := range sortedNamespaceNames(views) {
		v := views[name]
		if len(v.Policies) == 0 || isolatesAllPods(v.Policies, dirEgress) {
			continue
		}
		f := newFinding(c)
		f.Namespace = name
		f.ResourceKind = KindNamespace
		f.ResourceName = name
		f.Message = fmt.Sprintf("namespace %q has %d NetworkPolicy object(s) but no egress default-deny", name, len(v.Policies))
		f.Recommendation = "Add a default-deny egress policy. It must still allow DNS, or pods can't resolve any names; the example allows DNS to kube-dns."
		f.Remediation = defaultDenyEgressYAML(name)
		findings = append(findings, f)
	}
	return findings
}
