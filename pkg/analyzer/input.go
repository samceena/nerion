package analyzer

import (
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
)

// Mode says where the input came from. Some checks behave differently
// for files because files may not show the whole cluster.
type Mode int

const (
	// ModeCluster means the input was read from a live cluster.
	ModeCluster Mode = iota
	// ModeFiles means the input was read from YAML files,
	// which may not include every object in the cluster.
	ModeFiles
)

// SourceLocation points to the YAML document an object came from (file mode only).
type SourceLocation struct {
	File string
	Line int
}

// Workload is anything that runs pods, such as a Deployment or a Pod.
// Nerion only needs the labels its pods carry.
type Workload struct {
	Kind      string
	Name      string
	Namespace string
	PodLabels map[string]string
	Source    SourceLocation
}

// UnevaluatedPolicy is a policy Nerion can see but does not analyze,
// for example a Calico or Cilium policy. Check NR007 reports these.
type UnevaluatedPolicy struct {
	APIVersion string
	Kind       string
	Name       string
	Namespace  string // empty for cluster-wide kinds
	Source     SourceLocation
}

// Input is everything the checks look at. Loaders build it from files
// or a cluster, so the analyzer itself never reads files or talks to a cluster.
type Input struct {
	Namespaces          []corev1.Namespace
	NetworkPolicies     []networkingv1.NetworkPolicy
	Workloads           []Workload
	Mode                Mode
	PolicySources       map[string]SourceLocation // "namespace/name" → where the policy is defined
	NamespaceSources    map[string]SourceLocation // namespace name → where it is defined
	UnevaluatedPolicies []UnevaluatedPolicy
}

// Options chooses which checks run and which namespaces are skipped.
type Options struct {
	ExcludeNamespaces []string
	DisabledChecks    []string
	EnabledChecks     []string
}

// DefaultExcludedNamespaces are the system namespaces skipped by default.
var DefaultExcludedNamespaces = []string{
	"kube-system", "kube-public", "kube-node-lease", "local-path-storage",
}

// DefaultOptions returns the options used when the user changes nothing:
// skip the system namespaces and run the default checks.
func DefaultOptions() Options {
	return Options{
		ExcludeNamespaces: append([]string(nil), DefaultExcludedNamespaces...),
	}
}
