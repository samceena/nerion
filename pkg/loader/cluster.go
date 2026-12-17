package loader

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samceena/nerion/pkg/analyzer"
)

// Clients holds the Kubernetes clients LoadCluster uses
type Clients struct {
	Kube      kubernetes.Interface
	Discovery discovery.DiscoveryInterface
	Metadata  metadata.Interface
}

// NewClients will connect using the usual kubeconfig rules (i.e. $KUBECONFIG or
// ~/.kube/config). An empty kubeContext means the current context.
func NewClients(kubeContext string) (Clients, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	overrides := &clientcmd.ConfigOverrides{
		CurrentContext: kubeContext,
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return Clients{}, fmt.Errorf("loading kubeconfig: %w", err)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return Clients{}, fmt.Errorf("creating Kubernetes client: %w", err)
	}
	meta, err := metadata.NewForConfig(cfg)
	if err != nil {
		return Clients{}, fmt.Errorf("creating metadata client: %w", err)
	}
	return Clients{Kube: kube, Discovery: kube.Discovery(), Metadata: meta}, nil
}

// LoadCluster reads a live cluster into an input.
// Also, an empty namespace means all namespaces.
func LoadCluster(ctx context.Context, c Clients, namespace string) (analyzer.Input, error) {
	namespaces, err := listNamespaces(ctx, c.Kube, namespace)
	if err != nil {
		return analyzer.Input{}, err
	}
	policies, err := c.Kube.NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return analyzer.Input{}, fmt.Errorf("listing NetworkPolicies: %w", err)
	}
	pods, err := c.Kube.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return analyzer.Input{}, fmt.Errorf("listing pods: %w", err)
	}
	unevaluated := ListUnevaluated(ctx, c.Discovery, c.Metadata, namespace)
	return FromCluster(namespaces, policies.Items, pods.Items, unevaluated), nil
}

func listNamespaces(ctx context.Context, kube kubernetes.Interface, namespace string) ([]corev1.Namespace, error) {
	if namespace != "" {
		ns, err := kube.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("getting namespace %q: %w", namespace, err)
		}
		return []corev1.Namespace{*ns}, nil
	}
	list, err := kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing namespaces: %w", err)
	}
	return list.Items, nil
}

// FromCluster builds an Input from objects already read from a cluster.
// The CLI and the operator both use it, so they count workloads the same way.
func FromCluster(namespaces []corev1.Namespace, policies []networkingv1.NetworkPolicy, pods []corev1.Pod, unevaluated []analyzer.UnevaluatedPolicy) analyzer.Input {
	in := analyzer.Input{
		Mode:                analyzer.ModeCluster,
		Namespaces:          namespaces,
		NetworkPolicies:     policies,
		UnevaluatedPolicies: unevaluated,
	}
	for _, p := range pods {
		if !policyApplies(p) {
			continue
		}
		in.Workloads = append(in.Workloads, analyzer.Workload{
			Kind:      "Pod",
			Name:      p.Name,
			Namespace: p.Namespace,
			PodLabels: p.Labels,
		})
	}
	return in
}

// policyApplies reports whether NetworkPolicy normally affects a pod. Two kinds
// of pod are skipped:
//
//   - hostNetwork pods use the node's own network and IP instead of a pod IP.
//     They are mostly system pods like kube-proxy, CNI agents and
//     node-exporter. How NetworkPolicy treats them depends on the network
//     plugin, and most plugins ignore them. See
//     https://kubernetes.io/docs/concepts/services-networking/network-policies/#networkpolicy-and-hostnetwork-pods
//   - Finished pods (in Succeeded or Failed phase), like a Job pod
//     no longer running so they send and receive no traffic. See
//     https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/#pod-phase
func policyApplies(p corev1.Pod) bool {
	if p.Spec.HostNetwork {
		return false
	}
	return p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed
}

// ListUnevaluated finds the non-core policy kinds the cluster serves (Calico,
// Cilium, AdminNetworkPolicy, etc.) and lists their objects by name only, for NR007.
// An empty namespace means all namespaces. Problems are logged, not returned,
// a forbidden list or a broken API group should not stop the analysis.
func ListUnevaluated(ctx context.Context, disco discovery.DiscoveryInterface, meta metadata.Interface, namespace string) []analyzer.UnevaluatedPolicy {
	resources, err := disco.ServerPreferredResources()
	if err != nil {
		slog.Warn("some API groups could not be discovered, non-core policies may be missed", "error", err)
	}

	hasCalicoAPI := slices.ContainsFunc(resources, func(l *metav1.APIResourceList) bool {
		return strings.HasPrefix(l.GroupVersion, "projectcalico.org/")
	})

	var out []analyzer.UnevaluatedPolicy
	for _, list := range resources {
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil || (hasCalicoAPI && gv.Group == "crd.projectcalico.org") {
			continue
		}
		for _, r := range list.APIResources {
			gk := schema.GroupKind{Group: gv.Group, Kind: r.Kind}
			if strings.Contains(r.Name, "/") || !slices.Contains(r.Verbs, "list") || !isNonCorePolicy(gk) {
				continue // a subresource such as  status, or not a policy kind
			}
			ns := ""
			if r.Namespaced {
				ns = namespace
			}
			items, err := meta.Resource(gv.WithResource(r.Name)).Namespace(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				slog.Warn("cannot list policy kind, skipping it", "group", gv.Group, "kind", r.Kind, "error", err)
				continue
			}
			for _, item := range items.Items {
				out = append(out, analyzer.UnevaluatedPolicy{
					APIVersion: list.GroupVersion,
					Kind:       r.Kind,
					Name:       item.Name,
					Namespace:  item.Namespace,
				})
			}
		}
	}
	return out
}

func isNonCorePolicy(gk schema.GroupKind) bool {
	if _, ok := unevaluatedKinds[gk]; ok {
		return true
	}
	return gk.Group != networkingv1.GroupName && looksLikePolicyKind(gk.Kind)
}
