package loader

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakediscovery "k8s.io/client-go/discovery/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/samceena/nerion/pkg/analyzer"
)

type preferredDiscovery struct{ *fakediscovery.FakeDiscovery }

func (d preferredDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return d.Resources, nil
}

func testNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   name,
		Labels: map[string]string{corev1.LabelMetadataName: name},
	}}
}

func testPod(ns, name string, phase corev1.PodPhase, hostNetwork bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{"app": name}},
		Spec:       corev1.PodSpec{HostNetwork: hostNetwork},
		Status:     corev1.PodStatus{Phase: phase},
	}
}

func partial(apiVersion, kind, ns, name string) runtime.Object {
	return &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: apiVersion, Kind: kind},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
	}
}

func resource(name, kind string, namespaced bool) metav1.APIResource {
	return metav1.APIResource{Name: name, Kind: kind, Namespaced: namespaced, Verbs: metav1.Verbs{"get", "list", "watch"}}
}

// fakeClients is a small cluster with two namespaces, pods in every state that
// matters, one NetworkPolicy, and non-core policies from Calico, Cilium and
// Antrea (an unknown *NetworkPolicy kind).
func fakeClients(t *testing.T) Clients {
	t.Helper()
	kube := kubefake.NewClientset(
		testNamespace("shop"),
		testNamespace("other"),
		testPod("shop", "api", corev1.PodRunning, false),
		testPod("shop", "starting", corev1.PodPending, false),
		testPod("shop", "node-agent", corev1.PodRunning, true),
		testPod("shop", "job-done", corev1.PodSucceeded, false),
		testPod("shop", "job-failed", corev1.PodFailed, false),
		testPod("other", "web", corev1.PodRunning, false),
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "default-deny"}},
	)

	disco := preferredDiscovery{&fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}}
	disco.Resources = []*metav1.APIResourceList{
		{GroupVersion: "networking.k8s.io/v1", APIResources: []metav1.APIResource{
			resource("networkpolicies", "NetworkPolicy", true),
		}},
		{GroupVersion: "projectcalico.org/v3", APIResources: []metav1.APIResource{
			resource("globalnetworkpolicies", "GlobalNetworkPolicy", false),
			resource("stagednetworkpolicies", "StagedNetworkPolicy", true),
		}},
		{GroupVersion: "crd.projectcalico.org/v1", APIResources: []metav1.APIResource{
			resource("globalnetworkpolicies", "GlobalNetworkPolicy", false),
		}},
		{GroupVersion: "cilium.io/v2", APIResources: []metav1.APIResource{
			resource("ciliumnetworkpolicies", "CiliumNetworkPolicy", true),
			resource("ciliumnetworkpolicies/status", "CiliumNetworkPolicy", true),
		}},
		{GroupVersion: "crd.antrea.io/v1beta1", APIResources: []metav1.APIResource{
			resource("clusternetworkpolicies", "ClusterNetworkPolicy", false),
		}},
	}

	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	meta := metadatafake.NewSimpleMetadataClient(scheme,
		partial("projectcalico.org/v3", "GlobalNetworkPolicy", "", "deny-metadata"),
		partial("projectcalico.org/v3", "StagedNetworkPolicy", "shop", "try-deny"),
		partial("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "deny-metadata"),
		partial("cilium.io/v2", "CiliumNetworkPolicy", "shop", "allow-dns"),
		partial("cilium.io/v2", "CiliumNetworkPolicy", "other", "allow-web"),
		partial("crd.antrea.io/v1beta1", "ClusterNetworkPolicy", "", "isolate"),
	)

	return Clients{Kube: kube, Discovery: disco, Metadata: meta}
}

func workloadNames(in analyzer.Input) []string {
	var names []string
	for _, w := range in.Workloads {
		names = append(names, w.Namespace+"/"+w.Name)
	}
	slices.Sort(names)
	return names
}

func unevaluatedNames(in analyzer.Input) []string {
	var names []string
	for _, u := range in.UnevaluatedPolicies {
		names = append(names, u.APIVersion+" "+u.Kind+" "+u.Namespace+"/"+u.Name)
	}
	slices.Sort(names)
	return names
}

func TestLoadClusterAllNamespaces(t *testing.T) {
	in, err := LoadCluster(context.Background(), fakeClients(t), "")
	if err != nil {
		t.Fatal(err)
	}

	if in.Mode != analyzer.ModeCluster {
		t.Errorf("Mode = %v, want ModeCluster", in.Mode)
	}
	if len(in.Namespaces) != 2 {
		t.Errorf("got %d namespaces, want 2", len(in.Namespaces))
	}
	if len(in.NetworkPolicies) != 1 {
		t.Errorf("got %d NetworkPolicies, want 1", len(in.NetworkPolicies))
	}

	wantWorkloads := []string{"other/web", "shop/api", "shop/starting"}
	if got := workloadNames(in); !slices.Equal(got, wantWorkloads) {
		t.Errorf("workloads = %v, want %v", got, wantWorkloads)
	}
	for _, w := range in.Workloads {
		if w.Kind != "Pod" || w.PodLabels["app"] != w.Name || w.Source != (analyzer.SourceLocation{}) {
			t.Errorf("workload %+v: want Kind Pod, its labels, and no source location", w)
		}
	}

	wantUnevaluated := []string{
		"cilium.io/v2 CiliumNetworkPolicy other/allow-web",
		"cilium.io/v2 CiliumNetworkPolicy shop/allow-dns",
		"crd.antrea.io/v1beta1 ClusterNetworkPolicy /isolate",
		"projectcalico.org/v3 GlobalNetworkPolicy /deny-metadata",
	}
	if got := unevaluatedNames(in); !slices.Equal(got, wantUnevaluated) {
		t.Errorf("unevaluated policies =\n  %v\nwant\n  %v", got, wantUnevaluated)
	}
}

func TestLoadClusterOneNamespace(t *testing.T) {
	in, err := LoadCluster(context.Background(), fakeClients(t), "shop")
	if err != nil {
		t.Fatal(err)
	}

	if len(in.Namespaces) != 1 || in.Namespaces[0].Name != "shop" {
		t.Errorf("namespaces = %v, want only shop", in.Namespaces)
	}
	wantWorkloads := []string{"shop/api", "shop/starting"}
	if got := workloadNames(in); !slices.Equal(got, wantWorkloads) {
		t.Errorf("workloads = %v, want %v", got, wantWorkloads)
	}

	wantUnevaluated := []string{
		"cilium.io/v2 CiliumNetworkPolicy shop/allow-dns",
		"crd.antrea.io/v1beta1 ClusterNetworkPolicy /isolate",
		"projectcalico.org/v3 GlobalNetworkPolicy /deny-metadata",
	}
	if got := unevaluatedNames(in); !slices.Equal(got, wantUnevaluated) {
		t.Errorf("unevaluated policies =\n  %v\nwant\n  %v", got, wantUnevaluated)
	}
}

func TestLoadClusterMissingNamespace(t *testing.T) {
	_, err := LoadCluster(context.Background(), fakeClients(t), "nope")
	if err == nil || !strings.Contains(err.Error(), `namespace "nope"`) {
		t.Fatalf("err = %v, want it to name the missing namespace", err)
	}
}

func TestLoadClusterFeedsAnalyzer(t *testing.T) {
	in, err := LoadCluster(context.Background(), fakeClients(t), "")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := analyzer.Analyze(in, analyzer.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}

	var nr001 []string
	for _, f := range findings {
		if f.CheckID == "NR001" {
			nr001 = append(nr001, f.Namespace)
		}
	}
	if !slices.Equal(nr001, []string{"other"}) {
		t.Errorf("NR001 fired for %v, want [other]", nr001)
	}
}
