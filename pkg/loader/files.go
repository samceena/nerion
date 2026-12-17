// Package loader builds the analyzer.Input from YAML files or a live Cluster.
package loader

import (
	"bytes"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/samceena/nerion/pkg/analyzer"
)

func isYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// LoadFiles reads every .yaml/.yml file under the defined paths including files and directories recursively, and returns the objects Nerion understands as an Input.
func LoadFiles(paths []string) (analyzer.Input, error) {
	in := analyzer.Input{
		Mode:             analyzer.ModeFiles,
		PolicySources:    map[string]analyzer.SourceLocation{},
		NamespaceSources: map[string]analyzer.SourceLocation{},
	}
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !isYAML(path) {
				return nil
			}
			return loadFile(path, &in)
		})
		if err != nil {
			return analyzer.Input{}, err
		}
	}
	inferNamespaces(&in)
	return in, nil
}

func loadFile(path string, in *analyzer.Input) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, doc := range splitDocuments(content) {
		src := analyzer.SourceLocation{
			File: path, Line: doc.line,
		}
		if err := addObject(doc.data, src, in); err != nil {
			return fmt.Errorf("%s:%d: %w", path, doc.line, err)
		}
	}
	return nil
}

// inferNamespaces makes input.Namespace match what a cluster would have.
// it also drops duplicate Namespace manifests, (keeping the first one),
// adds a Namespace for every namespace that objects use but no manifest declares,
// and sets the kubernetes.io/metadata.name label like the Kubernetes API server does.
func inferNamespaces(in *analyzer.Input) {
	seen := map[string]bool{}
	unique := in.Namespaces[:0]
	for _, ns := range in.Namespaces {
		if seen[ns.Name] {
			slog.Warn("namespace declared more than once, using the first", "namespace", ns.Name, "first", in.NamespaceSources[ns.Name].File)
			continue
		}
		seen[ns.Name] = true
		unique = append(unique, ns)
	}
	in.Namespaces = unique

	used := map[string]bool{}
	for _, p := range in.NetworkPolicies {
		used[p.Namespace] = true
	}
	for _, w := range in.Workloads {
		used[w.Namespace] = true
	}
	for _, u := range in.UnevaluatedPolicies {
		if u.Namespace != "" {
			used[u.Namespace] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(used)) {
		if !seen[name] {
			in.Namespaces = append(in.Namespaces, corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{Name: name},
			})
		}
	}
	for i := range in.Namespaces {
		ns := &in.Namespaces[i]
		if ns.Labels == nil {
			ns.Labels = map[string]string{}
		}
		if _, ok := ns.Labels[corev1.LabelMetadataName]; !ok {
			ns.Labels[corev1.LabelMetadataName] = ns.Name
		}
	}
}

var unevaluatedKinds = map[schema.GroupKind]bool{
	// Calico
	{Group: "projectcalico.org", Kind: "GlobalNetworkPolicy"}:     true,
	{Group: "projectcalico.org", Kind: "NetworkPolicy"}:           false,
	{Group: "crd.projectcalico.org", Kind: "GlobalNetworkPolicy"}: true,
	{Group: "crd.projectcalico.org", Kind: "NetworkPolicy"}:       false,
	// Cilium
	{Group: "cilium.io", Kind: "CiliumNetworkPolicy"}:            false,
	{Group: "cilium.io", Kind: "CiliumClusterwideNetworkPolicy"}: true,
	// Upstream SIG-Network
	{Group: "policy.networking.k8s.io", Kind: "ClusterNetworkPolicy"}:       true,
	{Group: "policy.networking.k8s.io", Kind: "AdminNetworkPolicy"}:         true,
	{Group: "policy.networking.k8s.io", Kind: "BaselineAdminNetworkPolicy"}: true,
	// AWS (VPC CNI / EKS Auto Mode)
	{Group: "networking.k8s.aws", Kind: "ClusterNetworkPolicy"}:     true,
	{Group: "networking.k8s.aws", Kind: "ApplicationNetworkPolicy"}: false,
	{Group: "vpcresources.k8s.aws", Kind: "SecurityGroupPolicy"}:    false,
	{Group: "eks.amazonaws.com", Kind: "SecurityGroupPolicy"}:       false,
}

// looksLikePolicyKind reports whether a kind that isn't in unevaluatedKinds should
// still be reported by NR007. Calico's Staged* kinds are skipped because they preview a
// policy without enforcing it, so they can't change what traffic is allowed.
func looksLikePolicyKind(kind string) bool {
	return strings.Contains(kind, "NetworkPolicy") &&
		!strings.HasSuffix(kind, "List") &&
		!strings.HasPrefix(kind, "Staged")
}

func addObject(data []byte, src analyzer.SourceLocation, in *analyzer.Input) error {
	var tm metav1.TypeMeta
	if err := yaml.Unmarshal(data, &tm); err != nil {
		// this is not a valid YAML
		slog.Warn("skipping document that is not valid YAML", "file", src.File, "line", src.Line, "error", err)
		return nil
	}

	switch tm.APIVersion + "/" + tm.Kind {
	case "v1/Namespace":
		var ns corev1.Namespace
		if err := yaml.Unmarshal(data, &ns); err != nil {
			return fmt.Errorf("decoding Namespace: %w", err)
		}
		in.Namespaces = append(in.Namespaces, ns)
		if _, ok := in.NamespaceSources[ns.Name]; !ok {
			in.NamespaceSources[ns.Name] = src
		}
	case "networking.k8s.io/v1/NetworkPolicy":
		var p networkingv1.NetworkPolicy
		if err := yaml.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("decoding NetworkPolicy: %w", err)
		}
		defaultNamespace(&p.ObjectMeta)
		in.NetworkPolicies = append(in.NetworkPolicies, p)
		in.PolicySources[p.Namespace+"/"+p.Name] = src
	case "apps/v1/Deployment":
		var d appsv1.Deployment
		if err := yaml.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("decoding Deployment: %w", err)
		}
		addWorkload(in, "Deployment", d.ObjectMeta, d.Spec.Template.Labels, src)

	case "v1/Pod":
		var p corev1.Pod
		if err := yaml.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("decoding Pod: %w", err)
		}
		addWorkload(in, "Pod", p.ObjectMeta, p.Labels, src)
	case "apps/v1/StatefulSet":
		var d appsv1.StatefulSet
		if err := yaml.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("decoding StatefulSet: %w", err)
		}
		addWorkload(in, "StatefulSet", d.ObjectMeta, d.Spec.Template.Labels, src)
	case "apps/v1/DaemonSet":
		var d appsv1.DaemonSet
		if err := yaml.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("decoding DaemonSet: %w", err)
		}
		addWorkload(in, "DaemonSet", d.ObjectMeta, d.Spec.Template.Labels, src)
	case "apps/v1/ReplicaSet":
		var r appsv1.ReplicaSet
		if err := yaml.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("decoding ReplicaSet: %w", err)
		}
		addWorkload(in, "ReplicaSet", r.ObjectMeta, r.Spec.Template.Labels, src)
	case "batch/v1/Job":
		var j batchv1.Job
		if err := yaml.Unmarshal(data, &j); err != nil {
			return fmt.Errorf("decoding Job: %w", err)
		}
		addWorkload(in, "Job", j.ObjectMeta, j.Spec.Template.Labels, src)
	case "batch/v1/CronJob":
		var c batchv1.CronJob
		if err := yaml.Unmarshal(data, &c); err != nil {
			return fmt.Errorf("decoding CronJob: %w", err)
		}
		addWorkload(in, "CronJob", c.ObjectMeta, c.Spec.JobTemplate.Spec.Template.Labels, src)
	// Items get the List's own line.
	case "v1/List":
		var list metav1.List
		if err := yaml.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("decoding List: %w", err)
		}
		for i, item := range list.Items {
			if err := addObject(item.Raw, src, in); err != nil {
				return fmt.Errorf("list item %d: %w", i, err)
			}
		}
	default:
		gk := schema.FromAPIVersionAndKind(tm.APIVersion, tm.Kind).GroupKind()
		clusterScoped, ok := unevaluatedKinds[gk]
		if !ok {
			if !looksLikePolicyKind(tm.Kind) {
				slog.Debug("skipping document", "apiVersion", tm.APIVersion, "kind", tm.Kind)
				return nil
			}
			slog.Warn("unrecognized policy kind, and reporting it as cluster-wide", "apiVersion", tm.APIVersion, "kind", tm.Kind)
			clusterScoped = true
		}
		var obj metav1.PartialObjectMetadata
		if err := yaml.Unmarshal(data, &obj); err != nil {
			return fmt.Errorf("decoding %s: %w", gk, err)
		}
		if clusterScoped {
			obj.Namespace = ""
		} else {
			defaultNamespace(&obj.ObjectMeta)
		}
		in.UnevaluatedPolicies = append(in.UnevaluatedPolicies, analyzer.UnevaluatedPolicy{
			APIVersion: tm.APIVersion,
			Kind:       tm.Kind,
			Name:       obj.Name,
			Namespace:  obj.Namespace,
			Source:     src,
		})
	}
	return nil
}

func addWorkload(in *analyzer.Input, kind string, meta metav1.ObjectMeta, podLabels map[string]string, src analyzer.SourceLocation) {
	defaultNamespace(&meta)
	in.Workloads = append(in.Workloads, analyzer.Workload{
		Kind:      kind,
		Name:      meta.Name,
		Namespace: meta.Namespace,
		PodLabels: podLabels,
		Source:    src,
	})
}

func defaultNamespace(m *metav1.ObjectMeta) {
	if m.Namespace == "" {
		m.Namespace = "default"
	}
}

// document is one YAML doc from a file with the line the content starts on.
type document struct {
	line int
	data []byte
}

// splitDocuments splits a multi-document YAML file on "---" sign line.
// Documents that contain only blank lines or comments are dropped.
func splitDocuments(content []byte) []document {
	var docs []document
	var buf bytes.Buffer
	start, n := 0, 0

	flush := func() {
		if start > 0 {
			docs = append(docs, document{
				line: start,
				data: bytes.Clone(buf.Bytes()),
			})
		}
		buf.Reset()
		start = 0
	}
	for line := range bytes.Lines(content) {
		n++
		if isSeparator(line) {
			flush()
			continue
		}
		if start == 0 && !isBlankOrComment(line) {
			start = n
		}
		buf.Write(line)
	}
	flush()
	return docs
}

// isSeparator returns if a line is a YAML document separator "---" optionally followed by a comment.
func isSeparator(line []byte) bool {
	rest, ok := bytes.CutPrefix(line, []byte("---"))
	if !ok {
		return false
	}
	rest = bytes.TrimSpace(rest)
	return len(rest) == 0 || rest[0] == '#'
}

func isBlankOrComment(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	return len(trimmed) == 0 || trimmed[0] == '#'
}
