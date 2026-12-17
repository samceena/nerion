package controller

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStreamlinePod(t *testing.T) {
	const name, namespace = "api", "shop"
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:          name,
			Namespace:     namespace,
			Labels:        map[string]string{"app": name},
			Annotations:   map[string]string{"big": "value"},
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		},
		Spec: corev1.PodSpec{
			HostNetwork: true,
			Containers:  []corev1.Container{{Name: name, Image: "nginx"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.1"},
	}

	out, err := StreamlinePod(pod)
	if err != nil {
		t.Fatalf("StreamlinePod: %v", err)
	}
	got := out.(*corev1.Pod)

	// Kept: what the engine reads.
	if got.Name != name || got.Namespace != namespace || got.Labels["app"] != name {
		t.Errorf("name, namespace or labels changed: %s/%s %v", got.Namespace, got.Name, got.Labels)
	}
	if !got.Spec.HostNetwork {
		t.Error("hostNetwork was dropped")
	}
	if got.Status.Phase != corev1.PodRunning {
		t.Errorf("phase = %q, want %q", got.Status.Phase, corev1.PodRunning)
	}

	// Dropped: everything else.
	if got.Annotations != nil || got.ManagedFields != nil {
		t.Error("annotations or managedFields were kept")
	}
	if got.Spec.Containers != nil || got.Status.PodIP != "" {
		t.Error("spec or status fields other than hostNetwork and phase were kept")
	}
}

func TestStreamlinePodIgnoresOtherObjects(t *testing.T) {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}}
	out, err := StreamlinePod(ns)
	if err != nil {
		t.Fatalf("StreamlinePod: %v", err)
	}
	if out != ns {
		t.Error("non-pod objects must be returned unchanged")
	}
}
