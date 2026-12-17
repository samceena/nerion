/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	auditv1alpha1 "github.com/samceena/nerion/operator/api/v1alpha1"
)

// DefaultAuditName is the name of the audit the operator creates on startup when the cluster has none.
const DefaultAuditName = "default"

// EnsureDefaultAudit creates a NerionAudit named "default" with an empty spec if no
// NerionAudit exists, so a fresh install starts auditing with zero config.
// The API server fills in the spec defaults from the CRD (for example resyncPeriod).
func EnsureDefaultAudit(ctx context.Context, c client.Client) error {
	var audits auditv1alpha1.NerionAuditList
	if err := c.List(ctx, &audits); err != nil {
		return fmt.Errorf("listing NerionAudits: %w", err)
	}
	if len(audits.Items) > 0 {
		return nil
	}
	audit := &auditv1alpha1.NerionAudit{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultAuditName},
	}
	if err := c.Create(ctx, audit); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("creating default NerionAudit: %w", err)
	}
	logf.FromContext(ctx).Info("created default NerionAudit", "name", DefaultAuditName)
	return nil
}

// StreamlinePod is a cache transform that drops every pod field the operator doesn't use.
// The engine needs only the name, namespace, labels, hostNetwork and phase, so
// caching whole pods would waste memory on big clusters.
func StreamlinePod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	pod.ManagedFields = nil
	pod.Annotations = nil
	pod.Spec = corev1.PodSpec{HostNetwork: pod.Spec.HostNetwork}
	pod.Status = corev1.PodStatus{Phase: pod.Status.Phase}
	return pod, nil
}

// RefreshDiscovery returns a runnable that clears the cached API discovery every
// interval, so policy CRDs installed after startup (for example Cilium) are found.
func RefreshDiscovery(d discovery.CachedDiscoveryInterface, interval time.Duration) manager.RunnableFunc {
	return func(ctx context.Context) error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				d.Invalidate()
			}
		}
	}
}
