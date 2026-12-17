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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	auditv1alpha1 "github.com/samceena/nerion/operator/api/v1alpha1"
)

var _ = Describe("NerionAudit Controller", func() {
	var (
		reconciler *NerionAuditReconciler
		recorder   *events.FakeRecorder
		ns         *corev1.Namespace
		audit      *auditv1alpha1.NerionAudit
	)

	BeforeEach(func() {
		recorder = events.NewFakeRecorder(10)
		reconciler = &NerionAuditReconciler{
			Client:   k8sClient,
			Scheme:   k8sClient.Scheme(),
			Recorder: recorder,
		}
		ns = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "shop-"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())

		audit = &auditv1alpha1.NerionAudit{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "audit-"},
			Spec: auditv1alpha1.NerionAuditSpec{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{corev1.LabelMetadataName: ns.Name},
				},
			},
		}
		Expect(k8sClient.Create(ctx, audit)).To(Succeed())
	})

	AfterEach(func() {
		Expect(k8sClient.Delete(ctx, audit)).To(Succeed())
	})

	reconcileAudit := func() {
		GinkgoHelper()
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: audit.Name}})
		Expect(err).NotTo(HaveOccurred())
	}

	getReport := func() *auditv1alpha1.NerionReport {
		GinkgoHelper()
		report := &auditv1alpha1.NerionReport{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: ns.Name, Name: audit.Name}, report)).To(Succeed())
		return report
	}

	getAudit := func() *auditv1alpha1.NerionAudit {
		GinkgoHelper()
		current := &auditv1alpha1.NerionAudit{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: audit.Name}, current)).To(Succeed())
		return current
	}

	It("reports NR001 for pods without policies and clears it after a default-deny", func() {
		Expect(k8sClient.Create(ctx, newPod(ns.Name, "api"))).To(Succeed())
		reconcileAudit()

		report := getReport()
		Expect(report.Summary.High).To(Equal(int32(1)))
		Expect(report.Results).To(ConsistOf(HaveField("CheckID", "NR001")))
		Expect(getAudit().Status.Summary.High).To(Equal(int32(1)))
		Expect(recorder.Events).To(Receive(ContainSubstring("high: 0 -> 1")))

		Expect(k8sClient.Create(ctx, defaultDenyIngress(ns.Name))).To(Succeed())
		reconcileAudit()

		report = getReport()
		Expect(report.Summary).To(Equal(auditv1alpha1.SeveritySummary{}))
		Expect(report.Results).To(BeEmpty())
		Expect(recorder.Events).To(Receive(ContainSubstring("high: 1 -> 0")))

		ready := meta.FindStatusCondition(getAudit().Status.Conditions, conditionReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionTrue))
	})

	It("reports a cluster-wide Calico policy as NR007 in every audited namespace", func() {
		reconciler.Discovery = memory.NewMemCacheClient(discovery.NewDiscoveryClientForConfigOrDie(cfg))
		reconciler.Metadata = metadata.NewForConfigOrDie(cfg)

		policy := &unstructured.Unstructured{}
		policy.SetAPIVersion("crd.projectcalico.org/v1")
		policy.SetKind("GlobalNetworkPolicy")
		policy.SetName("deny-all")
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		})

		reconcileAudit()

		report := getReport()
		Expect(report.Results).To(ConsistOf(SatisfyAll(
			HaveField("CheckID", "NR007"),
			HaveField("Resource.Name", "deny-all"),
		)))
		Expect(report.Summary.Info).To(Equal(int32(1)))
	})

	It("sets Ready=False without retrying when the namespaceSelector is invalid", func() {
		current := getAudit()
		current.Spec.NamespaceSelector = &metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "team", Operator: "Bogus"}},
		}
		Expect(k8sClient.Update(ctx, current)).To(Succeed())

		reconcileAudit()

		ready := meta.FindStatusCondition(getAudit().Status.Conditions, conditionReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Reason).To(Equal(reasonInvalidSpec))
		Expect(recorder.Events).To(Receive(HavePrefix("Warning InvalidSpec")))
	})

	It("deletes the report when a namespace leaves the audit's scope", func() {
		Expect(k8sClient.Create(ctx, newPod(ns.Name, "api"))).To(Succeed())
		reconcileAudit()
		getReport()

		current := getAudit()
		current.Spec.NamespaceSelector = &metav1.LabelSelector{
			MatchLabels: map[string]string{corev1.LabelMetadataName: "no-such-namespace"},
		}
		Expect(k8sClient.Update(ctx, current)).To(Succeed())
		reconcileAudit()

		err := k8sClient.Get(ctx, types.NamespacedName{Namespace: ns.Name, Name: audit.Name}, &auditv1alpha1.NerionReport{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "expected the report to be deleted, got %v", err)
	})
})

var _ = Describe("EnsureDefaultAudit", func() {
	defaultKey := types.NamespacedName{Name: DefaultAuditName}

	AfterEach(func() {
		var audits auditv1alpha1.NerionAuditList
		Expect(k8sClient.List(ctx, &audits)).To(Succeed())
		for i := range audits.Items {
			Expect(k8sClient.Delete(ctx, &audits.Items[i])).To(Succeed())
		}
	})

	It("creates the default audit once when none exists", func() {
		Expect(EnsureDefaultAudit(ctx, k8sClient)).To(Succeed())
		Expect(k8sClient.Get(ctx, defaultKey, &auditv1alpha1.NerionAudit{})).To(Succeed())

		Expect(EnsureDefaultAudit(ctx, k8sClient)).To(Succeed())
		var audits auditv1alpha1.NerionAuditList
		Expect(k8sClient.List(ctx, &audits)).To(Succeed())
		Expect(audits.Items).To(HaveLen(1))
	})

	It("does nothing when another audit already exists", func() {
		mine := &auditv1alpha1.NerionAudit{ObjectMeta: metav1.ObjectMeta{Name: "mine"}}
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())

		Expect(EnsureDefaultAudit(ctx, k8sClient)).To(Succeed())

		err := k8sClient.Get(ctx, defaultKey, &auditv1alpha1.NerionAudit{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "expected no default audit, got %v", err)
	})
})

// newPod returns a minimal pod. envtest has no kubelet, so the pod never runs,
// but the engine still counts it as a workload.
func newPod(namespace, app string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      app,
			Namespace: namespace,
			Labels:    map[string]string{"app": app},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: app, Image: "nginx"}},
		},
	}
}

// defaultDenyIngress returns the standard ingress default-deny policy for a namespace.
func defaultDenyIngress(namespace string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default-deny-ingress", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
}
