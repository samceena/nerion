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
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/metadata"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	auditv1alpha1 "github.com/samceena/nerion/operator/api/v1alpha1"
	"github.com/samceena/nerion/pkg/analyzer"
	"github.com/samceena/nerion/pkg/loader"
)

const (
	managedByLabel    = "app.kubernetes.io/managed-by"
	managedByValue    = "nerion"
	auditLabel        = "audit.nerion.dev/audit"
	maxResults        = 500
	defaultResync     = 10 * time.Minute
	conditionReady    = "Ready"
	reasonReconciled  = "Reconciled"
	reasonInvalidSpec = "InvalidSpec"
	eventActionAudit  = "Audit"
)

// NerionAuditReconciler runs the Nerion engine for each NerionAudit and writes the findings to NerionReport objects.
type NerionAuditReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder recorder.EventRecorder

	// Discovery and Metadata let the reconciler find non-core policies (Calico,
	// Cilium, AdminNetworkPolicy, AWS) for NR007. If either is nil, NR007 is skipped.
	Discovery discovery.DiscoveryInterface
	Metadata  metadata.Interface
}

// +kubebuilder:rbac:groups=audit.nerion.dev,resources=nerionaudits,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=audit.nerion.dev,resources=nerionaudits/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=audit.nerion.dev,resources=nerionreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces;pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Non-core policies, for NR007: list only, never read their contents or change them.
// +kubebuilder:rbac:groups=projectcalico.org;crd.projectcalico.org,resources=networkpolicies;globalnetworkpolicies,verbs=list
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;ciliumclusterwidenetworkpolicies,verbs=list
// +kubebuilder:rbac:groups=policy.networking.k8s.io,resources=clusternetworkpolicies;adminnetworkpolicies;baselineadminnetworkpolicies,verbs=list
// +kubebuilder:rbac:groups=networking.k8s.aws,resources=clusternetworkpolicies;applicationnetworkpolicies,verbs=list
// +kubebuilder:rbac:groups=vpcresources.k8s.aws;eks.amazonaws.com,resources=securitygrouppolicies,verbs=list

// Reconcile audits the cluster for one NerionAudit.
func (r *NerionAuditReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var audit auditv1alpha1.NerionAudit
	if err := r.Get(ctx, req.NamespacedName, &audit); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	var namespaces corev1.NamespaceList
	if err := r.List(ctx, &namespaces); err != nil {
		return ctrl.Result{}, fmt.Errorf("listing namespaces: %w", err)
	}
	var policies networkingv1.NetworkPolicyList
	if err := r.List(ctx, &policies); err != nil {
		return ctrl.Result{}, fmt.Errorf("listing NetworkPolicies: %w", err)
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods); err != nil {
		return ctrl.Result{}, fmt.Errorf("listing pods: %w", err)
	}

	opts, audited, err := scope(&audit, namespaces.Items)
	if err != nil {
		return ctrl.Result{}, r.markInvalid(ctx, &audit, err)
	}
	var unevaluated []analyzer.UnevaluatedPolicy
	if r.Discovery != nil && r.Metadata != nil {
		unevaluated = loader.ListUnevaluated(ctx, r.Discovery, r.Metadata, "")
	}
	in := loader.FromCluster(namespaces.Items, policies.Items, pods.Items, unevaluated)
	findings, err := analyzer.Analyze(in, opts)
	if err != nil {
		return ctrl.Result{}, r.markInvalid(ctx, &audit, err)
	}

	if err := r.writeReports(ctx, &audit, audited, findings); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.markReady(ctx, &audit, findings); err != nil {
		return ctrl.Result{}, err
	}
	log.Info("audit finished", "namespaces", len(audited), "findings", len(findings))
	return ctrl.Result{RequeueAfter: resyncPeriod(&audit)}, nil
}

// SetupWithManager registers the controller and the objects it watches.
func (r *NerionAuditReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&auditv1alpha1.NerionAudit{},
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&auditv1alpha1.NerionReport{}).
		Watches(&networkingv1.NetworkPolicy{},
			handler.EnqueueRequestsFromMapFunc(r.allAudits),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(r.allAudits),
			builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Watches(&corev1.Pod{},
			handler.EnqueueRequestsFromMapFunc(r.allAudits),
			builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Named("nerionaudit").
		Complete(r)
}

func (r *NerionAuditReconciler) allAudits(ctx context.Context, _ client.Object) []reconcile.Request {
	var audits auditv1alpha1.NerionAuditList
	if err := r.List(ctx, &audits); err != nil {
		logf.FromContext(ctx).Error(err, "listing NerionAudits")
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(audits.Items))
	for _, a := range audits.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: a.Name}})
	}
	return reqs
}

// scope turns an audit's spec into engine options and lists the namespaces it covers.
// Namespaces that don't match the selector are added to the exclusions, so the engine skips them.
func scope(audit *auditv1alpha1.NerionAudit, namespaces []corev1.Namespace) (analyzer.Options, []string, error) {
	opts := analyzer.DefaultOptions()
	if audit.Spec.ExcludeNamespaces != nil {
		opts.ExcludeNamespaces = slices.Clone(audit.Spec.ExcludeNamespaces)
	}
	opts.DisabledChecks = audit.Spec.DisabledChecks
	opts.EnabledChecks = audit.Spec.EnabledChecks

	selector := labels.Everything()
	if audit.Spec.NamespaceSelector != nil {
		s, err := metav1.LabelSelectorAsSelector(audit.Spec.NamespaceSelector)
		if err != nil {
			return analyzer.Options{}, nil, fmt.Errorf("parsing namespaceSelector: %w", err)
		}
		selector = s
	}

	var audited []string
	for _, ns := range namespaces {
		switch {
		case slices.Contains(opts.ExcludeNamespaces, ns.Name):
		case ns.DeletionTimestamp != nil, !selector.Matches(labels.Set(ns.Labels)):
			opts.ExcludeNamespaces = append(opts.ExcludeNamespaces, ns.Name)
		default:
			audited = append(audited, ns.Name)
		}
	}
	return opts, audited, nil
}

func resyncPeriod(audit *auditv1alpha1.NerionAudit) time.Duration {
	if audit.Spec.ResyncPeriod == nil {
		return defaultResync
	}
	return audit.Spec.ResyncPeriod.Duration
}

// writeReports creates or updates one NerionReport per audited namespace,
// then deletes this audit's reports in namespaces it no longer covers.
// Cluster-wide findings (NR007 for a cluster-scoped policy) go in every report,
// because they can affect the findings in every namespace.
func (r *NerionAuditReconciler) writeReports(ctx context.Context, audit *auditv1alpha1.NerionAudit, audited []string, findings []analyzer.Finding) error {
	byNamespace := map[string][]analyzer.Finding{}
	var clusterWide []analyzer.Finding
	for _, f := range findings {
		if f.Namespace == "" {
			clusterWide = append(clusterWide, f)
			continue
		}
		byNamespace[f.Namespace] = append(byNamespace[f.Namespace], f)
	}

	for _, ns := range audited {
		if err := r.writeReport(ctx, audit, ns, slices.Concat(byNamespace[ns], clusterWide)); err != nil {
			return err
		}
	}
	return r.deleteStaleReports(ctx, audit, audited)
}

func (r *NerionAuditReconciler) writeReport(ctx context.Context, audit *auditv1alpha1.NerionAudit, namespace string, findings []analyzer.Finding) error {
	report := &auditv1alpha1.NerionReport{
		ObjectMeta: metav1.ObjectMeta{Name: audit.Name, Namespace: namespace},
	}
	summary := summarize(findings)
	results, truncated := toResults(findings)

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, report, func() error {
		if report.Labels == nil {
			report.Labels = map[string]string{}
		}
		report.Labels[managedByLabel] = managedByValue
		report.Labels[auditLabel] = audit.Name

		changed := report.CreationTimestamp.IsZero() ||
			report.Summary != summary ||
			report.Truncated != truncated ||
			!equality.Semantic.DeepEqual(report.Results, results)
		if changed {
			now := metav1.Now()
			report.Summary = summary
			report.Results = results
			report.Truncated = truncated
			report.LastRunTime = &now
		}

		return controllerutil.SetControllerReference(audit, report, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("writing NerionReport %s/%s: %w", namespace, audit.Name, err)
	}
	return nil
}

func (r *NerionAuditReconciler) deleteStaleReports(ctx context.Context, audit *auditv1alpha1.NerionAudit, audited []string) error {
	var reports auditv1alpha1.NerionReportList
	if err := r.List(ctx, &reports, client.MatchingLabels{managedByLabel: managedByValue, auditLabel: audit.Name}); err != nil {
		return fmt.Errorf("listing NerionReports: %w", err)
	}
	for i := range reports.Items {
		report := &reports.Items[i]
		if slices.Contains(audited, report.Namespace) {
			continue
		}
		if err := r.Delete(ctx, report); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("deleting NerionReport %s/%s: %w", report.Namespace, report.Name, err)
		}
	}
	return nil
}

func summarize(findings []analyzer.Finding) auditv1alpha1.SeveritySummary {
	var s auditv1alpha1.SeveritySummary
	for _, f := range findings {
		switch f.Severity {
		case analyzer.SeverityCritical:
			s.Critical++
		case analyzer.SeverityHigh:
			s.High++
		case analyzer.SeverityMedium:
			s.Medium++
		case analyzer.SeverityLow:
			s.Low++
		case analyzer.SeverityInfo:
			s.Info++
		}
	}
	return s
}

// toResults converts findings to report results, keeping at most maxResults.
// The engine sorts findings most severe first, so truncation drops the least severe.
func toResults(findings []analyzer.Finding) ([]auditv1alpha1.ReportResult, bool) {
	truncated := len(findings) > maxResults
	if truncated {
		findings = findings[:maxResults]
	}
	results := make([]auditv1alpha1.ReportResult, 0, len(findings))
	for _, f := range findings {
		results = append(results, auditv1alpha1.ReportResult{
			CheckID:        f.CheckID,
			Severity:       f.Severity.String(),
			Title:          f.Title,
			Resource:       auditv1alpha1.ReportResource{Kind: f.ResourceKind, Name: f.ResourceName},
			Message:        f.Message,
			Recommendation: f.Recommendation,
		})
	}
	return results, truncated
}

// markReady records a successful run in the audit's status and emits an Event
// when the number of high or critical findings changes.
func (r *NerionAuditReconciler) markReady(ctx context.Context, audit *auditv1alpha1.NerionAudit, findings []analyzer.Finding) error {
	before := audit.DeepCopy()
	previous := audit.Status.Summary
	summary := summarize(findings)

	now := metav1.Now()
	audit.Status.LastRunTime = &now
	audit.Status.ObservedGeneration = audit.Generation
	audit.Status.Summary = summary
	meta.SetStatusCondition(&audit.Status.Conditions, metav1.Condition{
		Type:               conditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             reasonReconciled,
		Message:            fmt.Sprintf("audit found %d findings", len(findings)),
		ObservedGeneration: audit.Generation,
	})
	if err := r.Status().Patch(ctx, audit, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("updating status of NerionAudit %s: %w", audit.Name, err)
	}

	if summary.Critical != previous.Critical || summary.High != previous.High {
		eventType := corev1.EventTypeNormal
		if summary.Critical+summary.High > previous.Critical+previous.High {
			eventType = corev1.EventTypeWarning
		}
		r.Recorder.Eventf(
			audit, nil, eventType, "FindingsChanged", eventActionAudit,
			"critical: %d -> %d, high: %d -> %d",
			previous.Critical, summary.Critical, previous.High, summary.High)
	}
	return nil
}

// markInvalid sets Ready=False when the audit's spec can't be used, for example an
// invalid namespaceSelector or an unknown check ID. It returns nil on purpose:
// retrying won't fix the spec, and editing the spec triggers a new reconcile.
func (r *NerionAuditReconciler) markInvalid(ctx context.Context, audit *auditv1alpha1.NerionAudit, cause error) error {
	logf.FromContext(ctx).Info("invalid NerionAudit spec", "audit", audit.Name, "error", cause.Error())

	before := audit.DeepCopy()
	audit.Status.ObservedGeneration = audit.Generation
	changed := meta.SetStatusCondition(&audit.Status.Conditions, metav1.Condition{
		Type:               conditionReady,
		Status:             metav1.ConditionFalse,
		Reason:             reasonInvalidSpec,
		Message:            cause.Error(),
		ObservedGeneration: audit.Generation,
	})
	if err := r.Status().Patch(ctx, audit, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("updating status of NerionAudit %s: %w", audit.Name, err)
	}

	if changed {
		r.Recorder.Eventf(audit, nil, corev1.EventTypeWarning, reasonInvalidSpec, eventActionAudit, "%v", cause)
	}
	return nil
}
