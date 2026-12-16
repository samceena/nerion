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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// NerionAuditSpec selects the namespaces and checks an audit covers.
type NerionAuditSpec struct {
	// namespaceSelector selects the namespaces to audit. Empty or unset selects all namespaces.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// excludeNamespaces are never audited. Unset uses Nerion's defaults.
	// +optional
	ExcludeNamespaces []string `json:"excludeNamespaces,omitempty"`

	// disabledChecks turns off checks that run by default.
	// +kubebuilder:validation:items:Pattern=`^NR[0-9]{3}$`
	// +optional
	DisabledChecks []string `json:"disabledChecks,omitempty"`

	// enabledChecks turns on opt-in checks, such as NR006.
	// +kubebuilder:validation:items:Pattern=`^NR[0-9]{3}$`
	// +optional
	EnabledChecks []string `json:"enabledChecks,omitempty"`

	// resyncPeriod is how often the audit runs without a cluster change.
	// +kubebuilder:default="10m"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m')",message="resyncPeriod must be at least 1m"
	// +optional
	ResyncPeriod *metav1.Duration `json:"resyncPeriod,omitempty"`
}

// SeveritySummary counts findings by severity.
type SeveritySummary struct {
	Critical int32 `json:"critical"`
	High     int32 `json:"high"`
	Medium   int32 `json:"medium"`
	Low      int32 `json:"low"`
	Info     int32 `json:"info"`
}

// NerionAuditStatus is the result of the latest audit run.
type NerionAuditStatus struct {
	// lastRunTime is when the audit last ran.
	// +optional
	LastRunTime *metav1.Time `json:"lastRunTime,omitempty"`

	// observedGeneration is the spec generation the latest run used.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// summary counts findings across all audited namespaces.
	// +optional
	Summary SeveritySummary `json:"summary,omitzero"`

	// conditions describe the audit's state. The Ready condition is True after a successful run.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=nerion,shortName=npa
// +kubebuilder:printcolumn:name="High",type=integer,JSONPath=`.status.summary.high`
// +kubebuilder:printcolumn:name="Medium",type=integer,JSONPath=`.status.summary.medium`
// +kubebuilder:printcolumn:name="Last Run",type=date,JSONPath=`.status.lastRunTime`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// NerionAudit configures a cluster-wide NetworkPolicy audit. Findings are written to NerionReport objects.
type NerionAudit struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +optional
	Spec NerionAuditSpec `json:"spec,omitzero"`

	// +optional
	Status NerionAuditStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// NerionAuditList contains a list of NerionAudit
type NerionAuditList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []NerionAudit `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &NerionAudit{}, &NerionAuditList{})
		return nil
	})
}
