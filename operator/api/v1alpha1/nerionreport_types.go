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

// ReportResource identifies the object a result is about.
type ReportResource struct {
	// kind is Namespace or NetworkPolicy.
	Kind string `json:"kind"`

	// name is the object's name.
	Name string `json:"name"`
}

// ReportResult is one finding from a check.
type ReportResult struct {
	// checkID is the check that produced the finding, such as NR001.
	// +kubebuilder:validation:Pattern=`^NR[0-9]{3}$`
	CheckID string `json:"checkID"`

	// severity is the finding's severity.
	// +kubebuilder:validation:Enum=critical;high;medium;low;info
	Severity string `json:"severity"`

	// title is the check's short title.
	Title string `json:"title"`

	// resource is the object the finding is about.
	Resource ReportResource `json:"resource"`

	// message describes the specific problem.
	Message string `json:"message"`

	// recommendation explains how to fix it.
	// +optional
	Recommendation string `json:"recommendation,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:categories=nerion,shortName=npr
// +kubebuilder:printcolumn:name="High",type=integer,JSONPath=`.summary.high`
// +kubebuilder:printcolumn:name="Medium",type=integer,JSONPath=`.summary.medium`
// +kubebuilder:printcolumn:name="Low",type=integer,JSONPath=`.summary.low`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// NerionReport holds one namespace's findings from a NerionAudit. Only the operator writes it.
type NerionReport struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// summary counts the findings in this namespace.
	// +optional
	Summary SeveritySummary `json:"summary,omitzero"`

	// results are the findings, sorted by severity. At most 500 are kept.
	// +kubebuilder:validation:MaxItems=500
	// +listType=atomic
	// +optional
	Results []ReportResult `json:"results,omitempty"`

	// truncated is true when there were more findings than results holds.
	// +optional
	Truncated bool `json:"truncated,omitempty"`

	// lastRunTime is when the audit last wrote this report.
	// +optional
	LastRunTime *metav1.Time `json:"lastRunTime,omitempty"`
}

// +kubebuilder:object:root=true

// NerionReportList contains a list of NerionReport
type NerionReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []NerionReport `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &NerionReport{}, &NerionReportList{})
		return nil
	})
}
