package analyzer

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

type fakeCheck struct {
	id string
	on bool
}

func (f fakeCheck) ID() string           { return f.id }
func (fakeCheck) Title() string          { return "fake" }
func (fakeCheck) Severity() Severity     { return SeverityLow }
func (fakeCheck) Description() string    { return "" }
func (f fakeCheck) DefaultEnabled() bool { return f.on }
func (fakeCheck) Run(Input) []Finding    { return nil }

func TestSelectChecks(t *testing.T) {
	all := []Check{
		fakeCheck{"NR001", true},
		fakeCheck{"NR002", true},
		fakeCheck{"NR006", false}, // opt-in
	}
	tests := []struct {
		name    string
		opts    Options
		want    []string
		wantErr string
	}{
		{name: "defaults skip opt-in checks", want: []string{"NR001", "NR002"}},
		{name: "disable a default check", opts: Options{DisabledChecks: []string{"NR002"}}, want: []string{"NR001"}},
		{name: "enable an opt-in check", opts: Options{EnabledChecks: []string{"NR006"}}, want: []string{"NR001",
			"NR002", "NR006"}},
		{name: "IDs are case-insensitive and trimmed", opts: Options{EnabledChecks: []string{" nr006 "}}, want: []string{"NR001", "NR002", "NR006"}},
		{name: "unknown disabled ID", opts: Options{DisabledChecks: []string{"NR099"}}, wantErr: "disabled checks"},
		{name: "unknown enabled ID", opts: Options{EnabledChecks: []string{"NR099"}}, wantErr: "enabled checks"},
		{name: "same ID enabled and disabled", opts: Options{EnabledChecks: []string{"NR006"}, DisabledChecks: []string{"NR006"}}, wantErr: "both enabled and disabled"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectChecks(all, tt.opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var ids []string
			for _, c := range got {
				ids = append(ids, c.ID())
			}
			if !slices.Equal(ids, tt.want) {
				t.Errorf("got %v, want %v", ids, tt.want)
			}
		})
	}
}

func TestAnalyze(t *testing.T) {
	in := Input{
		Namespaces: []corev1.Namespace{ns("payments"), ns("kube-system")},
		Workloads: []Workload{
			workload("payments", "api"),
			workload("kube-system", "coredns"),
		},
		NamespaceSources: map[string]SourceLocation{
			"payments": {File: "manifests/payments.yaml", Line: 3},
		},
	}

	t.Run("excluded namespaces produce no findings", func(t *testing.T) {
		got, err := Analyze(in, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Namespace != "payments" {
			t.Fatalf("got %+v, want one finding for payments only", got)
		}
	})

	t.Run("without exclusions kube-system is flagged too", func(t *testing.T) {
		got, err := Analyze(in, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("got %d findings, want 2", len(got))
		}
	})

	t.Run("namespace findings get their source location", func(t *testing.T) {
		got, err := Analyze(in, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		if got[0].SourceFile != "manifests/payments.yaml" || got[0].SourceLine != 3 {
			t.Errorf("source = %s:%d, want manifests/payments.yaml:3", got[0].SourceFile, got[0].SourceLine)
		}
	})

	t.Run("a namespace with no manifest uses its first workload's source", func(t *testing.T) {
		api := workload("shop", "api")
		api.Source = SourceLocation{File: "app.yaml", Line: 7}
		web := workload("shop", "web")
		web.Source = SourceLocation{File: "other.yaml", Line: 1}

		inferred := Input{
			Namespaces: []corev1.Namespace{ns("shop")},
			Workloads:  []Workload{api, web},
		}
		got, err := Analyze(inferred, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1 (NR001 for shop)", len(got))
		}
		if got[0].SourceFile != "app.yaml" || got[0].SourceLine != 7 {
			t.Errorf("source = %s:%d, want app.yaml:7 (the first workload)", got[0].SourceFile, got[0].SourceLine)
		}
	})

	t.Run("bad options return an error and no findings", func(t *testing.T) {
		got, err := Analyze(in, Options{DisabledChecks: []string{"NR099"}})
		if err == nil || got != nil {
			t.Fatalf("got %v, %v; want nil findings and an error", got, err)
		}
	})

	t.Run("the input is not modified", func(t *testing.T) {
		before := slices.Clone(in.Workloads)
		if _, err := Analyze(in, DefaultOptions()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(in.Workloads, before) {
			t.Errorf("Analyze changed the caller's workloads: %+v", in.Workloads)
		}
	})
}

func TestSortFindings(t *testing.T) {
	findings := []Finding{
		{CheckID: "NR003", Severity: SeverityLow, Namespace: "a"},
		{CheckID: "NR001", Severity: SeverityHigh, Namespace: "b"},
		{CheckID: "NR004", Severity: SeverityHigh, Namespace: "a"},
	}
	sortFindings(findings)

	var got []string
	for _, f := range findings {
		got = append(got, f.CheckID)
	}
	want := []string{"NR004", "NR001", "NR003"}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}
