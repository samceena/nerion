package output

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samceena/nerion/pkg/analyzer"
)

// Rewrite the golden files with `go test ./pkg/output -update`, then review the diff.
var update = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

func sampleReport() Report {
	return Report{
		Findings: []analyzer.Finding{
			{
				CheckID: "NR001", Title: "Namespace has no NetworkPolicies", Severity: analyzer.SeverityHigh,
				Namespace: "shop", ResourceKind: analyzer.KindNamespace, ResourceName: "shop",
				Message:        `namespace "shop" has 2 workload(s) and no NetworkPolicies`,
				Recommendation: "Add a default-deny ingress policy.",
				Remediation:    "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n",
				SourceFile:     "manifests/shop.yaml", SourceLine: 1,
			},
			// The same check twice on one policy: the SARIF fingerprints must differ.
			{
				CheckID: "NR004", Title: "Allow-all rule", Severity: analyzer.SeverityHigh,
				Namespace: "shop", ResourceKind: analyzer.KindNetworkPolicy, ResourceName: "api",
				Message:        `policy "api": spec.ingress[0] has no "from", so it allows traffic from every source`,
				Recommendation: "Allow only the sources that need access.",
				SourceFile:     "manifests/api-policy.yaml", SourceLine: 12,
			},
			// A "|" in the message must not break the markdown table.
			{
				CheckID: "NR004", Title: "Allow-all rule", Severity: analyzer.SeverityHigh,
				Namespace: "shop", ResourceKind: analyzer.KindNetworkPolicy, ResourceName: "api",
				Message:        `policy "api": spec.ingress[1] peer 0 selects every namespace (TCP/80|443)`,
				Recommendation: "Allow only the sources that need access.",
				SourceFile:     "manifests/api-policy.yaml", SourceLine: 12,
			},
			// No source file, as in cluster mode: SARIF must leave out locations.
			{
				CheckID: "NR003", Title: "Policy selects no pods", Severity: analyzer.SeverityLow,
				Namespace: "shop", ResourceKind: analyzer.KindNetworkPolicy, ResourceName: "typo",
				Message:        `policy "typo" selects no pods`,
				Recommendation: "Check the podSelector labels.",
			},
			// Cluster-wide (no namespace), and a "./" path that SARIF must clean.
			{
				CheckID: "NR007", Title: "Policy not evaluated", Severity: analyzer.SeverityInfo,
				ResourceKind: "GlobalNetworkPolicy.projectcalico.org", ResourceName: "deny-all",
				Message:        `GlobalNetworkPolicy.projectcalico.org "deny-all" is cluster-wide and not evaluated`,
				Recommendation: "Review it by hand.",
				SourceFile:     "./calico/global.yaml", SourceLine: 3,
			},
		},
		NotRun: []string{"NR006"},
	}
}

var goldenExt = map[Format]string{
	FormatTable:    "table",
	FormatJSON:     "json",
	FormatSARIF:    "sarif",
	FormatMarkdown: "md",
}

func TestWriteGolden(t *testing.T) {
	reports := []struct {
		name   string
		report Report
	}{
		{"findings", sampleReport()},
		{"empty", Report{NotRun: []string{"NR006"}}},
	}

	for _, rc := range reports {
		for _, f := range Formats {
			t.Run(rc.name+"/"+string(f), func(t *testing.T) {
				var buf bytes.Buffer
				if err := Write(&buf, f, rc.report); err != nil {
					t.Fatal(err)
				}

				path := filepath.Join("..", "..", "testdata", "golden", rc.name+"."+goldenExt[f])
				if *update {
					if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}

				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("reading golden file (run with -update to create it): %v", err)
				}
				if !bytes.Equal(buf.Bytes(), want) {
					t.Errorf("output differs from %s; if the change is intended, run `go test ./pkg/output -update` and review the diff.\ngot:\n%s",
						path, buf.String())
				}
			})
		}
	}
}

func TestMarkdownStaysUnderGitHubLimit(t *testing.T) {
	var r Report
	for i := range 1000 {
		ns := fmt.Sprintf("ns-%d", i)
		r.Findings = append(r.Findings, analyzer.Finding{
			CheckID: "NR001", Severity: analyzer.SeverityHigh,
			Namespace: ns, ResourceKind: analyzer.KindNamespace, ResourceName: ns,
			Message: strings.Repeat("x", 500),
		})
	}

	var buf bytes.Buffer
	if err := Write(&buf, FormatMarkdown, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	if len(out) > maxCommentLen {
		t.Errorf("comment is %d bytes, want at most %d", len(out), maxCommentLen)
	}
	if !strings.HasPrefix(out, reportMarker) {
		t.Error("comment lost its marker, so the Action couldn't update it")
	}
	if !strings.Contains(out, "more not shown") {
		t.Error(`comment was cut without the "…and N more not shown" note`)
	}
}

func TestParseFormat(t *testing.T) {
	for _, f := range Formats {
		got, err := ParseFormat(string(f))
		if err != nil || got != f {
			t.Errorf("ParseFormat(%q) = %q, %v; want %q, nil", f, got, err, f)
		}
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error(`ParseFormat("yaml") returned no error`)
	}
}
