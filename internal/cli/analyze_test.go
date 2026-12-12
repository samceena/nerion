package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/samceena/nerion/pkg/analyzer"
)

const (
	badDir  = "../../testdata/bad"
	goodDir = "../../testdata/good"
)

// runCLI builds a fresh command each time, so flags never leak between tests.
func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCommand()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), err
}

func checkIDs(t *testing.T, jsonOut string) map[string]bool {
	t.Helper()
	var report struct {
		Findings []struct {
			CheckID string `json:"checkId"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, jsonOut)
	}
	ids := map[string]bool{}
	for _, f := range report.Findings {
		ids[f.CheckID] = true
	}
	return ids
}

func TestAnalyzeBadFindsEveryCheck(t *testing.T) {
	out, err := runCLI(t, "analyze", "-f", badDir, "-o", "json", "--enable-checks", "NR006")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ids := checkIDs(t, out)
	for _, c := range analyzer.AllChecks() {
		if !ids[c.ID()] {
			t.Errorf("testdata/bad produced no %s finding; add or fix its fixture", c.ID())
		}
	}
}

func TestAnalyzeGoodFindsNothing(t *testing.T) {
	out, err := runCLI(t, "analyze", "-f", goodDir, "-o", "json", "--enable-checks", "NR006")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ids := checkIDs(t, out); len(ids) > 0 {
		t.Errorf("testdata/good should have no findings, got checks %v", ids)
	}
}

func TestAnalyzeFailOn(t *testing.T) {
	tests := []struct {
		name          string
		dir, failOn   string
		wantThreshold bool // true means exit code 1
	}{
		{"bad fails on high", badDir, "high", true},
		{"bad fails on info, the lowest", badDir, "info", true},
		{"bad passes on critical, it has none", badDir, "critical", false},
		{"bad passes with none", badDir, "none", false},
		{"severity names ignore case", badDir, "HIGH", true},
		{"good passes on low", goodDir, "low", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runCLI(t, "analyze", "-f", tt.dir, "--fail-on", tt.failOn)
			if tt.wantThreshold {
				if !errors.Is(err, errThreshold) {
					t.Fatalf("err = %v, want errThreshold (exit 1)", err)
				}
			} else if err != nil {
				t.Fatalf("err = %v, want nil (exit 0)", err)
			}
			if out == "" {
				t.Error("nothing was printed to stdout")
			}
		})
	}
}

func TestAnalyzeUsageErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"unknown output format", []string{"-f", badDir, "-o", "yaml"}, "unknown output format"},
		{"unknown --fail-on value", []string{"-f", badDir, "--fail-on", "severe"}, "--fail-on"},
		{"unknown check ID", []string{"-f", badDir, "--disable-checks", "NR099"}, "unknown check ID"},
		{"same check on and off", []string{"-f", badDir, "--enable-checks", "NR006", "--disable-checks", "NR006"}, "both enabled and disabled"},
		{"--namespace with --filename", []string{"-f", badDir, "-n", "shop"}, "only apply to cluster mode"},
		{"--all-namespaces with --filename", []string{"-f", badDir, "-A"}, "only apply to cluster mode"},
		{"--context with --filename", []string{"-f", badDir, "--context", "kind-kind"}, "only apply to cluster mode"},
		{"--namespace with --all-namespaces", []string{"-n", "shop", "-A"}, "can't be used together"},
		{"missing path", []string{"-f", "does-not-exist"}, "loading manifests"},
		{"unknown flag", []string{"--nope"}, "unknown flag"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runCLI(t, append([]string{"analyze"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
			if errors.Is(err, errThreshold) {
				t.Error("usage error was reported as errThreshold (exit 1), want exit 2")
			}
		})
	}
}

func TestAnalyzeOptInFooter(t *testing.T) {
	const footer = "NR006 is off by default"

	out, err := runCLI(t, "analyze", "-f", goodDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, footer) {
		t.Errorf("default run should mention NR006 is off; got:\n%s", out)
	}

	out, err = runCLI(t, "analyze", "-f", goodDir, "--enable-checks", "nr006")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, footer) {
		t.Errorf("NR006 was enabled (lowercase ID), footer should be gone; got:\n%s", out)
	}
}
