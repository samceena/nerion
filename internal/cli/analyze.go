package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/samceena/nerion/pkg/analyzer"
	"github.com/samceena/nerion/pkg/loader"
	"github.com/samceena/nerion/pkg/output"
)

var errThreshold = errors.New("findings at or above the --fail-on severity")

type analyzeFlags struct {
	files         []string
	namespace     string
	allNamespaces bool
	kubeContext   string
	output        string
	failOn        string
	exclude       []string
	disableChecks []string
	enableChecks  []string
}

func newAnalyzeCommand() *cobra.Command {
	var fl analyzeFlags

	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze NetworkPolicies in YAML files or a live Kubernetes cluster",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAnalyze(cmd, fl)
		},
	}

	f := cmd.Flags()

	f.StringSliceVarP(&fl.files, "filename", "f", nil, "YAML files or directories to analyze")
	f.StringVarP(&fl.namespace, "namespace", "n", "", "analyze only this namespace (cluster mode)")
	f.BoolVarP(&fl.allNamespaces, "all-namespaces", "A", false, "analyze all namespaces (the default in cluster mode)")
	f.StringVar(&fl.kubeContext, "context", "", "kubeconfig context to use (cluster mode)")
	f.StringVarP(&fl.output, "output", "o", string(output.FormatTable),
		fmt.Sprintf("output format, one of %v", output.Formats))
	f.StringVar(&fl.failOn, "fail-on", "none", "exit 1 if any finding is at or above this severity: none|info|low|medium|high|critical")
	f.StringSliceVar(&fl.exclude, "exclude-namespaces", slices.Clone(analyzer.DefaultExcludedNamespaces), "namespaces to skip (replaces the defaults)")
	f.StringSliceVar(&fl.disableChecks, "disable-checks", nil, "check IDs to turn off, e.g. NR003")
	f.StringSliceVar(&fl.enableChecks, "enable-checks", nil, "opt-in check IDs to turn on, e.g. NR006")
	return cmd
}

func runAnalyze(cmd *cobra.Command, fl analyzeFlags) error {
	format, err := output.ParseFormat(fl.output)
	if err != nil {
		return err
	}
	threshold, failEnabled, err := parseFailOn(fl.failOn)
	if err != nil {
		return err
	}

	in, err := loadInput(cmd, fl)
	if err != nil {
		return err
	}

	opts := analyzer.Options{
		ExcludeNamespaces: fl.exclude,
		DisabledChecks:    fl.disableChecks,
		EnabledChecks:     fl.enableChecks,
	}
	findings, err := analyzer.Analyze(in, opts)
	if err != nil {
		return err
	}

	report := output.Report{Findings: findings, NotRun: optInNotRun(fl.enableChecks)}
	if err := output.Write(cmd.OutOrStdout(), format, report); err != nil {
		return err
	}

	if failEnabled && anyAtOrAbove(findings, threshold) {
		return errThreshold
	}
	return nil
}

func parseFailOn(v string) (s analyzer.Severity, ok bool, err error) {
	if strings.EqualFold(strings.TrimSpace(v), "none") {
		return 0, false, nil
	}
	s, err = analyzer.ParseSeverity(v)
	if err != nil {
		return 0, false, fmt.Errorf("--fail-on: %w", err)
	}
	return s, true, nil
}

func optInNotRun(enabled []string) []string {
	var ids []string
	for _, c := range analyzer.AllChecks() {
		if c.DefaultEnabled() {
			continue
		}
		on := slices.ContainsFunc(enabled, func(id string) bool {
			return strings.EqualFold(strings.TrimSpace(id), c.ID())
		})
		if !on {
			ids = append(ids, c.ID())
		}
	}
	return ids
}

func anyAtOrAbove(findings []analyzer.Finding, min analyzer.Severity) bool {
	return slices.ContainsFunc(findings, func(f analyzer.Finding) bool {
		return f.Severity >= min
	})
}

func loadInput(cmd *cobra.Command, fl analyzeFlags) (analyzer.Input, error) {
	if fl.namespace != "" && fl.allNamespaces {
		return analyzer.Input{}, errors.New("--namespace and --all-namespaces can't be used together")
	}
	if len(fl.files) > 0 {
		if fl.namespace != "" || fl.allNamespaces || fl.kubeContext != "" {
			return analyzer.Input{}, errors.New("--namespace, --all-namespaces and --context only apply to cluster mode, not with --filename")
		}
		in, err := loader.LoadFiles(fl.files)
		if err != nil {
			return analyzer.Input{}, fmt.Errorf("loading manifests: %w", err)
		}
		return in, nil
	}
	clients, err := loader.NewClients(fl.kubeContext)
	if err != nil {
		return analyzer.Input{}, err
	}
	in, err := loader.LoadCluster(cmd.Context(), clients, fl.namespace)
	if err != nil {
		return analyzer.Input{}, fmt.Errorf("reading cluster: %w", err)
	}
	return in, nil
}
