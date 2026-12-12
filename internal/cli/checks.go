package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/samceena/nerion/pkg/analyzer"
	"github.com/samceena/nerion/pkg/output"
)

func newChecksCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "checks [CHECK-ID]",
		Short: "List the checks nerion runs, or describe one",
		Example: "  kubectl nerion checks\n" +
			"  kubectl nerion checks NR004",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				return describeCheck(cmd.OutOrStdout(), args[0])
			}
			return listChecks(cmd.OutOrStdout())
		},
	}
}

func listChecks(w io.Writer) error {
	var b strings.Builder
	b.WriteString("ID\tSEVERITY\tDEFAULT\tTITLE\n")
	for _, c := range analyzer.AllChecks() {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", c.ID(), c.Severity(), defaultState(c), c.Title())
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := io.WriteString(tw, b.String()); err != nil {
		return fmt.Errorf("writing checks: %w", err)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("writing checks: %w", err)
	}
	_, err := fmt.Fprintln(w, "\nRun `kubectl nerion checks <ID>` for details.")
	return err
}

func describeCheck(w io.Writer, id string) error {
	for _, c := range analyzer.AllChecks() {
		if strings.EqualFold(c.ID(), strings.TrimSpace(id)) {
			_, err := fmt.Fprintf(w, "%s: %s\nSeverity: %s\nDefault:  %s\n\n%s\n\nMore: %s\n",
				c.ID(), c.Title(), c.Severity(), defaultState(c), c.Description(), output.CheckDocURL(c.ID()))
			return err
		}
	}
	return fmt.Errorf("unknown check ID %q (run `kubectl nerion checks` to list them)", id)
}

func defaultState(c analyzer.Check) string {
	if c.DefaultEnabled() {
		return "on"
	}
	return "off (opt-in)"
}
