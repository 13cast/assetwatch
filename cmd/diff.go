package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/13cast/assetwatch/pkg/diff"
)

var (
	flagDiffJSON             string
	flagDiffFailOnChange     bool
	flagDiffFailOnRegression bool
)

var diffCmd = &cobra.Command{
	Use:   "diff <baseline.json> <current.json>",
	Short: "Compare two JSON audit reports for asset changes and security regressions",
	Example: `  assetwatch diff old_report.json new_report.json
  assetwatch diff old.json new.json --fail-on-regression
  assetwatch diff old.json new.json --json diff.json`,
	Args: cobra.ExactArgs(2),
	RunE: runDiff,
}

func init() {
	diffCmd.Flags().StringVar(&flagDiffJSON, "json", "", "Path to save the diff output as JSON")
	diffCmd.Flags().BoolVar(&flagDiffFailOnChange, "fail-on-change", false, "Exit with code 1 if any changes are detected")
	diffCmd.Flags().BoolVar(&flagDiffFailOnRegression, "fail-on-regression", false, "Exit with code 1 if security or availability regressions are detected")

	rootCmd.AddCommand(diffCmd)
}

func runDiff(_ *cobra.Command, args []string) error {
	baseline, err := diff.LoadReport(args[0])
	if err != nil {
		return err
	}
	current, err := diff.LoadReport(args[1])
	if err != nil {
		return err
	}

	res := diff.Compare(baseline, current)
	res.Print(os.Stdout)

	if flagDiffJSON != "" {
		if err := res.WriteJSON(flagDiffJSON); err != nil {
			return fmt.Errorf("saving diff json: %w", err)
		}
	}

	return checkDiffExit(res, flagDiffFailOnChange, flagDiffFailOnRegression)
}

func checkDiffExit(res *diff.Result, failOnChange, failOnRegression bool) error {
	if failOnRegression && res.HasRegressions() {
		return errors.New("security or availability regressions detected")
	}
	if failOnChange && res.HasChanges() {
		return errors.New("changes detected compared to baseline")
	}
	return nil
}
