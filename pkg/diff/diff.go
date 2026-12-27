// Package diff compares two AssetWatch JSON reports and highlights
// added/removed hosts, status changes, and security regressions.
package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/fatih/color"

	"github.com/13cast/assetwatch/pkg/http_inspector"
	"github.com/13cast/assetwatch/pkg/reporter"
)

// Change describes a single attribute change on an existing host.
type Change struct {
	Field      string `json:"field"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Regression bool   `json:"regression"`
}

// HostDiff aggregates all changes for a single host present in both reports.
type HostDiff struct {
	Host    string   `json:"host"`
	Changes []Change `json:"changes"`
}

// HasRegressions reports whether any change on this host is a security or availability regression.
func (h HostDiff) HasRegressions() bool {
	for _, c := range h.Changes {
		if c.Regression {
			return true
		}
	}
	return false
}

// Result holds the complete comparison between a baseline and a current report.
type Result struct {
	Domain       string                           `json:"domain"`
	BaselineTime time.Time                        `json:"baseline_time"`
	CurrentTime  time.Time                        `json:"current_time"`
	AddedHosts   []http_inspector.HostAuditResult `json:"added_hosts,omitempty"`
	RemovedHosts []http_inspector.HostAuditResult `json:"removed_hosts,omitempty"`
	HostChanges  []HostDiff                       `json:"host_changes,omitempty"`
}

// HasChanges returns true if any hosts were added, removed, or modified.
func (r *Result) HasChanges() bool {
	return len(r.AddedHosts) > 0 || len(r.RemovedHosts) > 0 || len(r.HostChanges) > 0
}

// HasRegressions returns true if any host experienced a security or availability regression.
func (r *Result) HasRegressions() bool {
	for _, h := range r.HostChanges {
		if h.HasRegressions() {
			return true
		}
	}
	return false
}

// LoadReport reads and parses a JSON report file produced by AssetWatch.
func LoadReport(path string) (*reporter.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading report %s: %w", path, err)
	}
	var rep reporter.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parsing report %s: %w", path, err)
	}
	return &rep, nil
}

// Compare diffs current against baseline and returns a structured Result.
func Compare(baseline, current *reporter.Report) *Result {
	res := &Result{
		Domain:       current.Domain,
		BaselineTime: baseline.ScanTime,
		CurrentTime:  current.ScanTime,
	}
	if res.Domain == "" {
		res.Domain = baseline.Domain
	}

	baseMap := make(map[string]http_inspector.HostAuditResult, len(baseline.Results))
	for _, h := range baseline.Results {
		baseMap[h.Host] = h
	}

	currMap := make(map[string]http_inspector.HostAuditResult, len(current.Results))
	for _, h := range current.Results {
		currMap[h.Host] = h
	}

	for _, curr := range current.Results {
		prev, exists := baseMap[curr.Host]
		if !exists {
			res.AddedHosts = append(res.AddedHosts, curr)
			continue
		}
		if changes := diffHost(prev, curr); len(changes) > 0 {
			res.HostChanges = append(res.HostChanges, HostDiff{
				Host:    curr.Host,
				Changes: changes,
			})
		}
	}

	for _, prev := range baseline.Results {
		if _, exists := currMap[prev.Host]; !exists {
			res.RemovedHosts = append(res.RemovedHosts, prev)
		}
	}

	sort.Slice(res.AddedHosts, func(i, j int) bool { return res.AddedHosts[i].Host < res.AddedHosts[j].Host })
	sort.Slice(res.RemovedHosts, func(i, j int) bool { return res.RemovedHosts[i].Host < res.RemovedHosts[j].Host })
	sort.Slice(res.HostChanges, func(i, j int) bool { return res.HostChanges[i].Host < res.HostChanges[j].Host })

	return res
}

func diffHost(prev, curr http_inspector.HostAuditResult) []Change {
	var changes []Change

	if prev.Reachable != curr.Reachable {
		changes = append(changes, Change{
			Field:      "reachable",
			Before:     fmt.Sprintf("%t", prev.Reachable),
			After:      fmt.Sprintf("%t", curr.Reachable),
			Regression: prev.Reachable && !curr.Reachable,
		})
	}

	// Only compare HTTP/TLS details when both scans reached the host.
	if prev.Reachable && curr.Reachable {
		if prev.StatusCode != curr.StatusCode {
			changes = append(changes, Change{
				Field:      "status_code",
				Before:     fmt.Sprintf("%d", prev.StatusCode),
				After:      fmt.Sprintf("%d", curr.StatusCode),
				Regression: curr.StatusCode >= 500 && prev.StatusCode < 500,
			})
		}

		headerChecks := []struct {
			name string
			old  bool
			new  bool
		}{
			{"hsts", prev.SecurityHeaders.HSTS, curr.SecurityHeaders.HSTS},
			{"csp", prev.SecurityHeaders.CSP, curr.SecurityHeaders.CSP},
			{"x_frame_options", prev.SecurityHeaders.XFrameOptions, curr.SecurityHeaders.XFrameOptions},
			{"x_content_type_options", prev.SecurityHeaders.XContentTypeOptions, curr.SecurityHeaders.XContentTypeOptions},
		}
		for _, hc := range headerChecks {
			if hc.old != hc.new {
				changes = append(changes, Change{
					Field:      hc.name,
					Before:     fmt.Sprintf("%t", hc.old),
					After:      fmt.Sprintf("%t", hc.new),
					Regression: hc.old && !hc.new,
				})
			}
		}

		if prev.TLS.Valid != curr.TLS.Valid {
			changes = append(changes, Change{
				Field:      "tls_valid",
				Before:     fmt.Sprintf("%t", prev.TLS.Valid),
				After:      fmt.Sprintf("%t", curr.TLS.Valid),
				Regression: prev.TLS.Valid && !curr.TLS.Valid,
			})
		}

		prevTech := strings.Join(prev.Technologies, ", ")
		currTech := strings.Join(curr.Technologies, ", ")
		if prevTech != currTech {
			changes = append(changes, Change{
				Field:  "technologies",
				Before: emptyDash(prevTech),
				After:  emptyDash(currTech),
			})
		}
	}

	return changes
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Print writes a human-readable diff summary to w.
func (r *Result) Print(w io.Writer) {
	fmt.Fprintf(w, "\n%s %s (+%d added, -%d removed, ~%d changed)\n",
		color.New(color.FgCyan, color.Bold).Sprint("DIFF SUMMARY:"),
		r.Domain,
		len(r.AddedHosts),
		len(r.RemovedHosts),
		len(r.HostChanges),
	)

	if !r.HasChanges() {
		fmt.Fprintln(w, color.GreenString("No changes detected compared to baseline."))
		fmt.Fprintln(w)
		return
	}

	if len(r.AddedHosts) > 0 {
		fmt.Fprintln(w, color.GreenString("\nAdded hosts:"))
		for _, h := range r.AddedHosts {
			status := "UNREACHABLE"
			if h.Reachable {
				status = fmt.Sprintf("%d", h.StatusCode)
			}
			fmt.Fprintf(w, "  + %s (%s)\n", h.Host, status)
		}
	}

	if len(r.RemovedHosts) > 0 {
		fmt.Fprintln(w, color.YellowString("\nRemoved hosts:"))
		for _, h := range r.RemovedHosts {
			fmt.Fprintf(w, "  - %s\n", h.Host)
		}
	}

	if len(r.HostChanges) > 0 {
		fmt.Fprintln(w, "\nChanged hosts:")
		for _, hd := range r.HostChanges {
			fmt.Fprintf(w, "  ~ %s\n", hd.Host)
			for _, c := range hd.Changes {
				tag := ""
				if c.Regression {
					tag = " " + color.RedString("[REGRESSION]")
				}
				fmt.Fprintf(w, "      %s: %s -> %s%s\n", c.Field, c.Before, c.After, tag)
			}
		}
	}

	fmt.Fprintln(w)
}

// WriteJSON exports the diff result as indented JSON.
func (r *Result) WriteJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling diff json: %w", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing diff json: %w", err)
	}
	return nil
}
