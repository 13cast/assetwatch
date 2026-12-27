// Package reporter formats and exports AssetWatch audit results
// to terminal tables, JSON files, and CSV spreadsheets.
package reporter

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fatih/color"

	"github.com/13cast/assetwatch/pkg/http_inspector"
)

// Report aggregates all audit results for a root domain.
type Report struct {
	Domain     string                           `json:"domain"`
	ScanTime   time.Time                        `json:"scan_time"`
	TotalHosts int                              `json:"total_hosts"`
	Reachable  int                              `json:"reachable"`
	Results    []http_inspector.HostAuditResult `json:"results"`
}

// NewReport constructs a Report from domain and inspection results.
func NewReport(domain string, results []http_inspector.HostAuditResult) *Report {
	sort.Slice(results, func(i, j int) bool {
		return results[i].Host < results[j].Host
	})

	reachableCount := 0
	for _, r := range results {
		if r.Reachable {
			reachableCount++
		}
	}

	return &Report{
		Domain:     domain,
		ScanTime:   time.Now().UTC(),
		TotalHosts: len(results),
		Reachable:  reachableCount,
		Results:    results,
	}
}

type cell struct {
	text  string
	paint func(string, ...any) string
}

func plainCell(text string) cell {
	return cell{text: text}
}

func (c cell) render(width int) string {
	pad := width - utf8.RuneCountInString(c.text)
	if pad < 0 {
		pad = 0
	}
	rendered := c.text
	if c.paint != nil {
		rendered = c.paint(c.text)
	}
	return rendered + strings.Repeat(" ", pad)
}

// PrintTable formats the results into an aligned, colorised terminal table.
// Column widths are computed on visible runes so ANSI color codes never skew alignment.
func (r *Report) PrintTable(w io.Writer) {
	fmt.Fprintf(w, "\n%s %s (%d hosts discovered, %d active)\n\n",
		color.New(color.FgCyan, color.Bold).Sprint("AUDIT REPORT:"),
		r.Domain,
		r.TotalHosts,
		r.Reachable,
	)

	const gap = "   "
	headers := []string{"HOST", "STATUS", "HSTS", "CSP", "XFO", "TLS DAYS", "TECH STACK"}
	dividers := []string{"----", "------", "----", "---", "---", "--------", "----------"}

	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}

	rows := make([][]cell, 0, len(r.Results))
	for _, res := range r.Results {
		techStr := strings.Join(res.Technologies, ", ")
		if techStr == "" {
			techStr = "-"
		}
		row := []cell{
			plainCell(res.Host),
			statusCell(res.StatusCode, res.Reachable),
			headerCell(res.SecurityHeaders.HSTS, res.Reachable),
			headerCell(res.SecurityHeaders.CSP, res.Reachable),
			headerCell(res.SecurityHeaders.XFrameOptions, res.Reachable),
			tlsCell(res.TLS, res.Reachable),
			plainCell(techStr),
		}
		for i, c := range row {
			if l := utf8.RuneCountInString(c.text); l > widths[i] {
				widths[i] = l
			}
		}
		rows = append(rows, row)
	}

	bold := color.New(color.Bold).SprintFunc()
	headerParts := make([]string, len(headers))
	divParts := make([]string, len(dividers))
	for i := range headers {
		headerParts[i] = bold(padRight(headers[i], widths[i]))
		divParts[i] = padRight(dividers[i], widths[i])
	}
	fmt.Fprintln(w, strings.Join(headerParts, gap))
	fmt.Fprintln(w, strings.Join(divParts, gap))

	for _, row := range rows {
		parts := make([]string, len(row))
		for i, c := range row {
			if i == len(row)-1 {
				// No trailing spaces needed on the last column.
				parts[i] = c.render(0)
			} else {
				parts[i] = c.render(widths[i])
			}
		}
		fmt.Fprintln(w, strings.Join(parts, gap))
	}

	fmt.Fprintln(w)
}

func padRight(s string, width int) string {
	pad := width - utf8.RuneCountInString(s)
	if pad <= 0 {
		return s
	}
	return s + strings.Repeat(" ", pad)
}

// WriteJSON exports the report as indented JSON to the target file path.
func (r *Report) WriteJSON(filePath string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling json: %w", err)
	}
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return fmt.Errorf("writing json file: %w", err)
	}
	return nil
}

// WriteCSV exports the audit results to a CSV file.
func (r *Report) WriteCSV(filePath string) error {
	f, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("creating csv file: %w", err)
	}
	defer f.Close()

	writer := csv.NewWriter(f)
	defer writer.Flush()

	header := []string{
		"Host", "URL", "Reachable", "StatusCode",
		"HSTS", "CSP", "XFrameOptions", "XContentTypeOptions",
		"TLSValid", "TLSIssuer", "TLSDaysLeft", "TLSExpiry",
		"Technologies", "Error",
	}
	if err := writer.Write(header); err != nil {
		return err
	}

	for _, res := range r.Results {
		expiryStr := ""
		if !res.TLS.Expiry.IsZero() {
			expiryStr = res.TLS.Expiry.Format(time.RFC3339)
		}

		row := []string{
			res.Host,
			res.URL,
			strconv.FormatBool(res.Reachable),
			strconv.Itoa(res.StatusCode),
			strconv.FormatBool(res.SecurityHeaders.HSTS),
			strconv.FormatBool(res.SecurityHeaders.CSP),
			strconv.FormatBool(res.SecurityHeaders.XFrameOptions),
			strconv.FormatBool(res.SecurityHeaders.XContentTypeOptions),
			strconv.FormatBool(res.TLS.Valid),
			res.TLS.Issuer,
			strconv.Itoa(res.TLS.DaysLeft),
			expiryStr,
			strings.Join(res.Technologies, "; "),
			res.Error,
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}

	return nil
}

func statusCell(code int, reachable bool) cell {
	if !reachable {
		return cell{text: "UNREACHABLE", paint: color.RedString}
	}
	str := strconv.Itoa(code)
	switch {
	case code >= 200 && code < 300:
		return cell{text: str, paint: color.GreenString}
	case code >= 300 && code < 400:
		return cell{text: str, paint: color.CyanString}
	case code >= 400 && code < 500:
		return cell{text: str, paint: color.YellowString}
	default:
		return cell{text: str, paint: color.RedString}
	}
}

func headerCell(b bool, reachable bool) cell {
	if !reachable {
		return plainCell("-")
	}
	if b {
		return cell{text: "✓", paint: color.GreenString}
	}
	return cell{text: "✗", paint: color.RedString}
}

func tlsCell(t http_inspector.TLSSummary, reachable bool) cell {
	if !reachable || t.Expiry.IsZero() {
		return plainCell("-")
	}
	if !t.Valid {
		return cell{text: "INVALID", paint: color.RedString}
	}
	if t.DaysLeft <= 0 {
		return cell{text: "EXPIRED", paint: color.RedString}
	}
	str := fmt.Sprintf("%dd", t.DaysLeft)
	if t.DaysLeft < 14 {
		return cell{text: str, paint: color.YellowString}
	}
	return cell{text: str, paint: color.GreenString}
}
