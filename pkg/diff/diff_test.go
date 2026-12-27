package diff_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/13cast/assetwatch/pkg/diff"
	"github.com/13cast/assetwatch/pkg/http_inspector"
	"github.com/13cast/assetwatch/pkg/reporter"
)

func TestCompare_DetectsChangesAndRegressions(t *testing.T) {
	now := time.Now().UTC()

	baseline := &reporter.Report{
		Domain:   "example.com",
		ScanTime: now.Add(-24 * time.Hour),
		Results: []http_inspector.HostAuditResult{
			{
				Host:       "app.example.com",
				Reachable:  true,
				StatusCode: 200,
				SecurityHeaders: http_inspector.SecurityHeaders{
					HSTS: true,
					CSP:  true,
				},
				TLS:          http_inspector.TLSSummary{Valid: true},
				Technologies: []string{"Nginx"},
			},
			{
				Host:      "old.example.com",
				Reachable: true,
			},
		},
	}

	current := &reporter.Report{
		Domain:   "example.com",
		ScanTime: now,
		Results: []http_inspector.HostAuditResult{
			{
				Host:       "app.example.com",
				Reachable:  true,
				StatusCode: 200,
				SecurityHeaders: http_inspector.SecurityHeaders{
					HSTS: false, // regression
					CSP:  true,
				},
				TLS:          http_inspector.TLSSummary{Valid: true},
				Technologies: []string{"Cloudflare", "Nginx"},
			},
			{
				Host:       "new.example.com",
				Reachable:  true,
				StatusCode: 200,
			},
		},
	}

	res := diff.Compare(baseline, current)

	if !res.HasChanges() {
		t.Fatal("expected changes to be detected")
	}
	if !res.HasRegressions() {
		t.Fatal("expected HSTS removal to be flagged as a regression")
	}
	if len(res.AddedHosts) != 1 || res.AddedHosts[0].Host != "new.example.com" {
		t.Errorf("unexpected added hosts: %+v", res.AddedHosts)
	}
	if len(res.RemovedHosts) != 1 || res.RemovedHosts[0].Host != "old.example.com" {
		t.Errorf("unexpected removed hosts: %+v", res.RemovedHosts)
	}
	if len(res.HostChanges) != 1 || res.HostChanges[0].Host != "app.example.com" {
		t.Fatalf("unexpected host changes: %+v", res.HostChanges)
	}

	var buf bytes.Buffer
	res.Print(&buf)
	out := buf.String()
	if !strings.Contains(out, "[REGRESSION]") {
		t.Errorf("expected [REGRESSION] tag in output:\n%s", out)
	}
}

func TestCompare_NoChanges(t *testing.T) {
	rep := &reporter.Report{
		Domain: "example.com",
		Results: []http_inspector.HostAuditResult{
			{Host: "example.com", Reachable: true, StatusCode: 200},
		},
	}

	res := diff.Compare(rep, rep)
	if res.HasChanges() {
		t.Errorf("expected no changes, got %+v", res)
	}
	if res.HasRegressions() {
		t.Errorf("expected no regressions")
	}
}

func TestLoadReportAndWriteJSON(t *testing.T) {
	tmp := t.TempDir()
	reportPath := filepath.Join(tmp, "report.json")

	rep := reporter.NewReport("example.com", []http_inspector.HostAuditResult{
		{Host: "example.com", Reachable: true, StatusCode: 200},
	})
	if err := rep.WriteJSON(reportPath); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	loaded, err := diff.LoadReport(reportPath)
	if err != nil {
		t.Fatalf("LoadReport: %v", err)
	}
	if loaded.Domain != "example.com" || len(loaded.Results) != 1 {
		t.Fatalf("unexpected loaded report: %+v", loaded)
	}

	diffPath := filepath.Join(tmp, "diff.json")
	res := diff.Compare(loaded, loaded)
	if err := res.WriteJSON(diffPath); err != nil {
		t.Fatalf("diff WriteJSON: %v", err)
	}
}
