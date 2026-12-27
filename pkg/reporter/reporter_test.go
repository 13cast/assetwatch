package reporter_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fatih/color"

	"github.com/13cast/assetwatch/pkg/http_inspector"
	"github.com/13cast/assetwatch/pkg/reporter"
)

func TestReporter_Outputs(t *testing.T) {
	results := []http_inspector.HostAuditResult{
		{
			Host:       "app.example.com",
			URL:        "https://app.example.com",
			Reachable:  true,
			StatusCode: 200,
			SecurityHeaders: http_inspector.SecurityHeaders{
				HSTS:          true,
				CSP:           true,
				XFrameOptions: true,
			},
			TLS: http_inspector.TLSSummary{
				Valid:    true,
				Issuer:   "Let's Encrypt",
				DaysLeft: 65,
				Expiry:   time.Now().Add(65 * 24 * time.Hour),
			},
			Technologies: []string{"Nginx", "React"},
		},
		{
			Host:       "dead.example.com",
			URL:        "https://dead.example.com",
			Reachable:  false,
			StatusCode: 0,
			Error:      "dial tcp: lookup dead.example.com: no such host",
		},
	}

	rep := reporter.NewReport("example.com", results)

	// Test Table Output
	var buf bytes.Buffer
	rep.PrintTable(&buf)
	tableStr := buf.String()
	if len(tableStr) == 0 {
		t.Fatalf("expected non-empty table output")
	}

	// Test JSON Output
	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "report.json")
	if err := rep.WriteJSON(jsonPath); err != nil {
		t.Fatalf("failed to write json: %v", err)
	}
	jsonData, err := os.ReadFile(jsonPath)
	if err != nil || len(jsonData) == 0 {
		t.Fatalf("failed reading written json: %v", err)
	}

	// Test CSV Output
	csvPath := filepath.Join(tmpDir, "report.csv")
	if err := rep.WriteCSV(csvPath); err != nil {
		t.Fatalf("failed to write csv: %v", err)
	}
	csvData, err := os.ReadFile(csvPath)
	if err != nil || len(csvData) == 0 {
		t.Fatalf("failed reading written csv: %v", err)
	}
}

func TestReporter_TableAlignmentWithColors(t *testing.T) {
	prevNoColor := color.NoColor
	color.NoColor = false
	defer func() { color.NoColor = prevNoColor }()

	results := []http_inspector.HostAuditResult{
		{
			Host:         "example.com",
			Reachable:    true,
			StatusCode:   200,
			TLS:          http_inspector.TLSSummary{Valid: true, DaysLeft: 57, Expiry: time.Now().Add(57 * 24 * time.Hour)},
			Technologies: []string{"Cloudflare"},
		},
		{
			Host:      "dev.example.com",
			Reachable: false,
		},
	}

	rep := reporter.NewReport("example.com", results)
	var buf bytes.Buffer
	rep.PrintTable(&buf)

	ansiRe := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	stripped := ansiRe.ReplaceAllString(buf.String(), "")

	var headerLine, appLine, deadLine string
	for _, line := range strings.Split(stripped, "\n") {
		switch {
		case strings.HasPrefix(line, "HOST"):
			headerLine = line
		case strings.HasPrefix(line, "example.com"):
			appLine = line
		case strings.HasPrefix(line, "dev.example.com"):
			deadLine = line
		}
	}

	if headerLine == "" || appLine == "" || deadLine == "" {
		t.Fatalf("missing expected lines in table:\n%s", stripped)
	}

	headerIdx := utf8.RuneCountInString(headerLine[:strings.Index(headerLine, "TECH STACK")])
	appIdx := utf8.RuneCountInString(appLine[:strings.Index(appLine, "Cloudflare")])
	if headerIdx != appIdx {
		t.Errorf("misaligned TECH STACK column (%d vs %d):\n%s\n%s\n%s", headerIdx, appIdx, headerLine, appLine, deadLine)
	}
}
