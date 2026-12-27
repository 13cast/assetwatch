package cmd

import (
	"testing"

	"github.com/13cast/assetwatch/pkg/diff"
	"github.com/13cast/assetwatch/pkg/http_inspector"
)

func TestRootCommand(t *testing.T) {
	if rootCmd == nil {
		t.Fatal("expected rootCmd to be initialized")
	}
	if auditCmd == nil {
		t.Fatal("expected auditCmd to be initialized")
	}
	if diffCmd == nil {
		t.Fatal("expected diffCmd to be initialized")
	}

	if flag := auditCmd.Flags().Lookup("domain"); flag == nil {
		t.Error("expected --domain flag to exist")
	}
	if flag := auditCmd.Flags().Lookup("baseline"); flag == nil {
		t.Error("expected --baseline flag to exist")
	}
	if flag := auditCmd.Flags().Lookup("alive"); flag == nil {
		t.Error("expected --alive flag to exist")
	}

	workersFlag := auditCmd.Flags().Lookup("workers")
	if workersFlag == nil || workersFlag.DefValue != "10" {
		t.Errorf("expected default workers 10, got %v", workersFlag)
	}
}

func TestCheckDiffExit(t *testing.T) {
	noChanges := &diff.Result{}
	if err := checkDiffExit(noChanges, true, true); err != nil {
		t.Errorf("expected nil error when no changes, got %v", err)
	}

	addedOnly := &diff.Result{
		AddedHosts: []http_inspector.HostAuditResult{{Host: "new.example.com"}},
	}
	if err := checkDiffExit(addedOnly, false, true); err != nil {
		t.Errorf("expected nil error when failOnChange=false and no regressions, got %v", err)
	}
	if err := checkDiffExit(addedOnly, true, false); err == nil {
		t.Error("expected error when failOnChange=true and host added")
	}

	withRegression := &diff.Result{
		HostChanges: []diff.HostDiff{
			{
				Host:    "app.example.com",
				Changes: []diff.Change{{Field: "hsts", Before: "true", After: "false", Regression: true}},
			},
		},
	}
	if err := checkDiffExit(withRegression, false, true); err == nil {
		t.Error("expected error when failOnRegression=true and regression present")
	}
}

func TestSanitizeDomain(t *testing.T) {
	cases := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"example.com", "example.com", false},
		{"  EXAMPLE.COM  ", "example.com", false},
		{"https://example.com", "example.com", false},
		{"http://api.example.com:8080/v1/test?q=1#frag", "api.example.com", false},
		{"sub.domain.co.uk.", "sub.domain.co.uk", false},
		{"", "", true},
		{"nodotdomain", "", true},
		{"has space.com", "", true},
	}

	for _, tc := range cases {
		got, err := sanitizeDomain(tc.input)
		if (err != nil) != tc.wantErr {
			t.Errorf("sanitizeDomain(%q) unexpected err status: %v", tc.input, err)
			continue
		}
		if got != tc.want {
			t.Errorf("sanitizeDomain(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}
