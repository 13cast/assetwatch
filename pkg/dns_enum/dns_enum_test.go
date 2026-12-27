package dns_enum

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestDeduplicateAndFilter(t *testing.T) {
	cases := []struct {
		name    string
		entries []crtShEntry
		root    string
		want    []string
	}{
		{
			name: "basic dedup and wildcard strip",
			entries: []crtShEntry{
				{NameValue: "example.com"},
				{NameValue: "www.example.com"},
				{NameValue: "www.example.com"},
				{NameValue: "*.example.com"},
				{NameValue: "unrelated.org"},
			},
			root: "example.com",
			want: []string{"example.com", "www.example.com"},
		},
		{
			name: "multiline name_value",
			entries: []crtShEntry{
				{NameValue: "a.example.com\nb.example.com"},
			},
			root: "example.com",
			want: []string{"a.example.com", "b.example.com"},
		},
		{
			name: "normalisation uppercase and whitespace",
			entries: []crtShEntry{
				{NameValue: "  API.EXAMPLE.COM.  "},
			},
			root: "example.com",
			want: []string{"api.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := deduplicateAndFilter(tc.entries, tc.root)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEnumerate_MockServer(t *testing.T) {
	payload := []crtShEntry{
		{NameValue: "example.com", IssuerName: "Let's Encrypt"},
		{NameValue: "www.example.com\nmail.example.com", IssuerName: "Let's Encrypt"},
		{NameValue: "*.example.com", IssuerName: "DigiCert"},
		{NameValue: "unrelated.org", IssuerName: "Some CA"},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			t.Fatalf("encode mock response: %v", err)
		}
	}))
	defer srv.Close()

	enum := New(WithBaseURL(srv.URL), WithTimeout(2*time.Second))
	res, err := enum.Enumerate(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Enumerate returned error: %v", err)
	}

	want := []string{"example.com", "mail.example.com", "www.example.com"}
	if !reflect.DeepEqual(res.Subdomains, want) {
		t.Errorf("got %v, want %v", res.Subdomains, want)
	}
}

func TestFetchHackerTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("api.example.com,93.184.216.34\nwww.example.com,93.184.216.34\nunrelated.org,1.2.3.4\n"))
	}))
	defer srv.Close()

	enum := New(WithFallbackBaseURL(srv.URL), WithTimeout(2*time.Second))
	got, err := enum.fetchHackerTarget(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("fetchHackerTarget returned error: %v", err)
	}

	want := []string{"api.example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
