package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/correlator"
	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestSARIFValidSchemaAndFindings(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "vulnerable_automotive_ecu")
	rep, err := correlator.RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderSARIF(rep)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", parsed["version"])
	}
	runs, ok := parsed["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 SARIF run")
	}
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != len(rep.Findings) {
		t.Fatalf("expected %d SARIF results, got %d", len(rep.Findings), len(results))
	}
}

func TestHTMLDashboardRendersBothStates(t *testing.T) {
	for _, tc := range []struct {
		dir      string
		expected string
	}{
		{filepath.Join("..", "..", "examples", "vulnerable_automotive_ecu"), "Grade F"},
		{filepath.Join("..", "..", "examples", "hardened_automotive_ecu"), "Grade A&#43;"},
	} {
		rep, err := correlator.RunAudit(tc.dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
		if err != nil {
			t.Fatal(err)
		}
		html, err := RenderHTML(rep)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html, "QNX-Guard Safety &amp; Security Policy Studio") {
			t.Fatalf("HTML missing dashboard header")
		}
		if !strings.Contains(html, tc.expected) {
			t.Fatalf("HTML missing expected grade %q", tc.expected)
		}
		if !strings.Contains(html, "secpol-graph-stage") {
			t.Fatalf("HTML missing secpol graph stage")
		}
	}
}

func TestMarkdownAndTerminalReports(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "hardened_automotive_ecu")
	rep, err := correlator.RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	md := RenderMarkdown(rep)
	if !strings.Contains(md, "100 / 100") || !strings.Contains(md, "ISO 26262-6") || !strings.Contains(md, "UNECE R155") {
		t.Fatalf("Markdown report missing expected compliance summary")
	}
	term := RenderTerminal(rep)
	if !strings.Contains(term, "ALL CHECKS PASSED") || !strings.Contains(term, "100/100") {
		t.Fatalf("Terminal report missing PASS summary: %s", term)
	}
}
