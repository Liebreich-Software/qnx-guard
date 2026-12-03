package rules

import (
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestCatalogCompletenessAndMetadata(t *testing.T) {
	if len(Catalog) < 30 {
		t.Fatalf("expected at least 30 catalog rules, got %d", len(Catalog))
	}
	for id, meta := range Catalog {
		t.Run(id, func(t *testing.T) {
			if meta.ID != id {
				t.Fatalf("key %q mismatches meta.ID %q", id, meta.ID)
			}
			if meta.Title == "" || meta.Description == "" || meta.Remediation == "" {
				t.Fatalf("rule %s has empty metadata", id)
			}
			if model.SeverityRank(meta.Severity) == 0 {
				t.Fatalf("rule %s has invalid severity %q", id, meta.Severity)
			}
			if len(meta.Compliance) == 0 {
				t.Fatalf("rule %s has no regulatory compliance mapping", id)
			}
		})
	}
}

func TestNewFindingPopulatesAndOverridesDetail(t *testing.T) {
	f := NewFinding("QNX8-BLD-001", "a.build", 10, "procnto -m~r", "custom detail")
	if f.Severity != model.SeverityCritical || f.Description != "custom detail" || len(f.Compliance) == 0 {
		t.Fatalf("unexpected finding: %+v", f)
	}
	unknown := NewFinding("UNKNOWN-999", "x", 1, "ev", "fallback")
	if unknown.RuleID != "UNKNOWN-999" || unknown.Severity != model.SeverityMedium {
		t.Fatalf("unexpected fallback finding: %+v", unknown)
	}
}
