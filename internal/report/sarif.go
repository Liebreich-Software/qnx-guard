package report

import (
	"encoding/json"
	"sort"

	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	FullDescription  sarifMessage     `json:"fullDescription"`
	Help             sarifMessage     `json:"help"`
	Properties       sarifRuleProps   `json:"properties,omitempty"`
}

type sarifRuleProps struct {
	Tags []string `json:"tags,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// RenderSARIF produces a valid SARIF 2.1.0 JSON payload for GitHub Code Scanning and CI gates.
func RenderSARIF(rep model.AuditReport) ([]byte, error) {
	ruleIDs := make([]string, 0, len(rules.Catalog))
	for id := range rules.Catalog {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	sRules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		m := rules.Catalog[id]
		tags := []string{"qnx8", m.Category}
		for _, c := range m.Compliance {
			tags = append(tags, c.Standard)
		}
		sRules = append(sRules, sarifRule{
			ID:               m.ID,
			Name:             m.ID,
			ShortDescription: sarifMessage{Text: m.Title},
			FullDescription:  sarifMessage{Text: m.Description},
			Help:             sarifMessage{Text: m.Remediation},
			Properties:       sarifRuleProps{Tags: tags},
		})
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		loc := sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: f.File},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
		}
		msg := f.Description
		if f.Evidence != "" {
			msg += " Evidence: " + f.Evidence
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{loc},
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "qnx-guard",
						Version:        rep.ToolVersion,
						InformationURI: "https://github.com/qnx-guard/qnx-guard",
						Rules:          sRules,
					},
				},
				Results: results,
			},
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
