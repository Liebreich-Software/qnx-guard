package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIAllOutputFormats(t *testing.T) {
	bin := buildTestBinary(t)
	target := filepath.Join("..", "..", "examples", "hardened_automotive_ecu")

	for _, fmtName := range []string{"json", "sarif", "markdown", "html", "terminal"} {
		t.Run(fmtName, func(t *testing.T) {
			out, err := exec.Command(bin, "audit", target, "--format", fmtName).CombinedOutput()
			if err != nil {
				t.Fatalf("format %s failed: %v\n%s", fmtName, err, string(out))
			}
			s := string(out)
			switch fmtName {
			case "json", "sarif":
				var m map[string]any
				if err := json.Unmarshal(out, &m); err != nil {
					t.Fatalf("invalid JSON for %s: %v", fmtName, err)
				}
			case "markdown":
				if !strings.Contains(s, "# QNX-Guard Safety & Security Compliance Report") {
					t.Fatalf("unexpected markdown output")
				}
			case "html":
				if !strings.Contains(s, "<!DOCTYPE html>") {
					t.Fatalf("unexpected html output")
				}
			case "terminal":
				if !strings.Contains(s, "QNX-GUARD") {
					t.Fatalf("unexpected terminal output")
				}
			}
		})
	}
}

func TestReorderFlagsPositionalBeforeFlags(t *testing.T) {
	got := reorderFlags([]string{"./proj", "--target", "qnx71", "--profile=dev", "--fail-on", "critical"})
	want := []string{"--target", "qnx71", "--profile=dev", "--fail-on", "critical", "./proj"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("at %d: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestCLIVersionAndHelp(t *testing.T) {
	bin := buildTestBinary(t)
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "qnx-guard v") {
		t.Fatalf("version failed: %v %s", err, string(out))
	}
	outHelp, err := exec.Command(bin, "help").CombinedOutput()
	if err != nil || !strings.Contains(string(outHelp), "Usage:") {
		t.Fatalf("help failed: %v %s", err, string(outHelp))
	}
}
