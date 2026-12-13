// Package report prints the outcome of a run.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/oreondev/terraform-production-checklist/internal/checks"
)

// Summary counts outcomes per status.
type Summary struct {
	Pass, Fail, Warn, Ask, NA int
}

// Summarise counts the outcomes.
func Summarise(out []checks.Outcome) Summary {
	var s Summary
	for _, o := range out {
		switch o.Status {
		case checks.Pass:
			s.Pass++
		case checks.Fail:
			s.Fail++
		case checks.Warn:
			s.Warn++
		case checks.Ask:
			s.Ask++
		case checks.NA:
			s.NA++
		}
	}
	return s
}

func (s Summary) String() string {
	return fmt.Sprintf("%d passed, %d failed, %d warnings, %d to answer by hand, %d not applicable",
		s.Pass, s.Fail, s.Warn, s.Ask, s.NA)
}

// Header describes the repository that was read.
type Header struct {
	Version string   `json:"version"`
	Path    string   `json:"path"`
	Roots   int      `json:"roots"`
	Modules int      `json:"modules"`
	Notes   []string `json:"notes,omitempty"`
}

func loc(f checks.Finding) string {
	switch {
	case f.File != "" && f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	case f.File != "":
		return f.File
	}
	return ""
}

func shown(f []checks.Finding, max int) ([]checks.Finding, int) {
	if max > 0 && len(f) > max {
		return f[:max], len(f) - max
	}
	return f, 0
}

// Text prints a plain report for a terminal.
func Text(w io.Writer, h Header, out []checks.Outcome, max int) {
	fmt.Fprintf(w, "Terraform production checklist %s\n%s: %d root module(s), %d reusable module(s)\n", h.Version, h.Path, h.Roots, h.Modules)
	for _, n := range h.Notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
	section := ""
	for _, o := range out {
		if o.Section != section {
			section = o.Section
			fmt.Fprintf(w, "\n%s\n", section)
		}
		fmt.Fprintf(w, "  %-4s  %s  %s\n", o.Status, o.ID, o.Title)
		if o.Note != "" && o.Status != checks.NA {
			fmt.Fprintf(w, "              %s\n", o.Note)
		}
		list, more := shown(o.Findings, max)
		for _, f := range list {
			if l := loc(f); l != "" {
				fmt.Fprintf(w, "              - %s  %s\n", l, f.Msg)
			} else {
				fmt.Fprintf(w, "              - %s\n", f.Msg)
			}
		}
		if more > 0 {
			fmt.Fprintf(w, "              ... and %d more (use -max-findings 0 to list all)\n", more)
		}
	}
	fmt.Fprintf(w, "\nSummary: %s\n", Summarise(out))
}

// Markdown prints a report for a pull request comment or a job summary.
func Markdown(w io.Writer, h Header, out []checks.Outcome, max int) {
	fmt.Fprintf(w, "## Terraform production checklist\n\n%d root module(s), %d reusable module(s). **%s.**\n", h.Roots, h.Modules, Summarise(out))
	for _, n := range h.Notes {
		fmt.Fprintf(w, "\n> %s\n", n)
	}
	section := ""
	for _, o := range out {
		if o.Section != section {
			section = o.Section
			fmt.Fprintf(w, "\n### %s\n\n| | Check | Result |\n|---|---|---|\n", section)
		}
		detail := esc(o.Note)
		list, more := shown(o.Findings, max)
		for _, f := range list {
			if detail != "" {
				detail += "<br>"
			}
			if l := loc(f); l != "" {
				detail += "`" + l + "` " + esc(f.Msg)
			} else {
				detail += esc(f.Msg)
			}
		}
		if more > 0 {
			detail += fmt.Sprintf("<br>and %d more", more)
		}
		fmt.Fprintf(w, "| %s | %s %s | %s |\n", o.Status, o.ID, esc(o.Title), detail)
	}
	fmt.Fprint(w, "\n<sub>Checked with [tfchecklist](https://www.oreonit.com/terraform-production-checklist/), an open-source checker by Oreon IT.</sub>\n")
}

func esc(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

// JSON prints the full result for other tools.
func JSON(w io.Writer, h Header, out []checks.Outcome) error {
	s := Summarise(out)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Header
		Summary map[string]int   `json:"summary"`
		Checks  []checks.Outcome `json:"checks"`
	}{h, map[string]int{"pass": s.Pass, "fail": s.Fail, "warn": s.Warn, "ask": s.Ask, "not_applicable": s.NA}, out})
}
