// Package checks holds the checklist: every item in CHECKLIST.md is one Check
// here, with the same number.
package checks

import (
	"sort"
	"strings"

	"github.com/oreondev/terraform-production-checklist/internal/repo"
)

// Status is the outcome of one check.
type Status string

const (
	Pass Status = "PASS"
	Fail Status = "FAIL"
	// Warn is a heuristic hit: probably a problem, worth a look.
	Warn Status = "WARN"
	// Ask means the answer is not in the repository; a person has to answer.
	Ask Status = "ASK"
	// NA means the check does not apply to this repository.
	NA Status = "N/A"
)

// Finding points at the place a check failed.
type Finding struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Msg  string `json:"message"`
}

// Result is what a check returns.
type Result struct {
	Status   Status    `json:"status"`
	Note     string    `json:"note,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Check is one line of the checklist.
type Check struct {
	ID      string
	Section string
	Title   string
	// Manual checks have no Run: they are always reported as ASK with Question.
	Question string
	Run      func(*repo.Repo) Result
}

// Outcome is a Check with its Result.
type Outcome struct {
	ID       string    `json:"id"`
	Section  string    `json:"section"`
	Title    string    `json:"title"`
	Status   Status    `json:"status"`
	Note     string    `json:"note,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Sections in checklist order.
var Sections = []string{
	"1. Repository and structure",
	"2. State",
	"3. Providers and versions",
	"4. Code quality",
	"5. Change process",
	"6. Drift and operations",
	"7. Security",
	"8. Recovery",
}

// All returns the checklist in order.
func All() []Check {
	var all []Check
	for _, group := range [][]Check{structureChecks(), stateChecks(), versionChecks(), qualityChecks(),
		changeChecks(), driftChecks(), securityChecks(), recoveryChecks()} {
		all = append(all, group...)
	}
	return all
}

// RunAll runs every check that is not skipped.
func RunAll(r *repo.Repo, skip map[string]bool) []Outcome {
	var out []Outcome
	for _, c := range All() {
		if skip[c.ID] {
			continue
		}
		var res Result
		if c.Run == nil {
			// The by-hand questions are about running environments. A
			// repository that only holds reusable modules has none.
			if len(r.Roots()) == 0 {
				res = na(noRoots)
			} else {
				res = Result{Status: Ask, Note: c.Question}
			}
		} else {
			res = c.Run(r)
		}
		sort.SliceStable(res.Findings, func(i, j int) bool {
			a, b := res.Findings[i], res.Findings[j]
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Line < b.Line
		})
		out = append(out, Outcome{c.ID, sectionOf(c.ID), c.Title, res.Status, res.Note, res.Findings})
	}
	return out
}

func sectionOf(id string) string {
	for _, s := range Sections {
		if strings.HasPrefix(s, id[:1]+".") {
			return s
		}
	}
	return ""
}

// Helpers shared by the checks.

func pass(note string) Result { return Result{Status: Pass, Note: note} }
func ask(note string) Result  { return Result{Status: Ask, Note: note} }
func na(note string) Result   { return Result{Status: NA, Note: note} }

func failWith(note string, f []Finding) Result { return Result{Status: Fail, Note: note, Findings: f} }
func warnWith(note string, f []Finding) Result { return Result{Status: Warn, Note: note, Findings: f} }

func at(b repo.Block, msg string) Finding {
	return Finding{File: b.File.Path, Line: b.Line(), Msg: msg}
}

func label(b repo.Block) string {
	return b.Type + " \"" + strings.Join(b.Labels, ".") + "\""
}

const noRoots = "No root module in this repository (it only holds reusable modules)."
