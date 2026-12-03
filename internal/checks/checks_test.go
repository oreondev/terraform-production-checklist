package checks

import (
	"path/filepath"
	"testing"

	"github.com/oreondev/terraform-production-checklist/internal/repo"
)

func run(t *testing.T, name string) map[string]Outcome {
	t.Helper()
	r, err := repo.Load(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ParseErrors) > 0 {
		t.Fatalf("parse errors: %v", r.ParseErrors)
	}
	out := map[string]Outcome{}
	for _, o := range RunAll(r, nil) {
		out[o.ID] = o
	}
	return out
}

func TestChecklistHas36Lines(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID] {
			t.Errorf("duplicate check %s", c.ID)
		}
		seen[c.ID] = true
		if c.Run == nil && c.Question == "" {
			t.Errorf("check %s has neither Run nor Question", c.ID)
		}
		if sectionOf(c.ID) == "" {
			t.Errorf("check %s has no section", c.ID)
		}
	}
	if len(seen) != 36 {
		t.Errorf("got %d checks, CHECKLIST.md has 36", len(seen))
	}
}

func TestGoodRepository(t *testing.T) {
	out := run(t, "good")
	for id, o := range out {
		if o.Status == Fail || o.Status == Warn {
			t.Errorf("%s %s: %s %s %v", id, o.Title, o.Status, o.Note, o.Findings)
		}
	}
	for _, id := range []string{"1.1", "1.2", "1.4", "2.1", "2.2", "3.1", "3.2", "3.3", "4.1", "4.2", "4.3", "4.4", "4.5", "5.1", "5.2", "5.3", "5.4", "6.1", "7.1", "7.2", "7.3", "7.4"} {
		if out[id].Status != Pass {
			t.Errorf("%s: want PASS, got %s (%s) %v", id, out[id].Status, out[id].Note, out[id].Findings)
		}
	}
}

func TestBadRepository(t *testing.T) {
	out := run(t, "bad")
	want := map[string]Status{
		"1.1": Warn, // environment conditional
		"1.2": Fail, // registry module without version
		"1.4": Fail, // no READMEs
		"2.1": Fail, // local state
		"2.2": Fail,
		"2.5": Warn, // random_password
		"3.1": Fail, // no versions, no lock file
		"3.3": Fail, // long-lived keys
		"4.1": Fail,
		"4.2": Fail,
		"4.3": Fail,
		"4.5": Fail, // ARN with account ID in a module
		"5.1": Fail,
		"5.2": Warn, // apply without approval
		"5.3": Fail,
		"5.4": Fail, // unprotected bucket in the root
		"6.1": Fail,
		"7.1": Fail, // tfvars secret, default, state file
		"7.2": Fail,
		"7.3": Fail,
		"7.4": Fail, // ref=main
	}
	for id, st := range want {
		if out[id].Status != st {
			t.Errorf("%s: want %s, got %s (%s) %v", id, st, out[id].Status, out[id].Note, out[id].Findings)
		}
	}
	// The placeholder value in prod.tfvars must not be reported.
	for _, f := range out["7.1"].Findings {
		if f.File == "prod.tfvars" && f.Line == 2 {
			t.Errorf("placeholder reported as a secret: %v", f)
		}
	}
}

func TestSourceKind(t *testing.T) {
	cases := map[string]string{
		"./modules/x":                   "local",
		"../x":                          "local",
		"terraform-aws-modules/vpc/aws": "registry",
		"terraform-aws-modules/vpc/aws//modules/a": "registry",
		"app.terraform.io/acme/vpc/aws":            "registry",
		"git::https://example.com/a.git?ref=v1":    "git",
		"github.com/oreondev/x//modules/aws":       "git",
		"s3::https://bucket/module.zip":            "other",
	}
	for src, want := range cases {
		if got := sourceKind(src); got != want {
			t.Errorf("sourceKind(%q) = %q, want %q", src, got, want)
		}
	}
}
