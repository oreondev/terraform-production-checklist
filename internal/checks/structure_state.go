package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/oreondev/terraform-production-checklist/internal/repo"
)

var envSwitch = regexp.MustCompile(`terraform\.workspace\s*[!=]=|var\.(env|environment|stage)\w*\s*[!=]=\s*"(prod|production|staging|stage|dev)"`)

func structureChecks() []Check {
	return []Check{
		{ID: "1.1", Title: "One root module per environment, no environment switches inside a root", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			var f []Finding
			for _, d := range r.Roots() {
				for _, file := range d.Files {
					for i, line := range strings.Split(string(file.Src), "\n") {
						if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
							continue
						}
						if envSwitch.MatchString(line) {
							f = append(f, Finding{file.Path, i + 1, "branches on the environment or workspace: " + strings.TrimSpace(line)})
						}
					}
				}
			}
			if len(f) > 0 {
				return warnWith("One root serves several environments through conditionals.", f)
			}
			return pass("No environment or workspace conditionals found in root modules.")
		}},
		{ID: "1.2", Title: "Module calls pin a version or Git ref", Run: func(r *repo.Repo) Result {
			var f []Finding
			n := 0
			for _, d := range r.Code() {
				for _, m := range d.Blocks("module") {
					src, ok := repo.StringAttr(m, "source")
					if !ok {
						continue
					}
					switch sourceKind(src) {
					case "registry":
						n++
						if !repo.HasAttr(m, "version") {
							f = append(f, at(m, label(m)+" uses a registry module without a version"))
						}
					case "git":
						n++
						if !strings.Contains(src, "ref=") {
							f = append(f, at(m, label(m)+" uses a Git source without ?ref="))
						}
					}
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			if n == 0 {
				return na("No remote module calls.")
			}
			return pass(fmt.Sprintf("%d remote module calls, all pinned.", n))
		}},
		{ID: "1.3", Title: "Modules are small (under 60 variables)", Run: func(r *repo.Repo) Result {
			var f []Finding
			for _, d := range r.Code() {
				if n := len(d.Blocks("variable")); n >= 60 {
					f = append(f, Finding{File: d.Path, Msg: fmt.Sprintf("%d variables", n)})
				}
			}
			if len(f) > 0 {
				return failWith("A module with this many inputs is usually several modules.", f)
			}
			return pass("")
		}},
		{ID: "1.4", Title: "Every root and module has a README", Run: func(r *repo.Repo) Result {
			var f []Finding
			for _, d := range r.Code() {
				if !d.HasFile(r, "README.md") && !d.HasFile(r, "README") && !d.HasFile(r, "README.rst") {
					f = append(f, Finding{File: d.Path, Msg: "no README in this " + d.Kind.String()})
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			return pass("")
		}},
		{ID: "1.5", Title: "No manual changes in managed environments", Question: "Is there a written rule against console changes, and a written exception process?"},
	}
}

func sourceKind(src string) string {
	switch {
	case strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../"):
		return "local"
	case strings.HasPrefix(src, "git::") || strings.HasPrefix(src, "github.com/") || strings.HasPrefix(src, "bitbucket.org/") ||
		strings.HasPrefix(src, "git@") || strings.Contains(src, ".git"):
		return "git"
	case strings.Contains(src, "::") || strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://"):
		return "other"
	}
	if parts := strings.Split(strings.SplitN(src, "//", 2)[0], "/"); len(parts) == 3 || len(parts) == 4 {
		return "registry"
	}
	return "other"
}

// backendInfo describes where one root keeps its state.
type backendInfo struct {
	block   repo.Block
	typ     string // backend type, "cloud", or "" when the root has none
	partial bool   // the block is empty: settings are passed at init time
	found   bool
}

func backendOf(d *repo.Dir) backendInfo {
	for _, t := range d.Blocks("terraform") {
		if c := repo.Nested(t, "cloud"); len(c) > 0 {
			return backendInfo{block: c[0], typ: "cloud", found: true}
		}
		if b := repo.Nested(t, "backend"); len(b) > 0 && len(b[0].Labels) > 0 {
			return backendInfo{block: b[0], typ: b[0].Labels[0], found: true,
				partial: len(b[0].Body.Attributes) == 0 && len(b[0].Body.Blocks) == 0}
		}
	}
	return backendInfo{}
}

// Backends that lock by themselves.
var selfLocking = map[string]bool{"cloud": true, "remote": true, "gcs": true, "azurerm": true, "consul": true,
	"pg": true, "kubernetes": true, "cos": true, "oss": true, "http": false}

func stateChecks() []Check {
	return []Check{
		{ID: "2.1", Title: "Remote state with locking", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			var f []Finding
			unknown := 0
			for _, d := range r.Roots() {
				b := backendOf(d)
				switch {
				case !b.found:
					f = append(f, Finding{File: d.Path, Msg: "no backend or cloud block: state is a local file"})
				case b.typ == "local":
					f = append(f, at(b.block, "local backend: no shared state and no locking"))
				case b.partial:
					unknown++
				case b.typ == "s3":
					if repo.AttrSource(b.block, "use_lockfile") != "true" && !repo.HasAttr(b.block, "dynamodb_table") {
						f = append(f, at(b.block, "s3 backend without use_lockfile = true or a dynamodb_table: no locking"))
					}
				case b.typ == "http":
					if !repo.HasAttr(b.block, "lock_address") {
						f = append(f, at(b.block, "http backend without lock_address: no locking"))
					}
				case !selfLocking[b.typ]:
					unknown++
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			if unknown > 0 {
				return ask(fmt.Sprintf("%d root(s) pass the backend settings at init time, so locking cannot be read from the code. Is locking on?", unknown))
			}
			return pass("Versioning of the state store is not visible in code: check it once by hand.")
		}},
		{ID: "2.2", Title: "State encrypted at rest, access to the state store limited", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			var f []Finding
			unknown := 0
			for _, d := range r.Roots() {
				b := backendOf(d)
				switch {
				case !b.found || b.typ == "local":
					f = append(f, Finding{File: d.Path, Msg: "local state is a plain file on someone's disk"})
				case b.partial:
					unknown++
				case b.typ == "s3":
					if repo.AttrSource(b.block, "encrypt") != "true" && !repo.HasAttr(b.block, "kms_key_id") {
						f = append(f, at(b.block, "s3 backend without encrypt = true or kms_key_id"))
					}
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			if unknown > 0 {
				return ask("Backend settings are passed at init time. Is the state encrypted with a key you control, and who can read the store?")
			}
			return Result{Status: Pass, Note: "Encryption is on or is the provider default. Who can read the state store is not visible in code: review that list by hand."}
		}},
		{ID: "2.3", Title: "Nobody applies to production from a laptop", Question: "Is the pipeline the only identity that can apply to production?"},
		{ID: "2.4", Title: "State is backed up and a restore has been tried", Question: "Is the state store versioned and copied elsewhere, and has anyone restored a state file from it?"},
		{ID: "2.5", Title: "Secrets are kept out of state where avoidable", Run: func(r *repo.Repo) Result {
			inState := map[string]string{
				"random_password":              "the generated password is stored in state",
				"tls_private_key":              "the private key is stored in state",
				"aws_iam_access_key":           "the secret access key is stored in state",
				"google_service_account_key":   "the key is stored in state",
				"azuread_application_password": "the password is stored in state",
			}
			var f []Finding
			for _, d := range r.Code() {
				for _, res := range d.Blocks("resource") {
					if msg, ok := inState[res.Labels[0]]; ok {
						f = append(f, at(res, label(res)+": "+msg))
					}
				}
			}
			if len(f) > 0 {
				return warnWith("Prefer ephemeral values and write-only arguments (ephemeral resources from Terraform 1.10, write-only arguments from 1.11), or treat the state store as secret-grade.", f)
			}
			return pass("No resources found that are known to write a secret into state.")
		}},
	}
}
