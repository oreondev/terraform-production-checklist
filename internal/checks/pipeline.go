package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/oreondev/terraform-production-checklist/internal/repo"
)

const noPipeline = "No pipeline definition found in this repository. If plans and applies run somewhere else (HCP Terraform, Spacelift, Atlantis on a server), answer this one by hand."

func tfCmd(sub string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)\b(terraform|tofu|terragrunt)\b[^\n#]*\b` + sub + `\b`)
}

var (
	rePlan     = tfCmd("plan")
	reApply    = tfCmd("apply")
	reFmt      = tfCmd("fmt")
	reValidate = tfCmd("validate")
	reAnyTF    = regexp.MustCompile(`(?i)\b(terraform|tofu|opentofu|terragrunt|atlantis|tflint)\b`)
	rePlanTool = regexp.MustCompile(`(?i)tf-via-pr|terraform-plan|tfaction|atlantis|digger|terrateam|tfcmt`)
	reLint     = regexp.MustCompile(`(?i)\btflint\b`)
	reScan     = regexp.MustCompile(`(?i)\b(checkov|trivy|tfsec|terrascan|kics|snyk iac)\b`)
	reCost     = regexp.MustCompile(`(?i)\binfracost\b`)
	rePolicy   = regexp.MustCompile(`(?i)\b(conftest|opa (eval|test)|sentinel|checkov|regula)\b`)
	reOIDC     = regexp.MustCompile(`(?i)id-token:\s*write|workload_identity_provider|role-to-assume|id_tokens:|oidc`)
	reLongKey  = regexp.MustCompile(`AWS_SECRET_ACCESS_KEY|aws-secret-access-key|credentials_json|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS|ARM_CLIENT_SECRET|client-secret`)
	rePR       = regexp.MustCompile(`(?m)pull_request|merge_request|pull-requests:|pr:`)
	reSchedule = regexp.MustCompile(`(?m)^\s*schedule:|cron:|"schedule"|rules:.*schedule`)
	reApproval = regexp.MustCompile(`(?m)^\s*environment:|when:\s*manual|manual_approval|ManualValidation|input message|apply_requirements`)
)

// ci is the text of every pipeline file; hooks adds pre-commit.
func matching(files []repo.TextFile, re *regexp.Regexp) []repo.TextFile {
	var out []repo.TextFile
	for _, f := range files {
		if re.MatchString(f.Text) {
			out = append(out, f)
		}
	}
	return out
}

func lineOf(text string, re *regexp.Regexp) int {
	loc := re.FindStringIndex(text)
	if loc == nil {
		return 0
	}
	return strings.Count(text[:loc[0]], "\n") + 1
}

func usesHostedRuns(r *repo.Repo) bool {
	for _, d := range r.Roots() {
		if b := backendOf(d); b.typ == "cloud" || b.typ == "remote" {
			return true
		}
	}
	return false
}

// pipelineCheck handles the common shape: nothing to look at, or look for a pattern.
func pipelineCheck(r *repo.Repo, withHooks bool, found func(files []repo.TextFile) Result) Result {
	files := r.CI
	if withHooks {
		files = append(append([]repo.TextFile{}, r.CI...), r.Hooks...)
	}
	if len(files) == 0 {
		return ask(noPipeline)
	}
	if len(matching(files, reAnyTF)) == 0 {
		return ask("The pipeline files in this repository never call Terraform. If plans and applies run somewhere else (HCP Terraform, Spacelift, Atlantis on a server), answer this one by hand.")
	}
	return found(files)
}

func versionChecks() []Check {
	return []Check{
		{ID: "3.1", Title: "Terraform and provider versions constrained, lock file committed", Run: func(r *repo.Repo) Result {
			var f []Finding
			for _, d := range r.Code() {
				tfBlocks := d.Blocks("terraform")
				hasVersion, hasProviders := false, false
				for _, t := range tfBlocks {
					if repo.HasAttr(t, "required_version") {
						hasVersion = true
					}
					for _, rp := range repo.Nested(t, "required_providers") {
						hasProviders = true
						for name := range rp.Body.Attributes {
							src := repo.AttrSource(rp, name)
							if strings.HasPrefix(src, "{") && !strings.Contains(src, "version") {
								f = append(f, Finding{rp.File.Path, repo.AttrLine(rp, name), "provider " + name + " has no version constraint"})
							}
						}
					}
				}
				usesProviders := len(d.Blocks("resource"))+len(d.Blocks("data")) > 0
				if !hasVersion {
					f = append(f, Finding{File: d.Path, Msg: "no required_version"})
				}
				if usesProviders && !hasProviders {
					f = append(f, Finding{File: d.Path, Msg: "no required_providers block"})
				}
				if d.Kind == repo.Root && usesProviders && !d.HasFile(r, ".terraform.lock.hcl") {
					msg := ".terraform.lock.hcl is not committed"
					if !r.GitTracked {
						msg = ".terraform.lock.hcl not found"
					}
					f = append(f, Finding{File: d.Path, Msg: msg})
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			return pass("")
		}},
		{ID: "3.2", Title: "Provider and Terraform upgrades are scheduled", Run: func(r *repo.Repo) Result {
			for _, p := range r.AllFiles {
				low := strings.ToLower(p)
				if strings.HasSuffix(low, "renovate.json") || strings.HasSuffix(low, "renovate.json5") || strings.HasSuffix(low, ".renovaterc") || strings.HasSuffix(low, ".renovaterc.json") {
					return pass("Renovate configuration found: " + p)
				}
				if low == ".github/dependabot.yml" || low == ".github/dependabot.yaml" {
					if b, ok := readFile(r, p); ok && strings.Contains(b, "terraform") {
						return pass("Dependabot is configured for Terraform.")
					}
				}
			}
			return ask("No Renovate or Dependabot configuration for Terraform. Are upgrades scheduled another way, and tested outside production first?")
		}},
		{ID: "3.3", Title: "Pipeline logs in to the cloud with OIDC, not long-lived keys", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			return pipelineCheck(r, false, func(files []repo.TextFile) Result {
				var f []Finding
				for _, file := range matching(files, reLongKey) {
					f = append(f, Finding{file.Path, lineOf(file.Text, reLongKey), "long-lived cloud credential passed to the pipeline: " + reLongKey.FindString(file.Text)})
				}
				if len(f) > 0 {
					return failWith("", f)
				}
				if len(matching(files, reOIDC)) > 0 {
					return pass("")
				}
				return ask("No cloud login step found in the pipeline files. How does the pipeline authenticate?")
			})
		}},
		{ID: "3.4", Title: "Pipeline identity has least privilege; separate identities for plan and apply", Question: "Does the plan step use a read-only identity and the apply step a separate one, each limited to what the roots manage?"},
	}
}

func readFile(r *repo.Repo, rel string) (string, bool) {
	for _, f := range append(append([]repo.TextFile{}, r.CI...), r.Hooks...) {
		if f.Path == rel {
			return f.Text, true
		}
	}
	return repo.ReadText(r, rel)
}

var secretName = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|private_?key|access_?key|credential)`)
var lastIdent = regexp.MustCompile(`([A-Za-z0-9_]+)[^A-Za-z0-9_]*$`)
var notASecret = regexp.MustCompile(`(?i)(_arn|_id|_ids|_name|_names|_url|_uri|_endpoint|_path|_version|_length|_enabled|_ttl|_days|_policy|_rotation\w*)$`)

func qualityChecks() []Check {
	return []Check{
		{ID: "4.1", Title: "terraform fmt -check and validate run on every pull request", Run: func(r *repo.Repo) Result {
			return pipelineCheck(r, true, func(files []repo.TextFile) Result {
				var f []Finding
				if len(matching(files, reFmt)) == 0 && len(matching(files, regexp.MustCompile(`terraform_fmt`))) == 0 {
					f = append(f, Finding{Msg: "no fmt step in the pipeline or pre-commit configuration"})
				}
				if len(matching(files, reValidate)) == 0 && len(matching(files, regexp.MustCompile(`terraform_validate`))) == 0 {
					f = append(f, Finding{Msg: "no validate step in the pipeline or pre-commit configuration"})
				}
				if len(f) > 0 {
					if note := reusableNote(files); note != "" {
						return warnWith(note, f)
					}
					return failWith("", f)
				}
				return pass("")
			})
		}},
		{ID: "4.2", Title: "A linter and a security scanner run on every pull request", Run: func(r *repo.Repo) Result {
			return pipelineCheck(r, true, func(files []repo.TextFile) Result {
				var f []Finding
				if len(matching(files, reLint)) == 0 {
					f = append(f, Finding{Msg: "tflint is not run"})
				}
				if len(matching(files, reScan)) == 0 {
					f = append(f, Finding{Msg: "no security scanner (checkov, trivy, tfsec, terrascan or kics) is run"})
				}
				if len(f) > 0 {
					if note := reusableNote(files); note != "" {
						return warnWith(note, f)
					}
					return failWith("", f)
				}
				return pass("Whether accepted findings are documented is not visible: check the allowlist by hand.")
			})
		}},
		{ID: "4.3", Title: "Variables have types and descriptions", Run: func(r *repo.Repo) Result {
			var f []Finding
			total, validated := 0, 0
			for _, d := range r.Code() {
				for _, v := range d.Blocks("variable") {
					total++
					if len(repo.Nested(v, "validation")) > 0 {
						validated++
					}
					var missing []string
					if !repo.HasAttr(v, "type") {
						missing = append(missing, "type")
					}
					if !repo.HasAttr(v, "description") {
						missing = append(missing, "description")
					}
					if len(missing) > 0 {
						f = append(f, at(v, label(v)+" has no "+strings.Join(missing, " or ")))
					}
				}
			}
			if total == 0 {
				return na("No variables.")
			}
			note := fmt.Sprintf("%d of %d variables have a validation block.", validated, total)
			if len(f) > 0 {
				return failWith(note, f)
			}
			return pass(note)
		}},
		{ID: "4.4", Title: "Tags or labels are applied from one shared place", Run: func(r *repo.Repo) Result {
			var f []Finding
			n := 0
			// Provider default tags reach the modules a root calls, so roots
			// are what counts. A repository of modules is judged on its inputs.
			dirs := r.Roots()
			if len(dirs) == 0 {
				dirs = r.Modules()
			}
			for _, d := range dirs {
				if !usesTaggableCloud(d) && d.Kind == repo.Module {
					continue
				}
				if d.Kind == repo.Root && !usesTaggableCloud(d) && !callsModules(d) {
					continue
				}
				n++
				if !hasSharedTags(d) {
					f = append(f, Finding{File: d.Path, Msg: "no provider default_tags or default_labels, no tags or labels local, and no tags or labels input"})
				}
			}
			if n == 0 {
				return na("No AWS, Google Cloud or Azure resources.")
			}
			if len(f) > 0 {
				return warnWith("Whether owner, environment and service reach every resource cannot be confirmed for these directories.", f)
			}
			return pass("A shared tags or labels source was found everywhere it is needed. Which keys it carries is yours to check.")
		}},
		{ID: "4.5", Title: "No hard-coded account IDs, regions or ARNs in modules", Run: func(r *repo.Repo) Result {
			if len(r.Modules()) == 0 {
				return na("No reusable modules in this repository.")
			}
			arn := regexp.MustCompile(`arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:\d{12}:`)
			acct := regexp.MustCompile(`(?i)\b(account_id|subscription_id|tenant_id)\s*=\s*"[0-9a-f-]{12,}"`)
			region := regexp.MustCompile(`\b(region|location)\s*=\s*"((us|eu|ap|sa|ca|me|af|il)-[a-z]+-\d|[a-z]+-[a-z]+\d(-[a-z])?|(uk|west|east|north|south|central)[a-z]*\d?)"`)
			var f []Finding
			for _, d := range r.Modules() {
				for _, typ := range []string{"resource", "data", "provider", "locals", "module"} {
					for _, b := range d.Blocks(typ) {
						for i, line := range strings.Split(b.Source(), "\n") {
							if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
								continue
							}
							var what string
							switch {
							case arn.MatchString(line):
								what = "ARN with an account ID"
							case acct.MatchString(line):
								what = "account, subscription or tenant ID"
							case region.MatchString(line):
								what = "region or location"
							default:
								continue
							}
							f = append(f, Finding{b.File.Path, b.Line() + i, "hard-coded " + what + ": " + strings.TrimSpace(line)})
						}
					}
				}
			}
			if len(f) > 0 {
				return failWith("Make these inputs or data sources.", f)
			}
			return pass("")
		}},
	}
}

func changeChecks() []Check {
	return []Check{
		{ID: "5.1", Title: "Every pull request shows a terraform plan", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			if usesHostedRuns(r) && len(matching(r.CI, rePlan)) == 0 {
				return ask("State is in HCP Terraform or a remote backend, which can run speculative plans on pull requests. Is that switched on, and is review by a second person enforced?")
			}
			return pipelineCheck(r, false, func(files []repo.TextFile) Result {
				for _, file := range files {
					base := strings.ToLower(file.Path)
					if strings.Contains(base, "atlantis") {
						return pass("Atlantis configuration found. Review by a second person is a branch-protection setting: check it by hand.")
					}
					if (rePlan.MatchString(file.Text) || rePlanTool.MatchString(file.Text)) && (rePR.MatchString(file.Text) || !strings.HasPrefix(file.Path, ".github/")) {
						return pass("Plan step found in " + file.Path + ". Review by a second person is a branch-protection setting: check it by hand.")
					}
				}
				return failWith("", []Finding{{Msg: "no pipeline runs terraform plan on pull requests"}})
			})
		}},
		{ID: "5.2", Title: "Apply runs from the default branch with an approval step", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			if usesHostedRuns(r) && len(matching(r.CI, reApply)) == 0 {
				return ask("Applies appear to run in HCP Terraform or a remote backend. Is manual approval required for the production workspaces?")
			}
			return pipelineCheck(r, false, func(files []repo.TextFile) Result {
				applies := matching(files, reApply)
				if len(applies) == 0 {
					for _, file := range files {
						if strings.Contains(strings.ToLower(file.Path), "atlantis") {
							if reApproval.MatchString(file.Text) {
								return pass("Atlantis with apply requirements.")
							}
							return warnWith("", []Finding{{File: file.Path, Msg: "Atlantis without apply_requirements (approved, mergeable)"}})
						}
					}
					return failWith("", []Finding{{Msg: "no pipeline runs terraform apply: applies happen somewhere this repository does not show"}})
				}
				var f []Finding
				for _, file := range applies {
					if !reApproval.MatchString(file.Text) {
						f = append(f, Finding{file.Path, lineOf(file.Text, reApply), "apply step without an approval gate (a protected environment or a manual step)"})
					}
				}
				if len(f) > 0 {
					return warnWith("An approval can also be enforced outside the file; confirm it for production.", f)
				}
				return pass("")
			})
		}},
		{ID: "5.3", Title: "Cost impact is visible in the pull request", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			if usesHostedRuns(r) && len(matching(r.CI, reCost)) == 0 {
				return ask("HCP Terraform can show a cost estimate on each run. Is it switched on for these workspaces?")
			}
			return pipelineCheck(r, false, func(files []repo.TextFile) Result {
				if len(matching(files, reCost)) > 0 {
					return pass("")
				}
				return failWith("", []Finding{{Msg: "no cost estimate step (for example infracost) in the pipeline"}})
			})
		}},
		{ID: "5.4", Title: "Stateful resources are protected from deletion", Run: func(r *repo.Repo) Result {
			var rootF, modF []Finding
			n := 0
			for _, d := range r.Code() {
				for _, res := range d.Blocks("resource") {
					if !stateful[res.Labels[0]] {
						continue
					}
					n++
					if protected(res) {
						continue
					}
					fd := at(res, label(res)+" has neither prevent_destroy nor deletion protection")
					if d.Kind == repo.Root {
						rootF = append(rootF, fd)
					} else {
						modF = append(modF, fd)
					}
				}
			}
			switch {
			case n == 0:
				return na("No databases, buckets, file systems or keys defined here.")
			case len(rootF) > 0:
				return failWith("", append(rootF, modF...))
			case len(modF) > 0:
				return warnWith("prevent_destroy cannot be set from a variable, so modules often leave it out. Use the provider's deletion protection where one exists.", modF)
			}
			return pass(fmt.Sprintf("%d stateful resources, all protected.", n))
		}},
		{ID: "5.5", Title: "Rollback is understood for each change", Question: "For the last risky change, was it written down whether reverting the commit is enough or a manual step is needed?"},
	}
}

var stateful = map[string]bool{
	"aws_db_instance": true, "aws_rds_cluster": true, "aws_dynamodb_table": true, "aws_s3_bucket": true,
	"aws_efs_file_system": true, "aws_kms_key": true, "aws_elasticache_replication_group": true,
	"aws_opensearch_domain": true, "aws_docdb_cluster": true, "aws_neptune_cluster": true, "aws_redshift_cluster": true,
	"aws_backup_vault":             true,
	"google_sql_database_instance": true, "google_storage_bucket": true, "google_bigquery_dataset": true,
	"google_spanner_instance": true, "google_filestore_instance": true, "google_kms_crypto_key": true,
	"google_bigtable_instance": true, "google_redis_instance": true,
	"azurerm_storage_account": true, "azurerm_mssql_database": true, "azurerm_mssql_server": true,
	"azurerm_postgresql_flexible_server": true, "azurerm_mysql_flexible_server": true, "azurerm_cosmosdb_account": true,
	"azurerm_key_vault": true,
}

func protected(res repo.Block) bool {
	for _, lc := range repo.Nested(res, "lifecycle") {
		if repo.AttrSource(lc, "prevent_destroy") == "true" {
			return true
		}
	}
	for _, a := range []string{"deletion_protection", "deletion_protection_enabled", "purge_protection_enabled"} {
		if v := repo.AttrSource(res, a); v != "" && v != "false" {
			return true
		}
	}
	return false
}

func driftChecks() []Check {
	return []Check{
		{ID: "6.1", Title: "A scheduled plan reports drift", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			if usesHostedRuns(r) && len(matching(r.CI, rePlan)) == 0 {
				return ask("HCP Terraform can run drift detection (health assessments). Is it switched on, and does someone read the result?")
			}
			return pipelineCheck(r, false, func(files []repo.TextFile) Result {
				for _, file := range files {
					if reSchedule.MatchString(file.Text) && (rePlan.MatchString(file.Text) || strings.Contains(strings.ToLower(file.Text), "driftctl") || strings.Contains(strings.ToLower(file.Text), "drift")) {
						return pass("Scheduled plan found in " + file.Path + ". Whether someone reads the result is not visible.")
					}
				}
				return failWith("", []Finding{{Msg: "no scheduled pipeline runs terraform plan"}})
			})
		}},
		{ID: "6.2", Title: "Drift is reconciled, not ignored", Question: "Is the oldest known drift younger than a month?"},
		{ID: "6.3", Title: "Resources created by hand in incidents are imported the same week", Question: "After the last incident, were the hand-made resources imported or removed?"},
		{ID: "6.4", Title: "Deprecation warnings are fixed in normal work", Question: "Does terraform validate or plan print deprecation warnings today?"},
		{ID: "6.5", Title: "Plan and apply times are known; slow roots are split", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			var parts []string
			for _, d := range r.Roots() {
				parts = append(parts, fmt.Sprintf("%s: %d resource blocks, %d module calls", d.Path, len(d.Blocks("resource")), len(d.Blocks("module"))))
			}
			return ask("How long does a plan take in each root? Roots that need more than ten minutes should be split. Size seen in code: " + strings.Join(parts, "; ") + ".")
		}},
	}
}

func securityChecks() []Check {
	awsKey := regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
	pem := regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	assign := regexp.MustCompile(`(?i)^\s*"?([a-z0-9_]*(password|passwd|secret|token|api_?key|private_?key|access_?key)[a-z0-9_]*)"?\s*[=:]\s*"([^"]{6,})"`)
	placeholder := regexp.MustCompile(`(?i)example|changeme|change-me|replace|placeholder|xxxx|<|\$\{|dummy|todo|your[-_ ]`)
	return []Check{
		{ID: "7.1", Title: "No secrets in tfvars files, variable defaults or committed state", Run: func(r *repo.Repo) Result {
			var f []Finding
			for _, p := range r.AllFiles {
				low := strings.ToLower(p)
				if repo.IsExample(p) {
					continue
				}
				if strings.HasSuffix(low, ".tfstate") || strings.Contains(low, ".tfstate.") {
					f = append(f, Finding{File: p, Msg: "state file in the repository (state holds every secret Terraform has seen)"})
					continue
				}
				isVars := strings.HasSuffix(low, ".tfvars") || strings.HasSuffix(low, ".tfvars.json")
				if !isVars && !strings.HasSuffix(low, ".tf") {
					continue
				}
				text, ok := repo.ReadText(r, p)
				if !ok {
					continue
				}
				for i, line := range strings.Split(text, "\n") {
					switch {
					case awsKey.MatchString(line):
						f = append(f, Finding{p, i + 1, "looks like an AWS access key ID"})
					case pem.MatchString(line):
						f = append(f, Finding{p, i + 1, "private key material"})
					case isVars:
						if m := assign.FindStringSubmatch(line); m != nil && !placeholder.MatchString(m[3]) && !notASecret.MatchString(m[1]) {
							f = append(f, Finding{p, i + 1, m[1] + " is set to a literal value"})
						}
					}
				}
			}
			for _, d := range r.Code() {
				for _, v := range d.Blocks("variable") {
					name := v.Labels[0]
					if !secretName.MatchString(name) || notASecret.MatchString(name) {
						continue
					}
					if def, ok := repo.StringAttr(v, "default"); ok && len(def) >= 6 && !placeholder.MatchString(def) {
						f = append(f, at(v, label(v)+" has a literal default"))
					}
				}
			}
			if len(f) > 0 {
				return failWith("Values are not printed here on purpose. Rotate anything real that was committed.", f)
			}
			return pass("")
		}},
		{ID: "7.2", Title: "Outputs that carry credentials are marked sensitive", Run: func(r *repo.Repo) Result {
			var f []Finding
			for _, d := range r.Code() {
				for _, o := range d.Blocks("output") {
					if repo.AttrSource(o, "sensitive") == "true" {
						continue
					}
					name, val := o.Labels[0], repo.AttrSource(o, "value")
					last := ""
					if m := lastIdent.FindStringSubmatch(val); m != nil {
						last = m[1]
					}
					nameHit := secretName.MatchString(name) && !notASecret.MatchString(name)
					valHit := secretName.MatchString(last) && !notASecret.MatchString("_"+last)
					if nameHit || valHit {
						f = append(f, at(o, label(o)+" looks like a credential and is not sensitive"))
					}
				}
			}
			if len(f) > 0 {
				return failWith("", f)
			}
			return pass("CI logs still need one look for leaks by hand.")
		}},
		{ID: "7.3", Title: "Policy as code blocks unsafe changes before apply", Run: func(r *repo.Repo) Result {
			for _, p := range r.AllFiles {
				if low := strings.ToLower(p); strings.HasSuffix(low, ".rego") || strings.HasSuffix(low, ".sentinel") || strings.HasSuffix(low, "sentinel.hcl") {
					return pass("Policy files found (" + p + ").")
				}
			}
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			if usesHostedRuns(r) && len(matching(r.CI, rePolicy)) == 0 {
				return ask("No policy files here. HCP Terraform policy sets can live outside this repository. Are Sentinel or OPA policies attached to these workspaces?")
			}
			return pipelineCheck(r, true, func(files []repo.TextFile) Result {
				if len(matching(files, rePolicy)) > 0 {
					return pass("A policy tool runs in the pipeline.")
				}
				return failWith("", []Finding{{Msg: "no policy files (.rego, .sentinel) and no policy tool in the pipeline; cloud-side policies (SCPs, Organisation Policy, Azure Policy) are not visible here"}})
			})
		}},
		{ID: "7.4", Title: "Third-party modules do not float on a branch or an open-ended version", Run: func(r *repo.Repo) Result {
			branch := regexp.MustCompile(`ref=(main|master|develop|dev|HEAD|trunk)\b`)
			var f []Finding
			n := 0
			for _, d := range r.Code() {
				for _, m := range d.Blocks("module") {
					src, ok := repo.StringAttr(m, "source")
					if !ok {
						continue
					}
					switch sourceKind(src) {
					case "git":
						n++
						if branch.MatchString(src) {
							f = append(f, at(m, label(m)+" follows a branch: "+branch.FindString(src)))
						}
					case "registry":
						n++
						if v, ok := repo.StringAttr(m, "version"); ok && strings.Contains(v, ">") && !strings.Contains(v, "<") && !strings.Contains(v, "~>") {
							f = append(f, at(m, label(m)+" has no upper version bound: "+v))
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
			return pass("")
		}},
	}
}

func recoveryChecks() []Check {
	return []Check{
		{ID: "8.1", Title: "A tier-1 service can be rebuilt from code in a clean account", Question: "Has a rebuild into a clean account or project been tested in the last year?"},
		{ID: "8.2", Title: "The rebuild runbook lists the manual inputs", Run: func(r *repo.Repo) Result {
			if len(r.Roots()) == 0 {
				return na(noRoots)
			}
			for _, p := range r.AllFiles {
				if low := strings.ToLower(p); strings.Contains(low, "runbook") || strings.Contains(low, "disaster") || strings.Contains(low, "recovery") {
					return ask("Found " + p + ". Does it list DNS delegation, secrets and state bootstrap, and where each is kept?")
				}
			}
			return ask("No runbook or recovery document found in this repository. Is there one elsewhere that lists DNS delegation, secrets and state bootstrap?")
		}},
		{ID: "8.3", Title: "State store, CI configuration and Git remote are in the disaster recovery plan", Question: "Does the recovery plan say how to work if the state store, the CI system or the Git host is the thing that is down?"},
	}
}

func usesTaggableCloud(d *repo.Dir) bool {
	for _, res := range d.Blocks("resource") {
		if t := res.Labels[0]; strings.HasPrefix(t, "aws_") || strings.HasPrefix(t, "google_") || strings.HasPrefix(t, "azurerm_") {
			return true
		}
	}
	return false
}

func hasSharedTags(d *repo.Dir) bool {
	for _, p := range d.Blocks("provider") {
		if len(repo.Nested(p, "default_tags")) > 0 || repo.HasAttr(p, "default_labels") {
			return true
		}
	}
	for _, l := range d.Blocks("locals") {
		for name := range l.Body.Attributes {
			if n := strings.ToLower(name); strings.Contains(n, "tags") || strings.Contains(n, "labels") {
				return true
			}
		}
	}
	for _, v := range d.Blocks("variable") {
		if n := strings.ToLower(v.Labels[0]); strings.Contains(n, "tags") || strings.Contains(n, "labels") {
			return true
		}
	}
	return false
}

var reReusable = regexp.MustCompile(`uses:\s*[\w.-]+/[\w.-]+/\.github/workflows/`)

// reusableNote warns that steps inside another repository's workflow are not visible.
func reusableNote(files []repo.TextFile) string {
	if len(matching(files, reReusable)) > 0 {
		return "This repository calls reusable workflows from another repository. Steps inside those are not visible here."
	}
	return ""
}

func callsModules(d *repo.Dir) bool { return len(d.Blocks("module")) > 0 }
