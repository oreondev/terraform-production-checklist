# Terraform production checklist

The checks we run before calling a Terraform estate "production". Tick what is true today. Each unticked line is a future incident, a security finding or an afternoon lost to drift.

Copy this file into your repository, or run `tfchecklist` (see the [README](README.md)) to have the readable lines checked for you. Open an issue if a check is wrong or missing.

## 1. Repository and structure

- [ ] **1.1** One root module per environment (or per environment and region), not one root with `count` tricks for prod and staging.
- [ ] **1.2** Shared code lives in modules with their own versioned releases (tags), and roots pin module versions.
- [ ] **1.3** Modules are small enough to describe in one sentence; a module that takes 60 variables is three modules.
- [ ] **1.4** Every root and module has a README stating what it manages, how to run it and who owns it (`terraform-docs` keeps inputs/outputs current).
- [ ] **1.5** No manual changes are allowed in environments Terraform manages; the exception process is written down.

## 2. State

- [ ] **2.1** Remote state (S3 + DynamoDB lock or S3 native locking, GCS, Azure Blob, HCP Terraform) with locking and versioning on.
- [ ] **2.2** State is encrypted at rest with a key you control, and access to the state store is limited to the pipeline and a short list of humans.
- [ ] **2.3** Nobody runs `terraform apply` from a laptop against production; the pipeline is the only path.
- [ ] **2.4** State files are backed up (bucket versioning plus a copy elsewhere) and a restore has been tried.
- [ ] **2.5** Secrets are not written to state where avoidable (data sources at apply time, ephemeral resources from Terraform 1.10, write-only arguments from 1.11); where unavoidable, the state store's access controls are treated as secret-grade.

## 3. Providers and versions

- [ ] **3.1** `required_version` and `required_providers` with version constraints in every root and module; the lock file is committed.
- [ ] **3.2** Provider and Terraform upgrades are scheduled (quarterly is fine) and tested in non-production first.
- [ ] **3.3** Pipeline authenticates to clouds with OIDC/workload identity, not long-lived keys.
- [ ] **3.4** The pipeline identity has the least privilege the roots need; separate identities for plan (read) and apply (write).

## 4. Code quality

- [ ] **4.1** `terraform fmt -check` and `terraform validate` run on every pull request.
- [ ] **4.2** A linter (`tflint`) and a policy/security scanner (`checkov`, `trivy`, or `tfsec`) run on every pull request, with a documented allowlist for accepted findings.
- [ ] **4.3** Variables have types, descriptions and `validation` blocks where a bad value would be expensive.
- [ ] **4.4** Naming and tagging/labelling are enforced through a shared locals pattern or a policy, so every resource carries owner, environment and service.
- [ ] **4.5** No hard-coded account IDs, regions or ARNs in modules; they are inputs or data sources.

## 5. Change process

- [ ] **5.1** Every change is a pull request with a `terraform plan` output attached (as a comment or artifact) and reviewed by someone other than the author.
- [ ] **5.2** Apply runs from the default branch only, after merge, with an approval step for production.
- [ ] **5.3** Cost impact is visible in the PR (`infracost` or the provider's estimate) for changes that add resources.
- [ ] **5.4** Destructive changes are flagged: `prevent_destroy` on stateful resources (databases, buckets, state stores), deletion protection enabled where the provider offers it, and `-replace`/`-target` use requires a second approver.
- [ ] **5.5** Rollback is understood per change: revert the commit and apply, or a documented manual step where that is not enough.

## 6. Drift and operations

- [ ] **6.1** A scheduled `terraform plan` (daily or weekly) reports drift to a channel someone reads.
- [ ] **6.2** Drift is either reconciled in code or imported, not ignored for months.
- [ ] **6.3** `terraform import` / import blocks are used for resources created by hand during incidents, in the same week.
- [ ] **6.4** Deprecated resource arguments and provider warnings are fixed in normal sprints, before an upgrade forces them.
- [ ] **6.5** Plan and apply times are known; roots that take more than ten minutes to plan are split.

## 7. Security

- [ ] **7.1** Secrets come from a secrets manager at apply time; none are in `.tfvars` files in Git, in module defaults or in outputs.
- [ ] **7.2** Outputs marked `sensitive` where they carry credentials; CI logs are checked once for leaks.
- [ ] **7.3** Policy as code (Sentinel, OPA/Conftest, or the cloud's own policy engine) blocks public buckets, open security groups and unencrypted storage before apply.
- [ ] **7.4** Third-party modules are pinned to a version and reviewed before upgrade; registry modules from unknown authors are vendored or avoided.

## 8. Recovery

- [ ] **8.1** The infrastructure for a tier-1 service can be rebuilt from code in a clean account or project, and this has been tested in the last year.
- [ ] **8.2** The rebuild runbook lists the manual inputs (DNS delegation, secrets, state bootstrap) and where they are kept.
- [ ] **8.3** State store, CI configuration and the Git remote are included in the disaster recovery plan.

## Scoring

Count the unticked boxes in sections 2, 5 and 7 first: state, the change process and secrets are where outages and audit findings come from. There are 36 checks in total. Remote state with locking, keyless pipeline login and a plan on every pull request are usually the quickest to put right.

## Check it automatically

`tfchecklist` in this repository reads a Terraform repository and answers the lines that can be read from files. The rest it lists as questions for a person. See the [README](README.md).

## Related

- Modules we publish: [terraform-aws-backup-baseline](https://github.com/oreondev/terraform-aws-backup-baseline), [terraform-google-project-baseline](https://github.com/oreondev/terraform-google-project-baseline), [terraform-cloud-budgets](https://github.com/oreondev/terraform-cloud-budgets).
- Reading: [Terraform best practices for production](https://www.oreonit.com/terraform-best-practices-production/) and [Terraform state management](https://www.oreonit.com/terraform-state-management/).
- If you would like the checklist worked through with you: [Terraform consulting](https://www.oreonit.com/iac-implementation-services-with-terraform-ansible-cdk-cloudformation/).

## Licence

The checklist text is CC BY 4.0: use it, copy it, adapt it, keep the attribution. The code is MIT. Maintained by [Oreon IT](https://www.oreonit.com/).
