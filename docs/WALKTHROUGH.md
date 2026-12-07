# Walkthrough

My notes for explaining this repo: where everything is, the questions I expect in an interview about it,
and what I would build next.

## 1. File-by-file tour

Read in this order. Each module has `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf` and a `tests/`
folder with one `.tftest.hcl` file.

### Organization and accounts

| Path | What to look at |
|---|---|
| `modules/organization/` | `feature_set = "ALL"` (without it there are no SCPs), the OU tree as two `for_each` sets, and the trusted service principals. The `ou_ids` output uses `Workloads/Prod` style keys so callers never handle raw IDs. |
| `modules/account-vending/` | `close_on_deletion = false`, `ignore_changes` on the two attributes AWS cannot read back, and the SECURITY alternate contact. Validation on email, name and parent ID. |
| `envs/org/main.tf` | The composition. Note the `check` block that compares `var.core_account_ids` to what account vending created. Providers need the IDs before the accounts exist, so the IDs are inputs, and the check catches drift. |

### Guardrails

| Path | What to look at |
|---|---|
| `modules/scp-documents/main.tf` | All SCP statements as HCL data. `local.unless_security_admin` is the one exemption block reused by every "only security may do this" statement. The S3 header statement is added with `concat` only when `require_s3_sse_header` is true. |
| `modules/scps/main.tf` | Creates the four policies and attaches them by logical target name. Two preconditions: 5,120 characters per policy, 4 custom SCPs per target. |
| `modules/permission-boundary/main.tf` | `AllowAppRoleChangesOnlyWithThisBoundary` is the heart of it: you may create a role only if it carries this same boundary. Then `DenyBoundaryTampering` and `DenyBoundaryRemoval` close the two other escapes. |
| `envs/org/permission_sets.tf` | Five permission sets, session length from PT1H to PT8H. Assignment keys are names, not account IDs, so they are known at plan time. Developers get write access outside prod only. |
| `modules/identity-center/` | Validation rejects sessions over the ceiling and any inline `*` on `*`; a precondition caps any set carrying `AdministratorAccess` at one hour. |

### Logging and detection

| Path | What to look at |
|---|---|
| `modules/log-archive/main.tf` | Object Lock `COMPLIANCE`, SSE-KMS with bucket keys, the access-log bucket on SSE-S3 (server access logging cannot write to SSE-KMS targets), deny non-TLS and TLS below 1.2, and `aws:SourceArn` / `aws:SourceOrgID` on every service principal grant. In the key policy, key admins cannot decrypt, and readers can only decrypt through S3. |
| `modules/org-cloudtrail/main.tf` | Org trail, multi-region, log file validation, management events read and write, a CloudWatch copy on its own CMK for the alarms. The delivery role can only be assumed by this trail. |
| `modules/security-alarms/main.tf` | Six metric filters written as a map, one alarm each, an SNS topic on a CMK that CloudWatch is allowed to use (the AWS managed SNS key does not allow that). |
| `modules/security-tooling/main.tf` | Two providers. Management registers the delegated admin; Security configures GuardDuty (org auto-enable ALL, features), Security Hub central configuration (FSBP + CIS), the Config aggregator and conformance pack, and the org Access Analyzer. |
| `modules/config-recorder/`, `modules/account-baseline/` | What every account gets: boundary, break-glass and IR roles, Config recorder. |
| `modules/break-glass/main.tf` | Break-glass trust requires MFA within 15 minutes and names exact principals; the IR role trusts the Security account narrowed by `aws:PrincipalArn` pattern and org ID, and has only containment actions. |

### Network

| Path | What to look at |
|---|---|
| `modules/network-hub/main.tf` | The comment at the top shows the packet path. Then: per-AZ route tables and the `firewall_endpoints` map, appliance mode, TGW default route tables off, strict-order firewall policy with deny groups before the allow-list. |
| `modules/spoke-vpc/main.tf` | No IGW, default route to TGW, endpoint policy for S3 restricted to `aws:ResourceOrgID`, interface endpoints with private DNS, flow logs to the archive. |

### Tests and tooling

| Path | What to look at |
|---|---|
| `*/tests/*.tftest.hcl` | `mock_provider "aws"` with `mock_resource` defaults wherever the provider validates an ARN or ID format. Assertions decode the JSON that would be sent to AWS. |
| `envs/org/tests/org.tftest.hcl` | Four mocked provider aliases, `override_resource` per core account, and the cross-module checks: no `*` on `*`, admin only on break-glass, the drift check fires when IDs disagree. |
| `tests/policy/scp_eval.py` | The evaluator. Read the module docstring first; it states exactly which semantics are implemented. |
| `tests/policy/test_scp_cases.py` | The table of 39 API calls. `test_every_deny_statement_is_exercised` fails if someone adds a statement without a case. |
| `tests/policy/render_scps.py` | Renders the SCP JSON from Terraform. `--check` mode is what CI runs. |
| `tests/scan/`, `tools/offline_plan.py` | How I get a real plan JSON without AWS, for the `iacscan` self-scan. |
| `tools/check.py` | Everything CI runs, in one command. |

## 2. Seven hard questions

### Q1. A developer in a workload account calls `iam:CreateRole`. Walk through how the SCP, the permission boundary and the identity policy decide.

All applicable policy types are evaluated, and the answer is the intersection with explicit deny winning
everywhere:

1. Any explicit `Deny` in any applicable policy (SCPs on every level of the OU path, the boundary, the
   identity policies, a resource policy if one applies) ends it: denied.
2. SCPs: every level from the root down to the account must allow the action. Here `FullAWSAccess` does,
   and no landing zone SCP denies `iam:CreateRole` on an `app/` path. If the role name started with `LZ-`,
   `ProtectSecurityRoles` would deny it: that statement covers `iam:CreateRole` so nobody can pre-create a
   look-alike break-glass role with their own trust policy before the baseline runs.
3. Permission boundary: must allow. `LZ-DeveloperBoundary` allows `iam:CreateRole` only on
   `role/app/*` and only when the request sets `iam:PermissionsBoundary` to the boundary's own ARN.
4. Identity policy: must allow. The Developer permission set has `PowerUserAccess`, which does *not* include
   most IAM actions. So in this repo a Developer cannot create roles at all from the console session. The
   boundary is what makes it safe to *add* that permission later without a privilege escalation path.

Two points I make sure to say out loud: an SCP never grants anything, it only sets the ceiling for the
account; and a boundary limits only the principal it is attached to, so `DenyBoundaryRemoval` in the
boundary stops the developer removing boundaries but does nothing for an admin.

### Q2. Why a delegated administrator instead of running GuardDuty and Security Hub from the management account?

Because the management account is the one account SCPs cannot touch. Every human who logs in there for
day-to-day triage is a human who could detach an SCP or invite an account into the org. Delegating to a
Security account means analysts work in an account that *is* covered by SCPs, the management account gets
used for a handful of org-level changes a quarter, and its access can be locked down to the pipeline and
break-glass. It also separates duties in a way auditors recognise: the people who run detection do not
administer the organisation. ADR-0002 has the tradeoffs.

### Q3. Object Lock compliance mode versus governance mode. Why compliance, and what does it cost you?

Governance mode blocks deletes unless the caller has `s3:BypassGovernanceRetention`, which an admin can
grant themselves. Compliance mode cannot be bypassed by anyone, including the root user of the bucket's
account, until retention expires. For audit logs the threat is an attacker with admin in the Log Archive
account trying to cover their tracks, so only compliance mode holds against that.

The costs: a mistake is permanent for the retention period. If I set 3,650 days by accident, that storage is
paid for ten years and the only way out is closing the account. So the variable has a floor (365) but I
would start a real rollout at the minimum the auditors need, and the lifecycle expiry must be after the
lock period or it silently does nothing on locked versions. Object Lock also has to be enabled at bucket
creation, which is why `object_lock_enabled = true` is on the bucket resource itself.

### Q4. Centralized egress versus a NAT gateway in every VPC?

Centralized gives one inspection point, one egress allow-list, one place for flow and alert logs, and lets me
remove internet gateways from every spoke (the permission boundary denies creating them). The cost is real
money, a shared fault domain and more complex routing: per-AZ route tables, appliance mode on the TGW
attachment, and return routes through the same AZ's firewall endpoint or the stateful engine drops half the
flow. Distributed NAT is cheap and simple and fails independently, but you cannot filter egress without a
firewall per VPC. For a regulated workload the egress control wins; for a few sandboxes it does not, which is
why the Sandbox OU could reasonably get its own NAT and skip the hub. ADR-0004 has the numbers.

### Q5. How would you roll these SCPs out to an existing org without breaking production?

1. Before attaching anything, run the SCP JSON through the evaluator here and through IAM Access Analyzer
   policy validation, and search 90 days of CloudTrail (Athena on the org trail) for every action the SCPs
   deny, grouped by principal. Each hit is either an attack, a mistake or a workload I am about to break.
2. Attach to the Sandbox OU first, then NonProd, then one low-risk Prod account, then Prod. Not the root.
   Each step waits at least one full release cycle.
3. Watch for `AccessDenied` with "explicit deny in a service control policy" in CloudTrail and have a
   pre-approved, time-boxed exemption path (an `ArnNotLike` principal added to the exemption list through a
   PR) rather than detaching the policy.
4. Roll out by statement, not by policy, for the risky ones. In this repo `require_s3_sse_header` and the
   region allow-list are the two most likely to break things (SDK clients that rely on default bucket
   encryption, and teams using a region nobody told me about), so both are variables.
5. Only after every OU has carried them for a while, move the attachment to the root.

The repo attaches straight to the root because it describes the end state, not the migration.

### Q6. Design break-glass for an AWS org that uses Identity Center for everything.

Identity Center is a single dependency: if the IdP is down, the home region is impaired, or someone pushes a
broken permission set, nobody can log in. Break-glass has to work without it.

- Two IAM users in the management account, each with a hardware MFA device in a different safe, passwords
  in a sealed envelope or a password manager vault with dual control. Their only permission is
  `sts:AssumeRole` on `LZ-BreakGlass`.
- `LZ-BreakGlass` in every account, trusting those exact user ARNs (validation rejects account roots and
  wildcards), requiring MFA used in the last 15 minutes, with a one-hour maximum session so a long incident
  leaves a trail of fresh assumptions.
- Every assumption fires the `break-glass-assumed` alarm to the security on-call topic. Using it without a
  declared incident is itself an incident.
- The SCP exempts break-glass from the region allow-list (an incident can be in any region) and from the
  security-tooling protections, but *not* from leaving the org or acting as root.
- Quarterly test: assume it in a sandbox, confirm the page arrives, rotate the credentials.
- The `BreakGlassAdmin` permission set covers the "Identity Center works but I need admin" case with the
  same one-hour cap; it is a different failure mode from the IAM user path.

### Q7. checkov flags your permission boundary for privilege escalation. Why is it a skip and not a fix?

Because checkov reads every IAM policy as a grant. A boundary grants nothing: the effective permission is the
intersection of the boundary, the identity policy and the SCPs. `Resource = "*"` in a boundary means "this
ceiling does not narrow by resource", not "this principal can touch everything". The escalation path checkov
worries about (create a role with more power, then assume it) is closed by the condition that every new role
must carry the same boundary, and by the explicit deny on access keys and IAM users.

What I would not accept is a blanket skip in CI config. Each skip sits on the resource with the reason, so a
reviewer sees the exception next to the code, and removing the boundary condition would not be hidden by a
skip written for a different reason. Two findings in the first run were real (no abort rule for multipart
uploads, no lifecycle on the state bucket) and I fixed those instead.

## 3. Extension exercises

### Exercise 1: EBS encryption by default, and close the CIS 2.2.1 gap

The CIS table in the README marks EBS default encryption as not implemented.

Hints: `aws_ebs_encryption_by_default` and `aws_ebs_default_kms_key` are per account *and* per region, so
they belong in `modules/account-baseline` with a `for_each` over regions, which needs one provider per region
(Terraform cannot `for_each` over providers in 1.9). Then add an SCP statement denying
`ec2:DisableEbsEncryptionByDefault` to `scp-documents`, a case to `test_scp_cases.py`, and watch
`test_every_deny_statement_is_exercised` fail until you do.

### Exercise 2: Move interface endpoints to a shared-endpoints VPC

Hints: create the interface endpoints in a new VPC attached to the TGW with `private_dns_enabled = false`,
create a Route 53 private hosted zone per service (`sts.us-east-1.amazonaws.com`) with an alias to the
endpoint, and associate the zones with every spoke VPC (cross-account association needs an authorization in
the zone owner account first). Keep the S3 *gateway* endpoint in each spoke: it cannot be shared. Then
compare the monthly cost with ADR-0004's numbers for 5, 15 and 50 spokes.

### Exercise 3: Delegate Identity Center and the org trail out of the management account

Hints: `aws_organizations_delegated_administrator` with `sso.amazonaws.com` for Identity Center and
`cloudtrail.amazonaws.com` for CloudTrail, then move `module.identity_center` and `module.org_cloudtrail` to
the `aws.security` provider. Watch two details: the CloudTrail bucket and key policies pin `aws:SourceArn` to
a trail ARN that contains the account ID of whoever creates the trail, and a delegated Identity Center admin
cannot manage permission sets provisioned to the management account. Update the env test's mock providers
and the README's "which account runs what" table.

### Exercise 4: Put Network Firewall on a customer managed key

The checkov skips for CKV_AWS_345 and CKV_AWS_346 say this is the next step. Do it and remove the skips.

Hints: add an `aws_kms_key` to `modules/network-hub` with rotation on, and an `encryption_configuration`
block (`type = "CUSTOMER_KMS"`, `key_id`) on the firewall, the policy and each rule group. The key policy
must let the principal that manages the firewall create grants for the Network Firewall service; read the
service's KMS documentation for the exact `kms:ViaService` value before writing the condition. Add a
`terraform test` assertion that every firewall resource names the same key, then rerun checkov and confirm
the five skips are gone and nothing new fails.
