<p align="center">
  <img src="docs/header.png" width="100%" alt="aws-secure-landing-zone: Multi-account AWS landing zone with SCP guardrails proven by a policy evaluator, tested offline. 43 / 43 SCP evaluator cases; 60 / 60 terraform test runs; 317 / 0 checkov pass / fail">
</p>

**A multi-account AWS organization in Terraform: SCP guardrails, an Object Lock org trail, delegated security services, Identity Center least privilege and an inspected egress hub.** Tested offline: 43/43 SCP evaluator cases, 60/60 `terraform test` runs, checkov 317 passed and 0 failed. Not yet applied to a live organization.

[![CI](https://github.com/Saivignesh-1177/aws-secure-landing-zone/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/aws-secure-landing-zone/actions/workflows/ci.yml)

## The problem

Every AWS migration I have worked on starts the same way: one account, then five, then thirty, each with its
own CloudTrail settings, its own idea of who is admin, and a NAT gateway in every VPC. By the time security is
asked to sign off, the question is no longer "is this configured well" but "which of these thirty accounts
has the trail turned off". The fix is to decide the guardrails once, at the organization level, before the
accounts exist, and to make the decisions reviewable code.

This repo is that set of decisions for a multi-account AWS organization, in Terraform:

- an OU structure and account vending,
- service control policies that keep accounts inside the guardrails no matter who is admin inside them,
- an immutable, encrypted log archive fed by an org-wide CloudTrail,
- GuardDuty, Security Hub, Config and Access Analyzer run from a delegated Security account,
- Identity Center permission sets with session limits and a permission boundary,
- a hub-and-spoke network where all egress and east-west traffic crosses AWS Network Firewall,
- break-glass and incident-response roles, with alarms that page when the guardrails are touched.

Everything is tested offline. `terraform test` runs every module against a mocked AWS provider, a small Python
SCP evaluator checks the generated policies against 43 API calls, checkov scans the Terraform, and no step needs
an AWS account or credentials. I have **not** applied this to a live organization; see
[Limitations](#limitations). Measured numbers are in [Results](#results).

## Architecture

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart TB
  subgraph MGMT["Management account (no workloads, SCPs do not apply here)"]
    ORG["Organizations + 4 SCPs"]
    TRAIL["Org CloudTrail<br/>multi-region, validated"]
    CWL["CloudWatch Logs copy<br/>metric filters + alarms"]
    IDC["Identity Center<br/>5 permission sets"]
    SNS["SNS security-alerts<br/>(CMK)"]
  end

  subgraph SEC_OU["OU: Security"]
    SEC["Security account<br/>delegated admin: GuardDuty, Security Hub,<br/>Config aggregator, Access Analyzer"]
    LOG["Log Archive account<br/>S3 Object Lock COMPLIANCE + KMS CMK"]
  end

  subgraph INFRA_OU["OU: Infrastructure"]
    NET["Network account<br/>TGW + inspection VPC<br/>Network Firewall + NAT"]
  end

  subgraph WL_OU["OU: Workloads"]
    PROD["Prod accounts"]
    NONPROD["NonProd accounts"]
  end

  SANDBOX["OU: Sandbox"]
  SUSP["OU: Suspended<br/>deny-all SCP"]

  TRAIL -- "SSE-KMS" --> LOG
  TRAIL --> CWL --> SNS
  ORG -. "baseline, region, data_protection SCPs on root" .-> SEC_OU & INFRA_OU & WL_OU & SANDBOX
  ORG -. "deny_all" .-> SUSP
  SEC -- "auto-enable for all members" --> PROD & NONPROD & SANDBOX & NET & LOG
  PROD & NONPROD -- "TGW attachment, 0.0.0.0/0" --> NET
  NET -- "flow + firewall logs" --> LOG
```

Traffic path for a spoke reaching the internet:

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
  A["Spoke private subnet<br/>(no IGW)"] -->|"0.0.0.0/0"| B["TGW<br/>spokes RT"]
  B -->|"0.0.0.0/0"| C["Inspection VPC<br/>TGW subnet (AZ a)"]
  C --> D["Network Firewall endpoint (AZ a)<br/>strict order, drop_established"]
  D --> E["NAT GW (AZ a)"] --> F["IGW"]
  F -. "return: public RT sends spoke CIDRs<br/>back to the same AZ's firewall endpoint" .-> D
```

## Accounts and OUs

| OU | Account | Purpose | Runs |
|---|---|---|---|
| (root) | Management | Organizations, SCPs, billing, org trail, Identity Center | `module.organization`, `scps`, `org_cloudtrail`, `security_alarms`, `identity_center`, account vending |
| Security | Security | Delegated admin for detection; analysts work here | `module.security_tooling` (aws.security side), `baseline_security` |
| Security | Log Archive | Immutable log bucket and its CMK; almost nobody logs in | `module.log_archive`, `baseline_log_archive` |
| Infrastructure | Network | TGW, inspection VPC, shared-services spoke | `module.network_hub`, `shared_services_spoke`, `baseline_network` |
| Workloads/Prod | per application | Production workloads; developers deploy through pipelines only | `envs/account-baseline` |
| Workloads/NonProd | per application | Dev and test; Developer permission set here | `envs/account-baseline` |
| Sandbox | per person or team | Experiments; same SCPs, no special exemptions | `envs/account-baseline` |
| Suspended | accounts being closed | Everything denied; kept for the 90-day close window | nothing |

I chose a flat set of top-level OUs with only Workloads split, because SCP inheritance gets hard to reason
about past two levels, and Prod/NonProd is the split that actually carries different policy (Developer
access). The tradeoff is that per-business-unit separation has to be done with tags or more accounts, not
OUs.

## Service control policies

All four are deny-lists generated from HCL in [`modules/scp-documents`](modules/scp-documents/main.tf) with
`jsonencode`; the rendered JSON is committed in [`tests/policy/generated`](tests/policy/generated). Why
four documents instead of one per control is in [ADR-0001](docs/ADR/0001-scp-bundling-and-deny-list-strategy.md).
"Security admins" below means `LZ-SecurityAutomation`, `LZ-BreakGlass` and the deploy role
`OrganizationAccountAccessRole`. These are matched by role name in any account. No module here creates
`LZ-SecurityAutomation`; the name is reserved for a future automation role, see [Limitations](#limitations).

| Policy / Sid | Intent | Statement | What breaks if it is removed |
|---|---|---|---|
| baseline / `DenyLeaveOrganization` | Accounts stay governed | Deny `organizations:LeaveOrganization` | An account admin can leave and take the account out of every SCP, trail and detector at once. |
| baseline / `DenyRootUser` | No root user activity in members | Deny `*` when `aws:PrincipalARN` is `arn:aws:iam::*:root` | Root cannot be limited by IAM policies, so a leaked root password means full control of the account; CIS 1.7 would rely on discipline only. |
| baseline / `ProtectCloudTrail` | Logging cannot be stopped | Deny Stop/Delete/Update trail and `PutEventSelectors`, unless security admin | An attacker stops the trail first and works in the dark (ATT&CK T1562.008). |
| baseline / `ProtectGuardDuty` | Detection cannot be blinded | Deny delete detector, disassociate, `CreateIPSet`/`UpdateIPSet` (trusted IP lists suppress findings), filters | An attacker adds their IP to a trusted list and GuardDuty goes quiet about them. |
| baseline / `ProtectConfig` | Config history stays complete | Deny stop/delete recorder and delivery channel, delete conformance packs | Resource history has gaps exactly when it matters. |
| baseline / `ProtectSecurityHub` | Findings keep flowing to Security | Deny disable, disassociate, disable standards | The account disappears from the central findings view. |
| baseline / `ProtectAccessAnalyzer` | External-access findings stay visible | Deny delete analyzer, create/update archive rules | Archive rules can quietly hide a public bucket finding. |
| baseline / `ProtectSecurityRoles` | Break-glass, IR and deploy roles cannot be created, edited or deleted by account admins | Deny create, trust, policy and boundary changes on `role/LZ-*` and `OrganizationAccountAccessRole` | An account admin rewrites the break-glass trust, attaches a policy to the IR role, or pre-creates an `LZ-` role with their own trust before the baseline runs. |
| region / `DenyOutsideAllowedRegions` | Work happens only where we monitor | Deny `NotAction` (global services) when `aws:RequestedRegion` is not allowed; break-glass exempt | Resources (crypto miners, forgotten test stacks) appear in regions nobody watches. |
| data_protection / `DenyS3PutWithoutSSEHeader` | Uploads state their encryption | Deny `s3:PutObject` with no SSE header (switchable) | Uploads fall back to bucket default; with SSE-S3 default that means no KMS key policy in the path. |
| data_protection / `DenyS3PutWithWeakSSE` | KMS only | Deny `s3:PutObject` when the header is present and not `aws:kms` / `aws:kms:dsse` | A client can explicitly choose SSE-S3 and bypass KMS access control and key logging. |
| data_protection / `DenyS3PublicAcls` | No public canned ACLs | Deny ACL writes and uploads with `public-read`, `public-read-write`, `authenticated-read` | A public object ACL is one flag away, if account Block Public Access is ever turned off. |
| data_protection / `DenyS3AccountPublicAccessBlockChanges` | Account BPA stays on | Deny `s3:PutAccountPublicAccessBlock` unless security admin | An account admin turns off account-level Block Public Access, then the ACL deny is the only control left. |
| data_protection / `DenyRunInstancesWithoutIMDSv2` | IMDSv2 on every new instance | Deny `ec2:RunInstances` on instances when `ec2:MetadataHttpTokens` is not `required` | SSRF in an app on the instance can read role credentials (the 2019 Capital One pattern). |
| data_protection / `DenyIMDSHopLimitAboveMax` | Containers cannot reach IMDS through extra hops | Deny launch with hop limit above 2 | A container network namespace far from the host can still fetch credentials. |
| data_protection / `DenyIMDSOptionChanges` | IMDS settings stay put | Deny `ec2:ModifyInstanceMetadataOptions` unless security admin | Someone turns IMDSv1 back on after launch. |
| data_protection / `DenyIMDSv1Credentials` | IMDSv1 credentials are useless | Deny `*` when `ec2:RoleDelivery` < 2.0 | Old instances launched before the SCP still hand out usable credentials over IMDSv1. |
| deny_all / `DenyAllSuspended` | Quarantine | Deny `*` | A suspended account keeps running whatever was left in it. |

SCPs do not apply to the management account or to service-linked roles. That is why nothing but
organization-level resources runs in management.

## Control mapping

I mapped only where the code does the work. "Partial" means the code covers part of the control and the rest
is process or something not built here.

### NIST SP 800-53 Rev 5

| Control | Where | Coverage |
|---|---|---|
| AC-2 Account management | `account-vending`, `identity-center` (groups, assignments) | Partial: joiner/mover/leaver is in the IdP |
| AC-3 Access enforcement | SCPs, permission boundary, bucket and key policies | Yes |
| AC-6 Least privilege | Permission sets, boundary, IR role with containment actions only, key admins without decrypt | Yes |
| AC-6(9) Log use of privileged functions | `break-glass-assumed`, `root-account-usage`, `scp-changes` alarms | Yes |
| AC-12 Session termination | Session duration PT1H to PT8H, break-glass 1h | Yes |
| AU-2 / AU-12 Event logging, record generation | Org trail, all regions, read and write management events; VPC flow logs; firewall ALERT and FLOW logs | Yes (no data events) |
| AU-6 Audit record review | Alarms to SNS, Security Hub aggregation | Partial: someone still has to respond |
| AU-9 Protection of audit information | Object Lock COMPLIANCE, CMK, `ProtectCloudTrail` SCP, deny on bucket policy changes | Yes |
| AU-9(2) Store on separate system | Log Archive is a separate account | Yes |
| AU-9(3) Cryptographic protection | CloudTrail log file validation (signed digests) | Yes |
| AU-11 Audit record retention | 365-day lock, 7-year expiry, Glacier after 90 days | Yes (values are inputs) |
| CA-7 Continuous monitoring | Security Hub FSBP + CIS, Config conformance pack and aggregator | Yes |
| CM-2 / CM-6 Baseline configuration, settings | Terraform, conformance pack | Yes |
| CM-7 Least functionality | Region allow-list, IMDSv2, egress domain allow-list | Partial |
| IA-2(1) MFA for privileged accounts | MFA condition on break-glass trust | Partial: Identity Center MFA is configured in the IdP, not here |
| IR-4 Incident handling | IR role with containment actions, break-glass | Partial: no runbooks in this repo |
| SC-7 / SC-7(5) Boundary protection, deny by default | Network Firewall strict order with `drop_established`, no IGW in spokes, east-west denied unless listed | Yes |
| SC-8 Transmission confidentiality | Deny non-TLS and TLS < 1.2 on log buckets; endpoint SG HTTPS only | Partial: log buckets only |
| SC-12 / SC-28 Key management, protection at rest | CMKs with rotation, tight key policies, SSE-KMS | Yes |
| SI-4 System monitoring | GuardDuty org-wide with S3, EKS, EBS malware, RDS features; firewall alerts | Yes |

### CIS AWS Foundations Benchmark v3.0.0

CIS renumbers between releases; check the numbers against the version your auditors use.

| Recommendation | Where | Status |
|---|---|---|
| 1.7 Eliminate use of the root user | `DenyRootUser` SCP, `root-account-usage` alarm | Members: enforced. Management: alarm only |
| 1.16 No IAM policies with full `*:*` admin attached | env test `no_policy_grants_star_on_star`, Config rule `IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS` | Yes for policies in this repo |
| 1.20 IAM Access Analyzer enabled | Org analyzer in the home region | Partial: analyzers are regional; one per allowed region is needed |
| 2.1.1 S3 deny HTTP requests | Log, access-log and state bucket policies | Yes for buckets here; Config rule for the rest |
| 2.1.4 S3 Block Public Access | All buckets; SCP protects account BPA | Yes |
| 2.2.1 EBS encryption by default | | **Not implemented** (walkthrough exercise 1) |
| 3.1 CloudTrail enabled in all regions | Org trail, multi-region | Yes |
| 3.2 Log file validation | Org trail | Yes |
| 3.3 AWS Config enabled in all regions | Config recorder per account | Partial: home region only as written |
| 3.4 Access logging on the CloudTrail bucket | Log bucket to access-log bucket | Yes |
| 3.5 CloudTrail encrypted with KMS CMK | Log Archive CMK | Yes |
| 3.6 CMK rotation | All CMKs | Yes |
| 3.7 VPC flow logs in all VPCs | Inspection and spoke VPCs | Yes for VPCs created here |
| 4.2 / 4.3 / 4.5 Alarms: console without MFA, root use, CloudTrail changes | `security-alarms` | Yes |
| Other 4.x alarms (unauthorized API calls, IAM, NACL, route changes...) | | Not implemented; Security Hub CIS controls report them |
| 5.6 EC2 IMDSv2 | SCP plus Config rule | Yes |

## How to deploy for real

I have not run this sequence against a real organization. It is the order I would follow.

**Prerequisites done by hand (no API exists, or they must not be automated):**

1. A fresh management account with MFA on the root user, root credentials sealed.
2. Identity Center enabled in the home region (console only) and connected to the IdP. Create the five
   groups and note their IDs.
3. Two break-glass IAM users in management with hardware MFA, policy allowing only `sts:AssumeRole` on
   `arn:aws:iam::*:role/LZ-BreakGlass`.
4. A pipeline role in management (`LZ-Terraform`), assumable only from the CI identity provider.

**Bootstrap order:**

| Step | Root | Runs as | State |
|---|---|---|---|
| 1 | `envs/bootstrap` | Management, `LZ-Terraform` | Local, then `terraform init -migrate-state` into the bucket it created |
| 2 | `envs/org`, phase 1: `terraform apply -target=module.organization -target=module.core_accounts` | Management | S3 + DynamoDB lock (`backend.hcl`) |
| 3 | Put the three new account IDs in `core_account_ids` | | |
| 4 | `envs/org`, full apply | Management; assumes `OrganizationAccountAccessRole` in Log Archive, Security, Network | same |
| 5 | `envs/account-baseline` once per workload account | That account, via `OrganizationAccountAccessRole` | One key per account: `accounts/<name>/terraform.tfstate` |
| 6 | `envs/org` again | Management | Developer assignments now succeed because `LZ-DeveloperBoundary` exists in each account |
| 7 | Confirm the SNS email subscriptions, then assume break-glass once in a sandbox and check the page arrives | | |

Phase 1 uses `-target` because the member-account providers need account IDs before the accounts exist. I
accepted that one targeted apply over splitting the org into more root modules; the `check` block in
`envs/org/main.tf` fails loudly if the IDs in the variables ever stop matching the vended accounts.

State backend: S3 bucket with versioning, SSE-KMS, Block Public Access and a bucket policy that denies
everyone except the state admins; DynamoDB table `lz-tfstate-lock` keyed on `LockID` with PITR and
deletion protection. State contains secrets in plain text, so the list of state admins is two roles.

## Cost notes

None of this is free, and the network is most of the bill. Rough us-east-1 list prices as I understand
them; check the AWS pricing pages before you quote any of this.

| Item | Driver | Order of magnitude |
|---|---|---|
| Network Firewall | Per endpoint-hour per AZ, plus per GB processed | About USD 290 per AZ per month before traffic; 2 AZs is close to USD 600 |
| NAT gateways | Per hour per AZ, plus per GB (AWS waives part of this for traffic already billed by Network Firewall) | About USD 33 per AZ per month before traffic |
| Transit Gateway | Per attachment-hour plus per GB | About USD 36 per attachment per month; inspection + each spoke is an attachment |
| Interface endpoints | Per endpoint per AZ-hour plus per GB | About USD 7 per endpoint per AZ per month, so about USD 73 per spoke as configured |
| GuardDuty, Security Hub, Config | Per event volume, per check, per configuration item and rule evaluation | Scales with account activity; Config is often the surprise |
| CloudTrail | First copy of management events free; the CloudWatch Logs copy is billed for ingestion and storage | Depends on API volume |
| KMS | USD 1 per CMK per month plus requests | Small; bucket keys keep S3 request costs down |

A minimal deployment (2 AZs, one spoke) is several hundred dollars a month before a single workload runs,
almost all of it firewall and endpoints. For a small org without an egress-filtering requirement, I would
drop Network Firewall and use per-VPC NAT; ADR-0004 is where I would record that change.

## Testing

Everything below runs on a laptop with Terraform 1.9.1 and Python 3.9+. The only network use is `terraform
init` downloading the AWS provider from the public registry.

```
python tools/check.py                         # what CI runs
terraform -chdir=modules/log-archive test      # one module
python -m unittest discover -s tests/policy -v # SCP evaluator and cases
python tests/policy/render_scps.py --check     # generated SCP JSON matches Terraform
checkov -d . --framework terraform --skip-path '\.terraform'   # static checks
```

**`terraform test` with mocked providers.** Every module has a `tests/*.tftest.hcl` that runs with
`mock_provider "aws"`. Mock providers never configure the real provider, so there are no credentials, and
"apply" just fills computed attributes with generated values. Where the provider validates an ARN or ID
format, the test sets realistic defaults with `mock_resource`. The assertions check security properties:
trail multi-region with validation, Object Lock COMPLIANCE plus KMS, each SCP statement denying what it
claims (parsed from the JSON that would be uploaded), GuardDuty auto-enable ALL, firewall default
`aws:drop_established`, sessions capped, no policy anywhere granting `*` on `*`. Validation failures are
tested too, with `expect_failures`.

**Python SCP evaluator.** [`tests/policy/scp_eval.py`](tests/policy/scp_eval.py) implements explicit-deny
and per-level-allow semantics for SCPs, wildcard matching, `NotAction`, `NotResource`, `...IfExists`,
`Null`, negated operators on missing keys, `ForAnyValue` / `ForAllValues`. It raises on anything it does not
model rather than guessing. [`test_scp_cases.py`](tests/policy/test_scp_cases.py) evaluates the rendered
SCPs against 43 API calls (action, region, principal, condition keys) and fails if any Deny statement is
not exercised by at least one case.

**Self-scan with `iacscan`.** `tools/offline_plan.py` produces a real `terraform show -json` plan from
[`tests/scan`](tests/scan/main.tf) with placeholder credentials in the environment and `HTTPS_PROXY` pointed
at a closed local port, so the provider cannot reach AWS even by accident. I ran my
[`iac-misconfig-scanner`](https://github.com/Saivignesh-1177/iac-misconfig-scanner) against it. To make sure a
clean result meant something, I also flipped `is_multi_region_trail` to false in a copy of the plan and
confirmed the scanner reported it.

**checkov.** CI runs checkov 3.4.14 over the whole repo. The first run reported 67 failed checks across 16
check IDs. Two were real gaps and I fixed them: the access-log bucket had no abort rule for incomplete
multipart uploads (CKV_AWS_300), and the state bucket had no lifecycle at all, so old state versions would
pile up forever (CKV2_AWS_61). The rest I suppressed inline with `#checkov:skip=ID:reason` on the resource,
so each exception is reviewed with the code it excuses. 25 skip annotations, grouped:

| Check | Where | Why it is skipped |
|---|---|---|
| CKV_AWS_286 to 290, 355 | `permission-boundary` | The policy is a boundary, a ceiling intersected with the identity policy. checkov reads it as a grant. Role creation is tied to the same boundary and access keys and IAM users are denied outright. |
| CKV_AWS_289, 290, 355 | IR containment policy in `break-glass` | Isolation and snapshot actions target instances, ENIs and groups that do not exist when the role is made. Attach is limited to the two AWS deny policies; the `ProtectSecurityRoles` SCP stops it on `LZ-` roles. |
| CKV_AWS_274 | Break-glass role | It is the one role meant to hold admin: MFA, exact principals, one hour, pages on use. |
| CKV_AWS_345, 346 | Network Firewall, policy, rule groups | Config is encrypted with an AWS owned key. A CMK needs a key policy for the firewall service that I cannot test offline. Listed under Limitations. |
| CKV_AWS_145 | Access-log bucket | S3 server access logging only delivers to SSE-S3 buckets. |
| CKV_AWS_144 | Log, access-log and state buckets | Single-region design; cross-region replication is a Limitation, not a hidden gap. |
| CKV2_AWS_62 | Same three buckets | No consumer for S3 event notifications. |
| CKV_AWS_18 | State bucket | Bootstrap runs before a log bucket exists; the bucket policy limits state access to two roles. |
| CKV_AWS_252 | Org trail | Per-file SNS notices are noise; alerting runs off the CloudWatch Logs copy. |

## Results

Measured on Windows with Terraform 1.9.1, AWS provider downloaded from the public registry, Python 3.13, no
AWS credentials on the machine. CI runs the same steps on Ubuntu with Python 3.12.

| Check | Result |
|---|---|
| `terraform fmt -check -recursive` | pass |
| `terraform init -backend=false` + `validate` | 18 of 20 roots validated directly (13 modules, 3 envs, 2 test fixtures), all pass. `security-tooling` and `spoke-vpc` declare `configuration_aliases`, which Terraform 1.9 will not validate standalone ("Provider configuration not present"); both validate through `envs/org` and run their own tests. |
| `terraform test` (mocked providers) | 60 runs across 17 suites (15 modules, `envs/bootstrap`, `envs/org`), 60 passed, 0 failed. The `envs/org` suite takes about 2 to 3 minutes. |
| Generated SCP JSON vs Terraform | up to date (4 policies plus `sizes.json`). Minified sizes: baseline 3,205, data_protection 1,755, region 575, deny_all 109 characters, all under 5,120. |
| SCP evaluator cases | 43 of 43 pass: 25 calls denied, each by the expected `Sid`, and 18 allowed. All 18 Deny statements are exercised by at least one case. |
| Python unittest total | 28 tests (24 evaluator semantics tests plus 4 case-table tests), all pass |
| checkov 3.4.14 | 317 passed, 0 failed, 72 skipped (25 inline skip annotations; the count is higher because modules are instantiated several times) |
| `iacscan` on the offline plan | 120 resource changes, 0 findings. With `is_multi_region_trail` flipped to false in a copy, 1 HIGH finding (IAC-AWS-007), so the clean result is not a blind scanner. |
| `tools/check.py` end to end | 40/40 checks passed |

## Limitations

- **Never applied to a live organization.** Mocks verify structure, references, validation rules and the
  content of every policy document. They do not verify AWS behaviour: whether an API accepts a combination
  of arguments, eventual consistency between Organizations and member accounts, or ordering problems that
  only appear on a real first apply.
- **The Python evaluator models SCPs only.** It does not evaluate identity policies, boundaries, resource
  policies, session policies or VPC endpoint policies, and it is not the IAM policy simulator. Its
  semantics follow the AWS documentation as I read it; where AWS behaves differently, the evaluator is
  wrong.
- **`OrganizationAccountAccessRole` is the deploy role.** It has `AdministratorAccess` in every member
  account and is exempt from several SCP statements. In production I would replace it with a narrower
  `LZ-Terraform` role trusted only by the pipeline and put `OrganizationAccountAccessRole` behind
  break-glass. The "admin only on break-glass" test covers roles this repo creates, not that one.
- **SCP exemptions are by role name.** `security_admin_principal_arns` exempts
  `arn:aws:iam::*:role/LZ-SecurityAutomation`, and no module creates that role. `ProtectSecurityRoles`
  now denies `iam:CreateRole` on `role/LZ-*` for everyone outside the exempt list, so a member account
  admin cannot create the role and step outside the guardrails (two evaluator cases cover this). What is
  left: whoever holds `OrganizationAccountAccessRole` or `LZ-BreakGlass` can still create it, and
  `iam:PassRole` on protected roles is not denied. If the role is never going to exist, the name should
  come out of the list.
- **Regional gaps.** Config recorders and the Access Analyzer are created in the home region only. A real
  rollout needs one per allowed region, which in Terraform 1.9 means one provider block per region.
- **Workload spokes and workload baselines** use `envs/account-baseline` once per account. There is no
  account factory pipeline here that runs it automatically after vending.
- **Some condition keys need checking per service.** `aws:SourceOrgID` on the Config and log-delivery
  service principals, and the metric filter wildcard in `break-glass-assumed`, are documented features I
  would still confirm with `aws logs test-metric-filter` and a sandbox delivery before relying on them.
- **SNI filtering is not TLS inspection.** A client that lies in the SNI, or uses domain fronting, gets past
  the egress allow-list.
- **`require_s3_sse_header = true` is strict.** Any client that relies on bucket default encryption and does
  not send the header breaks, which includes some SDK defaults and some AWS service integrations acting with
  the caller's credentials. It is a variable for that reason.
- **Two modules are validated only through `envs/org`.** Terraform 1.9 refuses to `validate` a module that
  declares `configuration_aliases` on its own (`security-tooling`, `spoke-vpc`). Both are still covered by
  their own `terraform test` runs and by the env validate.
- **Network Firewall uses the AWS owned key** for its configuration, not a CMK, and no bucket replicates to
  a second region. Both are checkov skips with the reason inline; both would be the next hardening step for a
  regulated workload.
- **Object-level logging is off.** The org trail records management events only. S3 data events on the log
  archive and the state bucket would show who read what; they cost money per event, so I left them as a
  decision for whoever adopts this.
- **Provider lock files are not committed.** Every module and env is its own root for testing, and the lock
  files generated on Windows only carry hashes for some platforms. A team adopting this should commit
  `envs/*/.terraform.lock.hcl` generated with `terraform providers lock -platform=linux_amd64
  -platform=darwin_arm64 -platform=windows_amd64`.

## Layout

```
modules/            15 modules, each with tests/*.tftest.hcl
envs/bootstrap/     state bucket + lock table (run once, local state)
envs/org/           the landing zone composition, 4 provider aliases
envs/account-baseline/  per-workload-account baseline
tests/policy/       SCP renderer, evaluator, cases, generated JSON
tests/scan/         fixture for the offline plan JSON
tools/              check.py (CI entry point), offline_plan.py
docs/WALKTHROUGH.md file tour, interview questions, exercises
docs/ADR/           4 architecture decision records
```

## License

Apache-2.0. See [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
