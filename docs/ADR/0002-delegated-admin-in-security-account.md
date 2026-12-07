# ADR-0002: Security services administered from a delegated Security account

Status: accepted

## Context

GuardDuty, Security Hub, AWS Config aggregation and IAM Access Analyzer can all be run from the management
account. The management account is also where Organizations, SCPs and billing live, and SCPs do not apply to
it. Every person who logs in there to triage a finding is one click from detaching an SCP.

## Decision

The management account registers the Security account as delegated administrator for GuardDuty, Security
Hub, Config (both `config` and `config-multiaccountsetup`) and Access Analyzer. Everything else about those
services is configured from the Security account. The module takes two aliased providers so the split is
visible in code: `aws.management` only registers, `aws.security` does the work.

## Consequences

- Analysts get `SecurityAudit` in the Security account and never need management-account access.
- The management account still needs Security Hub enabled before it can name a delegated admin; the module
  does that and nothing more there.
- Two services in this repo still run from the management account: the org CloudTrail (an org trail is
  created by the management account or a CloudTrail delegated admin) and Identity Center. Both can be
  delegated too; I left them in management to keep the first version smaller and listed it as an extension.
- If the Security account is compromised, the attacker controls detection for the whole org. The
  `protect-security-services` SCP statements apply to the Security account like any other member, so even
  there only `LZ-SecurityAutomation`, `LZ-BreakGlass` and the deploy role can turn tooling off.
