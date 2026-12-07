# ADR-0001: Four bundled deny-list SCPs instead of one SCP per control

Status: accepted

## Context

I want one SCP per control for readability: leave-org, root, CloudTrail, GuardDuty, and so on. AWS allows
at most five SCPs attached directly to a root, OU or account, and `FullAWSAccess` already takes one slot. Each
SCP is also capped at 5,120 characters, and whitespace counts.

There are two SCP strategies. An allow-list removes `FullAWSAccess` and names every permitted service. A
deny-list keeps `FullAWSAccess` and names what is forbidden.

## Decision

- Deny-list. `FullAWSAccess` stays attached everywhere; the landing zone SCPs only contain `Deny` statements.
- Four documents, grouped by what they protect: `baseline` (org integrity and security tooling), `region`,
  `data_protection` (S3 and IMDS) and `deny_all` (Suspended OU only). Three go on the root, which leaves one
  free slot per target for an OU-specific policy later.
- Every statement keeps a unique `Sid`, and `modules/scp-documents` is a provider-free module so the JSON can
  be rendered and evaluated without AWS.
- `modules/scps` refuses to plan if a document exceeds 5,120 characters or a target would get more than four
  custom SCPs.

## Consequences

- An allow-list would be tighter, but every new AWS service a team adopts would need an SCP change, which in
  practice means the platform team becomes a ticket queue. I would only use an allow-list for a regulated OU.
- When AWS denies a request because of an SCP, the error names the policy, not the statement. With bundling,
  the responder has to read one document to find the statement. The Sids make that quick.
- The baseline document is the largest at a little over 3,100 characters. Adding many more actions to it
  will hit the limit; the precondition fails the plan before AWS rejects the upload.
