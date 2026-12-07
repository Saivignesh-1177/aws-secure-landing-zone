# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/aws-secure-landing-zone/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit you tested, the module or policy involved, and the request or configuration
that shows the problem.

## Scope

This repository is Terraform for a multi-account AWS landing zone plus an offline SCP evaluator. It is a
portfolio project. It has not been applied to a live AWS organization.

In scope:

- A guardrail that does not do what the README says: an SCP statement that can be sidestepped, a bucket or
  key policy that grants more than intended, a permission set or role that allows privilege escalation.
- A gap in the evaluator (`tests/policy/scp_eval.py`) that makes a test pass when the real SCP would allow
  the call it claims to deny.
- Anything in CI that could leak a secret or run untrusted code with write permissions.

Out of scope:

- Items already listed under Limitations in the README.
- Findings that need a real deployment to reproduce and depend on account-specific settings.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory.

Only the `main` branch is supported. There is no bug bounty.

## Secrets

No credentials, account IDs or state files belong in this repository. Account IDs in tests and examples are
placeholders such as `111111111111`. `.gitignore` excludes `*.tfvars`, `backend.hcl`, state files and `out/`.
