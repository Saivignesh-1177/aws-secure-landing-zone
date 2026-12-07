# ADR-0003: Policies with jsonencode, account IDs as inputs, no data sources

Status: accepted

## Context

The usual way to write IAM JSON in Terraform is the `aws_iam_policy_document` data source, and the usual way
to get the current account ID is `data.aws_caller_identity`. Both are data sources.

I want every security property tested offline with `terraform test` and `mock_provider "aws"`. A mocked
provider returns generated values for data sources: `aws_iam_policy_document.json` comes back as a random
string, not as the policy. A test that decodes it fails, and a test that does not decode it proves nothing.

## Decision

- Every policy (SCPs, key policies, bucket policies, trust policies, inline policies, endpoint policies) is
  an HCL object passed through `jsonencode`. The object lives in `locals` so tests and outputs can reuse it.
- No module reads AWS at plan time. Account IDs, the org ID, the Identity Center instance ARN and the trail
  ARN are inputs. Where a resource ARN is needed before the resource exists (the trail ARN in the log bucket
  policy), it is built from inputs with the documented ARN format.
- Each module that renders a policy exports it in a `policy_documents` output, so `envs/org/tests` can walk
  every policy in the composition and assert that none allows `*` on `*`.

## Consequences

- I lose the data source's validation of policy grammar at plan time. The Python evaluator and the
  `terraform test` assertions cover the documents that matter most; AWS still validates on apply.
- `jsonencode` sorts object keys, so `Condition` appears before `Effect` in the output. Harmless, but it
  surprises reviewers used to hand-written JSON.
- More inputs per module. I prefer explicit inputs to a provider call anyway: a plan that silently reads
  the wrong account is a worse failure than a missing variable.
