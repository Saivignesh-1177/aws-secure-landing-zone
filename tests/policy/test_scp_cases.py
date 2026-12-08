"""Evaluate the generated landing zone SCPs against a table of API calls.

The JSON comes from tests/policy/generated/, written by render_scps.py from
the same Terraform module the org applies. CI re-renders and fails if the
committed files are stale, so these cases always test the real documents.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from scp_eval import FULL_AWS_ACCESS, Request, evaluate

GENERATED = Path(__file__).resolve().parent / "generated"
ACCOUNT = "444444444444"
APP_ROLE = f"arn:aws:iam::{ACCOUNT}:role/app/deployer"
BREAK_GLASS = f"arn:aws:iam::{ACCOUNT}:role/LZ-BreakGlass"
SEC_AUTOMATION = f"arn:aws:iam::{ACCOUNT}:role/LZ-SecurityAutomation"
ORG_ACCESS_ROLE = f"arn:aws:iam::{ACCOUNT}:role/OrganizationAccountAccessRole"
ROOT_USER = f"arn:aws:iam::{ACCOUNT}:root"
INSTANCE = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/*"


def load(name: str) -> dict:
    return json.loads((GENERATED / f"{name}.json").read_text(encoding="utf-8"))


SCPS = {name: load(name) for name in ("baseline", "region", "data_protection", "deny_all")}

# Same attachments as envs/org: three guardrails on the root, deny-all on
# Suspended, FullAWSAccess everywhere.
ROOT_LEVEL = [
    ("FullAWSAccess", FULL_AWS_ACCESS),
    ("lz-baseline", SCPS["baseline"]),
    ("lz-region", SCPS["region"]),
    ("lz-data-protection", SCPS["data_protection"]),
]
ACCOUNT_LEVEL = [("FullAWSAccess", FULL_AWS_ACCESS)]
WORKLOAD_PATH = [ROOT_LEVEL, [("FullAWSAccess", FULL_AWS_ACCESS)], [("FullAWSAccess", FULL_AWS_ACCESS)], ACCOUNT_LEVEL]
SUSPENDED_PATH = [ROOT_LEVEL, [("FullAWSAccess", FULL_AWS_ACCESS), ("lz-deny-all", SCPS["deny_all"])], ACCOUNT_LEVEL]


def req(action, *, principal=APP_ROLE, region="us-east-1", resource="*", **context):
    """Extra condition keys are passed as **{"s3:x-amz-acl": ...}."""
    return Request(action, resource, {"aws:PrincipalARN": principal, "aws:RequestedRegion": region, **context})


# (name, path, request, expected allowed, expected deny Sid or None)
CASES = [
    # --- org integrity
    ("leave org", WORKLOAD_PATH, req("organizations:LeaveOrganization"), False, "DenyLeaveOrganization"),
    ("leave org even as break-glass", WORKLOAD_PATH, req("organizations:LeaveOrganization", principal=BREAK_GLASS), False, "DenyLeaveOrganization"),
    ("root user lists buckets", WORKLOAD_PATH, req("s3:ListAllMyBuckets", principal=ROOT_USER), False, "DenyRootUser"),
    ("ordinary read in home region", WORKLOAD_PATH, req("ec2:DescribeInstances"), True, None),
    # --- security services
    ("stop cloudtrail", WORKLOAD_PATH, req("cloudtrail:StopLogging"), False, "ProtectCloudTrail"),
    ("stop cloudtrail as security automation", WORKLOAD_PATH, req("cloudtrail:StopLogging", principal=SEC_AUTOMATION), True, None),
    ("read cloudtrail", WORKLOAD_PATH, req("cloudtrail:LookupEvents"), True, None),
    ("delete guardduty detector", WORKLOAD_PATH, req("guardduty:DeleteDetector"), False, "ProtectGuardDuty"),
    ("whitelist attacker IP in guardduty", WORKLOAD_PATH, req("guardduty:CreateIPSet"), False, "ProtectGuardDuty"),
    ("stop config recorder", WORKLOAD_PATH, req("config:StopConfigurationRecorder"), False, "ProtectConfig"),
    ("disable security hub", WORKLOAD_PATH, req("securityhub:DisableSecurityHub"), False, "ProtectSecurityHub"),
    ("archive access analyzer findings", WORKLOAD_PATH, req("access-analyzer:CreateArchiveRule"), False, "ProtectAccessAnalyzer"),
    # --- protected roles
    ("edit trust of LZ role", WORKLOAD_PATH, req("iam:UpdateAssumeRolePolicy", resource=f"arn:aws:iam::{ACCOUNT}:role/LZ-BreakGlass"), False, "ProtectSecurityRoles"),
    ("edit trust of app role", WORKLOAD_PATH, req("iam:UpdateAssumeRolePolicy", resource=f"arn:aws:iam::{ACCOUNT}:role/app/api"), True, None),
    # The exemption is by role name, so creating a role with an exempt name must be denied too.
    ("pre-create the exempt automation role", WORKLOAD_PATH, req("iam:CreateRole", resource=f"arn:aws:iam::{ACCOUNT}:role/LZ-SecurityAutomation"), False, "ProtectSecurityRoles"),
    ("pre-create a look-alike break-glass role", WORKLOAD_PATH, req("iam:CreateRole", resource=f"arn:aws:iam::{ACCOUNT}:role/LZ-BreakGlass"), False, "ProtectSecurityRoles"),
    ("create an app role", WORKLOAD_PATH, req("iam:CreateRole", resource=f"arn:aws:iam::{ACCOUNT}:role/app/api"), True, None),
    ("deploy role creates an LZ role", WORKLOAD_PATH, req("iam:CreateRole", principal=ORG_ACCESS_ROLE, resource=f"arn:aws:iam::{ACCOUNT}:role/LZ-ConfigRecorder"), True, None),
    ("org access role edits LZ role", WORKLOAD_PATH, req("iam:AttachRolePolicy", principal=ORG_ACCESS_ROLE, resource=f"arn:aws:iam::{ACCOUNT}:role/LZ-IncidentResponse"), True, None),
    # --- regions
    ("regional call outside allow-list", WORKLOAD_PATH, req("ec2:DescribeInstances", region="eu-west-1"), False, "DenyOutsideAllowedRegions"),
    ("second allowed region", WORKLOAD_PATH, req("ec2:DescribeInstances", region="us-west-2"), True, None),
    ("break-glass outside allow-list", WORKLOAD_PATH, req("ec2:DescribeInstances", region="eu-west-1", principal=BREAK_GLASS), True, None),
    ("global service from other region", WORKLOAD_PATH, req("cloudfront:CreateDistribution", region="eu-west-1"), True, None),
    ("exempt s3 action by exact name", WORKLOAD_PATH, req("s3:GetAccountPublicAccessBlock", region="eu-west-1"), True, None),
    ("non-exempt s3 action", WORKLOAD_PATH, req("s3:ListBucket", region="eu-west-1"), False, "DenyOutsideAllowedRegions"),
    # --- S3
    ("put object with no SSE header", WORKLOAD_PATH, req("s3:PutObject"), False, "DenyS3PutWithoutSSEHeader"),
    ("put object with SSE-KMS", WORKLOAD_PATH, req("s3:PutObject", **{"s3:x-amz-server-side-encryption": "aws:kms"}), True, None),
    ("put object with DSSE-KMS", WORKLOAD_PATH, req("s3:PutObject", **{"s3:x-amz-server-side-encryption": "aws:kms:dsse"}), True, None),
    ("put object with SSE-S3", WORKLOAD_PATH, req("s3:PutObject", **{"s3:x-amz-server-side-encryption": "AES256"}), False, "DenyS3PutWithWeakSSE"),
    ("put object public-read", WORKLOAD_PATH, req("s3:PutObject", **{"s3:x-amz-server-side-encryption": "aws:kms", "s3:x-amz-acl": "public-read"}), False, "DenyS3PublicAcls"),
    ("bucket ACL public-read-write", WORKLOAD_PATH, req("s3:PutBucketAcl", **{"s3:x-amz-acl": "public-read-write"}), False, "DenyS3PublicAcls"),
    ("bucket ACL private", WORKLOAD_PATH, req("s3:PutBucketAcl", **{"s3:x-amz-acl": "private"}), True, None),
    ("turn off account public access block", WORKLOAD_PATH, req("s3:PutAccountPublicAccessBlock"), False, "DenyS3AccountPublicAccessBlockChanges"),
    # --- EC2 / IMDS
    ("launch with IMDSv1 allowed", WORKLOAD_PATH, req("ec2:RunInstances", resource=INSTANCE, **{"ec2:MetadataHttpTokens": "optional", "ec2:MetadataHttpPutResponseHopLimit": "1"}), False, "DenyRunInstancesWithoutIMDSv2"),
    ("launch with IMDSv2 required", WORKLOAD_PATH, req("ec2:RunInstances", resource=INSTANCE, **{"ec2:MetadataHttpTokens": "required", "ec2:MetadataHttpPutResponseHopLimit": "2"}), True, None),
    ("launch with hop limit 3", WORKLOAD_PATH, req("ec2:RunInstances", resource=INSTANCE, **{"ec2:MetadataHttpTokens": "required", "ec2:MetadataHttpPutResponseHopLimit": "3"}), False, "DenyIMDSHopLimitAboveMax"),
    ("RunInstances volume resource is not an instance", WORKLOAD_PATH, req("ec2:RunInstances", resource=f"arn:aws:ec2:us-east-1:{ACCOUNT}:volume/*"), True, None),
    ("downgrade metadata options", WORKLOAD_PATH, req("ec2:ModifyInstanceMetadataOptions"), False, "DenyIMDSOptionChanges"),
    ("credentials from IMDSv1", WORKLOAD_PATH, req("s3:GetObject", **{"ec2:RoleDelivery": "1.0"}), False, "DenyIMDSv1Credentials"),
    ("credentials from IMDSv2", WORKLOAD_PATH, req("s3:GetObject", **{"ec2:RoleDelivery": "2.0"}), True, None),
    ("credentials not from EC2", WORKLOAD_PATH, req("s3:GetObject"), True, None),
    # --- Suspended OU
    ("suspended account does anything", SUSPENDED_PATH, req("sts:GetCallerIdentity"), False, "DenyAllSuspended"),
    ("suspended account as break-glass", SUSPENDED_PATH, req("ec2:DescribeInstances", principal=BREAK_GLASS), False, "DenyAllSuspended"),
]


class GeneratedScpCases(unittest.TestCase):
    def test_cases(self):
        for name, path, request, expected_allowed, expected_sid in CASES:
            with self.subTest(name):
                decision = evaluate(path, request)
                self.assertEqual(decision.allowed, expected_allowed, f"{name}: {decision}")
                if expected_sid is not None:
                    self.assertEqual(decision.sid, expected_sid, f"{name}: denied by the wrong statement")

    def test_every_deny_statement_is_exercised(self):
        # A statement no case triggers is a statement nobody has checked.
        all_sids = {s["Sid"] for doc in SCPS.values() for s in doc["Statement"]}
        exercised = {sid for *_, sid in CASES if sid}
        self.assertEqual(all_sids - exercised, set())

    def test_sizes_within_limit(self):
        sizes = json.loads((GENERATED / "sizes.json").read_text(encoding="utf-8"))
        for name, chars in sizes.items():
            with self.subTest(name):
                self.assertLessEqual(chars, 5120)

    def test_no_allow_statements(self):
        for name, doc in SCPS.items():
            for stmt in doc["Statement"]:
                with self.subTest(f"{name}/{stmt.get('Sid')}"):
                    self.assertEqual(stmt["Effect"], "Deny")


if __name__ == "__main__":
    unittest.main()
