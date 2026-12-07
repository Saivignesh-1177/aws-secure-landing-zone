"""Unit tests for the evaluator itself, independent of the landing zone SCPs."""
from __future__ import annotations

import unittest

from scp_eval import FULL_AWS_ACCESS, Request, UnsupportedPolicyError, evaluate, wildcard_match


def deny(**stmt):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Resource": "*", **stmt}]}


def at_root(*docs):
    return [[("FullAWSAccess", FULL_AWS_ACCESS), *[(f"p{i}", d) for i, d in enumerate(docs)]]]


class WildcardTests(unittest.TestCase):
    def test_star_and_question_mark(self):
        self.assertTrue(wildcard_match("s3:Get*", "s3:GetObject"))
        self.assertTrue(wildcard_match("ec2:Describe?nstances", "ec2:DescribeInstances"))
        self.assertFalse(wildcard_match("s3:Get*", "s3:PutObject"))

    def test_regex_characters_are_literal(self):
        self.assertFalse(wildcard_match("arn:aws:s3:::a.b", "arn:aws:s3:::axb"))

    def test_policy_variables_are_refused(self):
        with self.assertRaises(UnsupportedPolicyError):
            wildcard_match("arn:aws:s3:::${aws:username}/*", "arn:aws:s3:::x/y")


class EvaluationTests(unittest.TestCase):
    def test_full_aws_access_alone_allows(self):
        self.assertTrue(evaluate(at_root(), Request("s3:GetObject")).allowed)

    def test_explicit_deny_beats_allow(self):
        d = evaluate(at_root(deny(Sid="X", Action="s3:*")), Request("s3:GetObject"))
        self.assertFalse(d.allowed)
        self.assertEqual((d.reason, d.sid), ("explicit-deny", "X"))

    def test_action_match_is_case_insensitive(self):
        d = evaluate(at_root(deny(Action="S3:getobject")), Request("s3:GetObject"))
        self.assertFalse(d.allowed)

    def test_level_without_allow_is_implicit_deny(self):
        # FullAWSAccess removed from the OU: nothing below it can do anything.
        levels = [[("FullAWSAccess", FULL_AWS_ACCESS)], []]
        d = evaluate(levels, Request("s3:GetObject"))
        self.assertEqual((d.allowed, d.reason, d.level), (False, "implicit-deny", 1))

    def test_allow_list_scp_at_ou(self):
        ou_allow = {"Statement": [{"Effect": "Allow", "Action": ["ec2:*"], "Resource": "*"}]}
        levels = [[("FullAWSAccess", FULL_AWS_ACCESS)], [("ou-allow", ou_allow)]]
        self.assertTrue(evaluate(levels, Request("ec2:RunInstances")).allowed)
        self.assertFalse(evaluate(levels, Request("s3:GetObject")).allowed)

    def test_not_action(self):
        doc = deny(NotAction=["iam:*"])
        self.assertTrue(evaluate(at_root(doc), Request("iam:CreateRole")).allowed)
        self.assertFalse(evaluate(at_root(doc), Request("ec2:RunInstances")).allowed)

    def test_resource_scoping(self):
        doc = deny(Action="ec2:RunInstances", Resource="arn:aws:ec2:*:*:instance/*")
        self.assertFalse(evaluate(at_root(doc), Request("ec2:RunInstances", "arn:aws:ec2:us-east-1:1:instance/*")).allowed)
        self.assertTrue(evaluate(at_root(doc), Request("ec2:RunInstances", "arn:aws:ec2:us-east-1:1:volume/*")).allowed)

    def test_not_resource(self):
        doc = {"Statement": [{"Effect": "Deny", "Action": "s3:*", "NotResource": "arn:aws:s3:::ok/*"}]}
        self.assertTrue(evaluate(at_root(doc), Request("s3:GetObject", "arn:aws:s3:::ok/a")).allowed)
        self.assertFalse(evaluate(at_root(doc), Request("s3:GetObject", "arn:aws:s3:::other/a")).allowed)


class ConditionTests(unittest.TestCase):
    def check(self, condition, context, *, denied):
        doc = deny(Action="*", Condition=condition)
        d = evaluate(at_root(doc), Request("s3:GetObject", context=context))
        self.assertEqual(not d.allowed, denied, f"{condition} with {context}: {d}")

    def test_string_equals_and_missing_key(self):
        self.check({"StringEquals": {"k": "a"}}, {"k": "a"}, denied=True)
        self.check({"StringEquals": {"k": "a"}}, {"k": "b"}, denied=False)
        self.check({"StringEquals": {"k": "a"}}, {}, denied=False)

    def test_negated_operator_with_missing_key_holds(self):
        # The classic trap: Deny + StringNotEquals on a key the request does
        # not carry denies the request.
        self.check({"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}, {}, denied=True)

    def test_if_exists_with_missing_key_holds(self):
        self.check({"StringNotEqualsIfExists": {"k": "a"}}, {}, denied=True)
        self.check({"StringNotEqualsIfExists": {"k": "a"}}, {"k": "a"}, denied=False)

    def test_if_exists_on_positive_operator(self):
        self.check({"StringEqualsIfExists": {"k": "a"}}, {}, denied=True)

    def test_null(self):
        self.check({"Null": {"k": "true"}}, {}, denied=True)
        self.check({"Null": {"k": "true"}}, {"k": "x"}, denied=False)
        self.check({"Null": {"k": "false"}}, {"k": "x"}, denied=True)

    def test_values_are_ored_keys_are_anded(self):
        self.check({"StringEquals": {"a": ["1", "2"]}}, {"a": "2"}, denied=True)
        self.check({"StringEquals": {"a": "1", "b": "1"}}, {"a": "1", "b": "2"}, denied=False)

    def test_operators_are_anded(self):
        cond = {"StringEquals": {"a": "1"}, "Bool": {"b": "true"}}
        self.check(cond, {"a": "1", "b": "true"}, denied=True)
        self.check(cond, {"a": "1", "b": "false"}, denied=False)

    def test_numeric(self):
        self.check({"NumericLessThan": {"ec2:RoleDelivery": "2.0"}}, {"ec2:RoleDelivery": "1.0"}, denied=True)
        self.check({"NumericLessThan": {"ec2:RoleDelivery": "2.0"}}, {"ec2:RoleDelivery": "2.0"}, denied=False)
        self.check({"NumericGreaterThan": {"h": "2"}}, {"h": 3}, denied=True)

    def test_arn_like_and_not_like(self):
        self.check({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/LZ-*"}}, {"aws:PrincipalArn": "arn:aws:iam::1:role/LZ-X"}, denied=True)
        self.check({"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/LZ-*"}}, {"aws:PrincipalArn": "arn:aws:iam::1:role/LZ-X"}, denied=False)

    def test_condition_keys_are_case_insensitive(self):
        self.check({"StringEquals": {"AWS:RequestedRegion": "eu-west-1"}}, {"aws:requestedregion": "eu-west-1"}, denied=True)

    def test_for_any_and_all_values(self):
        self.check({"ForAnyValue:StringEquals": {"tags": ["x"]}}, {"tags": ["y", "x"]}, denied=True)
        self.check({"ForAllValues:StringEquals": {"tags": ["x", "y"]}}, {"tags": ["y", "x"]}, denied=True)
        self.check({"ForAllValues:StringEquals": {"tags": ["x"]}}, {"tags": ["y", "x"]}, denied=False)

    def test_unknown_operator_fails_loudly(self):
        with self.assertRaises(UnsupportedPolicyError):
            self.check({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {"aws:SourceIp": "10.1.1.1"}, denied=True)

    def test_for_all_values_on_missing_key_fails_loudly(self):
        with self.assertRaises(UnsupportedPolicyError):
            self.check({"ForAllValues:StringEquals": {"tags": ["x"]}}, {}, denied=True)


if __name__ == "__main__":
    unittest.main()
