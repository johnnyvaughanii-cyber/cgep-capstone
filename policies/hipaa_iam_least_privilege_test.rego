package compliance.hipaa.iam_least_privilege_test

import data.compliance.hipaa.iam_least_privilege
import rego.v1

role_policy(statements) := {
	"address": "aws_iam_role_policy.lambda_inline",
	"type": "aws_iam_role_policy",
	"values": {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})},
}

plan(resources) := {"planned_values": {"root_module": {"resources": resources}}}

test_scoped_actions_pass if {
	statements := [
		{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "arn:aws:dynamodb:us-east-1:000000000000:table/example"},
		{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::example/uploads/*"},
	]
	count(iam_least_privilege.deny) == 0 with input as plan([role_policy(statements)])
}

test_service_wildcard_fails if {
	statements := [{"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:us-east-1:000000000000:table/example"}]
	count(iam_least_privilege.deny) == 1 with input as plan([role_policy(statements)])
}

test_full_wildcard_fails if {
	statements := [{"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "*"}]
	count(iam_least_privilege.deny) == 1 with input as plan([role_policy(statements)])
}

test_wildcard_in_deny_statement_passes if {
	statements := [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]
	count(iam_least_privilege.deny) == 0 with input as plan([role_policy(statements)])
}

test_unknown_policy_warns_without_denying if {
	unknown := {"address": "aws_iam_role_policy.lambda_inline", "type": "aws_iam_role_policy", "values": {}}
	count(iam_least_privilege.deny) == 0 with input as plan([unknown])
	count(iam_least_privilege.warn) == 1 with input as plan([unknown])
}
