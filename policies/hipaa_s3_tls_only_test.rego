package compliance.hipaa.s3_tls_only_test

import data.compliance.hipaa.s3_tls_only
import rego.v1

bucket := {"address": "aws_s3_bucket.uploads", "type": "aws_s3_bucket", "expressions": {}}

policy_config := {
	"address": "aws_s3_bucket_policy.uploads",
	"type": "aws_s3_bucket_policy",
	"expressions": {"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]}},
}

tls_statement := {
	"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
	"Resource": ["arn:aws:s3:::example", "arn:aws:s3:::example/*"],
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}

other_statement := {"Sid": "DenyBucketDeletion", "Effect": "Deny", "Principal": "*", "Action": "s3:DeleteBucket", "Resource": "arn:aws:s3:::example"}

planned(statements) := [{"address": "aws_s3_bucket_policy.uploads", "values": {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})}}]

plan(resources, planned_resources) := {
	"configuration": {"root_module": {"resources": resources}},
	"planned_values": {"root_module": {"resources": planned_resources}},
}

test_tls_only_policy_passes if {
	count(s3_tls_only.deny) == 0 with input as plan([bucket, policy_config], planned([other_statement, tls_statement]))
}

test_missing_policy_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket], [])
}

test_policy_without_tls_statement_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket, policy_config], planned([other_statement]))
}

test_unknown_policy_warns_without_denying if {
	count(s3_tls_only.deny) == 0 with input as plan([bucket, policy_config], [])
	count(s3_tls_only.warn) == 1 with input as plan([bucket, policy_config], [])
}
