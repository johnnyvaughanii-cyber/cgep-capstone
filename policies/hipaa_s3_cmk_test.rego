package compliance.hipaa.s3_cmk_test

import data.compliance.hipaa.s3_cmk
import rego.v1

bucket := {"address": "aws_s3_bucket.uploads", "type": "aws_s3_bucket", "expressions": {}}

encryption(algorithm, key) := {
	"address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"expressions": {
		"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]},
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": {"constant_value": algorithm},
			"kms_master_key_id": key,
		}]}],
	},
}

customer_key := {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_customer_key_passes if {
	count(s3_cmk.deny) == 0 with input as plan([bucket, encryption("aws:kms", customer_key)])
}

test_missing_encryption_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket])
}

test_sse_s3_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket, encryption("AES256", {})])
}

test_aws_managed_key_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket, encryption("aws:kms", {"constant_value": "alias/aws/s3"})])
}
