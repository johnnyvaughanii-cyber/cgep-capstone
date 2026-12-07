package compliance.hipaa.dynamodb_cmk_test

import data.compliance.hipaa.dynamodb_cmk
import rego.v1

table(expressions) := {"address": "aws_dynamodb_table.intake", "type": "aws_dynamodb_table", "expressions": expressions}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_customer_key_passes if {
	sse := {"server_side_encryption": [{
		"enabled": {"constant_value": true},
		"kms_key_arn": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
	}]}
	count(dynamodb_cmk.deny) == 0 with input as plan([table(sse)])
}

test_no_encryption_block_fails if {
	count(dynamodb_cmk.deny) == 1 with input as plan([table({})])
}

test_aws_managed_key_fails if {
	sse := {"server_side_encryption": [{"enabled": {"constant_value": true}}]}
	count(dynamodb_cmk.deny) == 1 with input as plan([table(sse)])
}
