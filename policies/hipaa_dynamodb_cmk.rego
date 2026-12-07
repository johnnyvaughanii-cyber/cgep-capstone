# METADATA
# title: GAP-02 - DynamoDB tables encrypted with a customer-managed KMS key
# description: >-
#   Every aws_dynamodb_table needs server-side encryption enabled with a key
#   defined in this configuration. Without kms_key_arn, DynamoDB uses an
#   AWS-owned or AWS-managed key.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-02
#   severity: high
#   remediation: >-
#     Add a server_side_encryption block with enabled = true and
#     kms_key_arn = aws_kms_key.<name>.arn.
package compliance.hipaa.dynamodb_cmk

import rego.v1

deny contains msg if {
	some table in input.configuration.root_module.resources
	table.type == "aws_dynamodb_table"
	not customer_key_encrypted(table)
	msg := sprintf("HIPAA 164.312(a)(2)(iv) [GAP-02]: %s isn't encrypted with a customer-managed KMS key. Add a server_side_encryption block with enabled = true and kms_key_arn set to an aws_kms_key.", [table.address])
}

customer_key_encrypted(table) if {
	some sse in table.expressions.server_side_encryption
	sse.enabled.constant_value == true
	some ref in sse.kms_key_arn.references
	startswith(ref, "aws_kms_key.")
}
