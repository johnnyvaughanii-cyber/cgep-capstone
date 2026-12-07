# METADATA
# title: GAP-01 - S3 buckets encrypted with a customer-managed KMS key
# description: >-
#   Every aws_s3_bucket needs an encryption configuration that uses aws:kms with a
#   key defined in this configuration (aws_kms_key). SSE-S3 and the AWS-managed
#   aws/s3 key leave key custody with AWS.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-01
#   severity: high
#   remediation: >-
#     Add aws_s3_bucket_server_side_encryption_configuration for the bucket with
#     sse_algorithm = "aws:kms" and kms_master_key_id = aws_kms_key.<name>.arn.
package compliance.hipaa.s3_cmk

import rego.v1

deny contains msg if {
	some bucket in input.configuration.root_module.resources
	bucket.type == "aws_s3_bucket"
	not customer_key_encrypted(bucket.address)
	msg := sprintf("HIPAA 164.312(a)(2)(iv) [GAP-01]: %s isn't encrypted with a customer-managed KMS key. Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm \"aws:kms\" and kms_master_key_id set to an aws_kms_key.", [bucket.address])
}

customer_key_encrypted(bucket) if {
	some config in input.configuration.root_module.resources
	config.type == "aws_s3_bucket_server_side_encryption_configuration"
	bucket in config.expressions.bucket.references
	some rule in config.expressions.rule
	some setting in rule.apply_server_side_encryption_by_default
	setting.sse_algorithm.constant_value == "aws:kms"
	some ref in setting.kms_master_key_id.references
	startswith(ref, "aws_kms_key.")
}
