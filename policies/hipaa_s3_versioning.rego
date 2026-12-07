# METADATA
# title: GAP-04 - S3 buckets have versioning enabled
# description: >-
#   Every aws_s3_bucket needs versioning enabled so overwritten or deleted PHI
#   can be recovered.
# custom:
#   framework: hipaa
#   controls:
#     - "164.308(a)(7)"
#   gap: GAP-04
#   severity: medium
#   remediation: >-
#     Add aws_s3_bucket_versioning for the bucket with
#     versioning_configuration { status = "Enabled" }.
package compliance.hipaa.s3_versioning

import rego.v1

deny contains msg if {
	some bucket in input.configuration.root_module.resources
	bucket.type == "aws_s3_bucket"
	not versioned(bucket.address)
	msg := sprintf("HIPAA 164.308(a)(7) [GAP-04]: %s doesn't have versioning enabled, so overwritten or deleted objects can't be recovered. Add aws_s3_bucket_versioning with status = \"Enabled\".", [bucket.address])
}

versioned(bucket) if {
	some config in input.configuration.root_module.resources
	config.type == "aws_s3_bucket_versioning"
	bucket in config.expressions.bucket.references
	some setting in config.expressions.versioning_configuration
	setting.status.constant_value == "Enabled"
}
