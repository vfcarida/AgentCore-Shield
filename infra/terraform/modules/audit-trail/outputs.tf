output "bucket_name" {
  value = aws_s3_bucket.audit.id
}

output "bucket_arn" {
  value = aws_s3_bucket.audit.arn
}

output "trail_arn" {
  value = aws_cloudtrail.audit.arn
}

output "trail_name" {
  value = aws_cloudtrail.audit.name
}

output "kms_key_arn" {
  value = aws_kms_key.audit.arn
}
