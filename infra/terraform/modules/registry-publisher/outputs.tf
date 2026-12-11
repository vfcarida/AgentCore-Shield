output "function_arn" {
  value = module.function.arn
}

output "bucket_name" {
  value = aws_s3_bucket.manifests.id
}

output "bucket_arn" {
  value = aws_s3_bucket.manifests.arn
}
