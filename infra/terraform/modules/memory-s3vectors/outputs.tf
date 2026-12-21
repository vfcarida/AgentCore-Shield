output "memory_id" {
  description = "AgentCore Memory ID."
  value       = local.memory_id
}

output "memory_arn" {
  description = "AgentCore Memory ARN."
  value       = local.memory_arn
}

output "memory_provider" {
  description = "Provider that created the Memory: awscc (namespace keys) or aws."
  value       = local.use_awscc_memory ? "awscc" : "aws"
}

output "strategy_ids" {
  description = "Strategy IDs in creation order."
  value = local.use_awscc_memory ? compact([
    for m in awscc_bedrockagentcore_memory.this[0].memory_strategies : coalesce(
      try(m.episodic_memory_strategy.strategy_id, null), try(m.semantic_memory_strategy.strategy_id, null),
      try(m.summary_memory_strategy.strategy_id, null), try(m.user_preference_memory_strategy.strategy_id, null), "pending",
    )
    ]) : compact([
    module.strategy_0.strategy_id, module.strategy_1.strategy_id, module.strategy_2.strategy_id,
    module.strategy_3.strategy_id, module.strategy_4.strategy_id, module.strategy_5.strategy_id,
  ])
}

output "vector_bucket_arn" {
  description = "S3 Vectors bucket ARN."
  value       = aws_s3vectors_vector_bucket.this.vector_bucket_arn
}

output "vector_bucket_name" {
  description = "S3 Vectors bucket name."
  value       = aws_s3vectors_vector_bucket.this.vector_bucket_name
}

output "vector_index_arn" {
  description = "S3 Vectors index ARN."
  value       = aws_s3vectors_index.this.index_arn
}

output "force_destroy" {
  description = "Whether destroy empties the bucket of this module first."
  value       = aws_s3vectors_vector_bucket.this.force_destroy
}
