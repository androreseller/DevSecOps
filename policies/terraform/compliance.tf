# Terraform Compliance Rules

## Naming Conventions
```hcl
# Use naming prefix for resource grouping
resource "aws_s3_bucket" "prod_data_bucket" {
  bucket = "prod-data-bucket-${var.environment}"
}
```

## Tagging Requirements
```hcl
resource "aws_s3_bucket" "tagged_bucket" {
  bucket = "tagged-bucket"

  tags = {
    Environment = "production"
    Team        = "platform"
    Owner       = "admin"
    Security    = "critical"
    CostCenter  = "12345"
  }
}
```

## Network Security
```hcl
# Enable VPC Flow Logs
resource "aws_flow_log" "vpc_flow_log" {
  vpc_id         = aws_vpc.main.id
  traffic_type   = "ALL"
  iam_role_arn   = aws_iam_role.flow_log.arn
  log_destination = aws_cloudwatch_log_group.flow_log.arn
}
```

## Monitoring & Alerting
```hcl
# Enable S3 access logging
resource "aws_s3_bucket_logging" "target_bucket_logging" {
  bucket        = aws_s3_bucket.target_bucket.id
  target_bucket = aws_s3_bucket.logging_bucket.id
  target_prefix = "target-bucket-logs/"
}
```
