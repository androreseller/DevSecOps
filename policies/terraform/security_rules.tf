# Terraform Security Hardening Rules

## Security Rules

### RDS Encryption
```hcl
resource "aws_db_instance" "secure_db" {
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = true          # Required
  backup_retention_period = 7       # 7+ days
}
```

### S3 Bucket Security
```hcl
resource "aws_s3_bucket" "secure_bucket" {
  bucket = "secure-bucket"

  block_public_acls       = true
  block_public_policy     = true
  restrict_public_buckets = true

  versioning {
    enabled = true
  }

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "aws:kms"
      }
    }
  }
}
```

### Security Group Hardening
```hcl
resource "aws_security_group" "secure_sg" {
  name = "secure-sg"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # Restrict to VPC only
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

### EBS Encryption
```hcl
resource "aws_ebs_volume" "encrypted_vol" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}
```

### CloudTrail Multi-Region
```hcl
resource "aws_cloudtrail" "multi_region" {
  name                          = "multi-region-trail"
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail.arn
  cloud_watch_logs_log_group_arn = aws_cloudwatch_log_group.audit.arn
}
```
