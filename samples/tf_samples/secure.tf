# Secure Terraform Configuration

resource "aws_security_group" "web_sg" {
  name        = "web-sg"
  description = "Secure security group"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # VPC only
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Environment = "production"
    Team        = "platform"
    Owner       = "admin"
  }
}

resource "aws_s3_bucket" "data_bucket" {
  bucket = "secure-data-bucket"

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

  tags = {
    Environment = "production"
  }
}

resource "aws_db_instance" "main_db" {
  identifier          = "main-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  storage_encrypted   = true
  publicly_accessible = false
  backup_retention_period = 7

  username = var.db_username
  password = var.db_password
}

resource "aws_cloudtrail" "audit" {
  name                          = "audit-trail"
  is_multi_region_trail         = true
  enable_log_file_validation    = true
}
