# Insecure Terraform Configuration - DO NOT USE IN PRODUCTION

resource "aws_security_group" "web_sg" {
  name        = "web-sg"
  description = "Insecure security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # SSH open to world!
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # RDP open to world!
  }
}

resource "aws_s3_bucket" "data_bucket" {
  bucket = "my-data-bucket"
  acl    = "public-read"  # Public bucket!
}

resource "aws_db_instance" "main_db" {
  identifier     = "main-db"
  engine         = "mysql"
  instance_class = "db.t3.micro"
  storage_encrypted = false  # No encryption!
  publicly_accessible = true  # Public DB!
  
  username = "admin"
  password = "password123"  # Hardcoded password!
}

resource "aws_iam_access_key" "root" {
  user = "root"  # Root access key!
}
