resource "aws_s3_bucket" "public" {
  bucket = "synthetic-public-example"
  acl    = "public-read"
}

resource "aws_security_group" "open" {
  name = "synthetic-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
