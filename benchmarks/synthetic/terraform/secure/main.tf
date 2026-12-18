resource "aws_s3_bucket" "private" {
  bucket = "synthetic-private-example"
  acl    = "private"
}

resource "aws_security_group" "restricted" {
  name = "synthetic-restricted"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
