resource "aws_db_instance" "this" {
  identifier     = "main"
  engine         = "postgres"
  instance_class = "db.t4g.medium"
  kms_key_id     = "arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-0000-0000-000000000000"
}
