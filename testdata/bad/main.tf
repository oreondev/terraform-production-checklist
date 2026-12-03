provider "aws" {
  region = "eu-west-2"
}

variable "db_password" {
  default = "correct-horse-battery"
}

variable "environment" {}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

module "legacy" {
  source = "git::https://example.com/acme/legacy.git?ref=main"
}

module "db" {
  source = "./modules/db"
}

resource "aws_s3_bucket" "data" {
  bucket = var.environment == "prod" ? "acme-data" : "acme-data-dev"
}

resource "random_password" "db" {
  length = 24
}

output "db_password" {
  value = random_password.db.result
}
