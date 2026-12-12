terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }

  # Local state by default (a solo demo). For shared state, an S3 backend
  # with Terraform's native lock file needs no DynamoDB table:
  #
  # backend "s3" {
  #   bucket       = "<your state bucket>"
  #   key          = "parallelf/aws-demo.tfstate"
  #   region       = "us-east-2"
  #   use_lockfile = true
  #   encrypt      = true
  # }
}
