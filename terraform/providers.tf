###############################################################################
# providers.tf
#
# Provider + backend configuration for the Netflix-Inspired Secure Streaming
# & Traffic Defense platform.
#
# NOTE ON REMOTE STATE:
#   State for this platform contains sensitive material (Aurora endpoints, KMS
#   key ARNs, subnet topology). It MUST live in an encrypted, versioned S3
#   bucket with DynamoDB state locking before any shared/team use.
#
#   Bootstrap the backend once (chicken-and-egg: the bucket cannot be managed
#   by the state it stores), then uncomment the `backend "s3"` block below and
#   run `terraform init -migrate-state`.
#
#     aws s3api create-bucket \
#       --bucket netflix-stream-tfstate-<account-id> \
#       --region us-east-1
#     aws s3api put-bucket-versioning \
#       --bucket netflix-stream-tfstate-<account-id> \
#       --versioning-configuration Status=Enabled
#     aws s3api put-bucket-encryption \
#       --bucket netflix-stream-tfstate-<account-id> \
#       --server-side-encryption-configuration \
#       '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]}'
#     aws dynamodb create-table \
#       --table-name netflix-stream-tfstate-lock \
#       --attribute-definitions AttributeName=LockID,AttributeType=S \
#       --key-schema AttributeName=LockID,KeyType=HASH \
#       --billing-mode PAY_PER_REQUEST
###############################################################################

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  # backend "s3" {
  #   bucket         = "netflix-stream-tfstate-<account-id>"
  #   key            = "platform/streaming/terraform.tfstate"
  #   region         = "us-east-1"
  #   dynamodb_table = "netflix-stream-tfstate-lock"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.aws_region

  # Every resource in this platform is tagged for cost attribution, incident
  # triage (which team owns the blast radius) and automated compliance scans.
  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      Owner       = var.owner
      ManagedBy   = "terraform"
      DataClass   = "confidential"
      Compliance  = "soc2,gdpr"
    }
  }
}

# WAFv2 web ACLs attached to CloudFront must be created in us-east-1.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      Owner       = var.owner
      ManagedBy   = "terraform"
    }
  }
}
