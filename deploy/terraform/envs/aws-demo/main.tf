# ParallelF cloud-demo: one Graviton node running k3s and the Helm chart,
# reachable only through WireGuard. Bring it up for a demo and tear it down
# after: make aws-up / make aws-down (which runs aws-verify-clean).
provider "aws" {
  region = var.region
  default_tags {
    tags = {
      project     = var.project
      environment = "aws-demo"
      managed-by  = "terraform"
    }
  }
}

module "network" {
  source = "../../modules/network"
  name   = var.project
}

module "backups" {
  source = "../../modules/backup-bucket"
  name   = var.project
}

module "budget" {
  source       = "../../modules/budget"
  name         = var.project
  email        = var.budget_email
  limit_usd    = 10
  alert_at_usd = [5, 10]
  project_tag  = var.project
}

module "node" {
  source            = "../../modules/node"
  name              = var.project
  vpc_id            = module.network.vpc_id
  subnet_id         = module.network.subnet_id
  instance_type     = var.instance_type
  backup_bucket_arn = module.backups.arn
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    git_url       = var.git_url
    git_ref       = var.git_ref
    image_tag     = var.image_tag
    backup_bucket = module.backups.bucket
  })
}
