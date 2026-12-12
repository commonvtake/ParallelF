# The single demo node: Graviton EC2 with an encrypted gp3 root volume,
# IMDSv2 only, admin access through SSM Session Manager (no key pair, no
# SSH), and a security group whose only ingress is WireGuard (UDP 51820).
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "name" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "subnet_id" {
  type = string
}

variable "instance_type" {
  type    = string
  default = "t4g.medium" # 2 vCPU, 4 GiB, arm64
}

variable "volume_gb" {
  type    = number
  default = 30
}

variable "backup_bucket_arn" {
  type = string
}

variable "user_data" {
  type      = string
  sensitive = true
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id"
}

resource "aws_security_group" "node" {
  name_prefix = "${var.name}-node-"
  description = "ParallelF node: WireGuard in; out for images, SSM and backups"
  vpc_id      = var.vpc_id

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "wireguard" {
  security_group_id = aws_security_group.node.id
  description       = "WireGuard (the only way in)"
  ip_protocol       = "udp"
  from_port         = 51820
  to_port           = 51820
  # Exception: WireGuard must be reachable from anywhere; unauthenticated packets get no answer.
  #trivy:ignore:AVD-AWS-0107
  cidr_ipv4         = "0.0.0.0/0"
}

# Outbound HTTPS and HTTP. The VPC resolver and time service are reachable
# without rules.
resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.node.id
  description       = "HTTPS: container images, packages, SSM, S3"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  # Exception: the node pulls images and talks to SSM and S3 over HTTPS.
  #trivy:ignore:AVD-AWS-0104
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.node.id
  description       = "HTTP: Ubuntu package mirrors"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  # Exception: Ubuntu mirrors serve packages over HTTP (signed by apt).
  #trivy:ignore:AVD-AWS-0104
  cidr_ipv4         = "0.0.0.0/0"
}


data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "node" {
  name_prefix        = "${var.name}-node-"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.node.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Least privilege on the backup bucket: write and list, no delete.
data "aws_iam_policy_document" "backups" {
  statement {
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${var.backup_bucket_arn}/*"]
  }
  statement {
    actions   = ["s3:ListBucket"]
    resources = [var.backup_bucket_arn]
  }
}

resource "aws_iam_role_policy" "backups" {
  name   = "backups"
  role   = aws_iam_role.node.id
  policy = data.aws_iam_policy_document.backups.json
}

resource "aws_iam_instance_profile" "node" {
  name_prefix = "${var.name}-node-"
  role        = aws_iam_role.node.name
}

resource "aws_instance" "node" {
  ami                         = data.aws_ssm_parameter.ubuntu.value
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [aws_security_group.node.id]
  iam_instance_profile        = aws_iam_instance_profile.node.name
  # Exception: WireGuard clients connect to this address; nothing else listens.
  #trivy:ignore:AVD-AWS-0009
  associate_public_ip_address = true
  user_data_base64            = base64gzip(var.user_data)
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  monitoring = false # detailed monitoring is billed; CloudWatch basic metrics remain

  tags = { Name = "${var.name}-node" }

  lifecycle {
    ignore_changes = [ami] # a new Ubuntu image must not replace a running demo
  }
}

output "instance_id" {
  value = aws_instance.node.id
}

output "public_ip" {
  value = aws_instance.node.public_ip
}

output "security_group_id" {
  value = aws_security_group.node.id
}
