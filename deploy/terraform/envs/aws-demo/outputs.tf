output "instance_id" {
  value = module.node.instance_id
}

output "wireguard_endpoint" {
  description = "Use as the WireGuard endpoint (UDP 51820) in device configs."
  value       = "${module.node.public_ip}:51820"
}

output "ssm_session" {
  description = "Admin shell without SSH."
  value       = "aws ssm start-session --target ${module.node.instance_id} --region ${var.region}"
}

output "backup_bucket" {
  value = module.backups.bucket
}
