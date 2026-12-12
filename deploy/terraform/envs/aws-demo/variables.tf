variable "region" {
  description = "AWS region. Check current EC2, EBS and public IPv4 prices there before the first apply."
  type        = string
  default     = "us-east-2"
}

variable "project" {
  description = "Name prefix and value of the project tag on every resource (aws-verify-clean looks for it)."
  type        = string
  default     = "parallelf"
}

variable "instance_type" {
  type    = string
  default = "t4g.medium"
}

variable "budget_email" {
  description = "Where the budget alerts (USD 5 and 10, actual and forecast) go."
  type        = string
}

variable "git_url" {
  type    = string
  default = "https://github.com/commonvtake/ParallelF.git"
}

variable "git_ref" {
  description = "Branch or tag the node checks out for its deployment scripts and chart."
  type        = string
  default     = "main"
}

variable "image_tag" {
  description = "Tag of the GHCR images to run (a release, e.g. 0.7.0)."
  type        = string
  default     = "0.7.0"
}
