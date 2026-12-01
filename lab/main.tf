terraform {
  required_version = ">= 1.5"
  required_providers {
    aws   = { source = "hashicorp/aws", version = "~> 6.0" }
    null  = { source = "hashicorp/null", version = "~> 3.2" }
    time  = { source = "hashicorp/time", version = "~> 0.12" }
    local = { source = "hashicorp/local", version = "~> 2.5" }
  }
}

variable "region" {
  type    = string
  default = "us-east-2"
}

variable "tenant_accounts" {
  description = "Tenant label -> AWS account ID (member accounts of the organization)."
  type        = object({ A = string, B = string, C = string })

  validation {
    condition     = alltrue([for id in values(var.tenant_accounts) : can(regex("^[0-9]{12}$", id))])
    error_message = "Each tenant account ID must be exactly 12 digits."
  }
  validation {
    condition     = !contains(values(var.tenant_accounts), "123456789012")
    error_message = "lab/terraform.tfvars still contains the placeholder account ID 123456789012. Replace it with your real member account IDs."
  }
  validation {
    condition     = length(distinct(values(var.tenant_accounts))) == 3
    error_message = "Tenants A, B and C must be three different AWS accounts."
  }
}

variable "python" {
  description = "Python interpreter with the pathfinder package's requirements installed."
  type        = string
  default     = "python3"
}

variable "run_pipeline" {
  description = "Run export -> probe -> evaluate after the lab is deployed."
  type        = bool
  default     = true
}

variable "run_id" {
  description = "Change this value to force the pipeline to re-run without changing the lab."
  type        = string
  default     = "1"
}

# Providers: the management account uses credentials from the environment, and each
# tenant gets its own alias.
provider "aws" {
  region = var.region
}

provider "aws" {
  alias  = "a"
  region = var.region
  assume_role { role_arn = "arn:aws:iam::${var.tenant_accounts.A}:role/OrganizationAccountAccessRole" }
}

provider "aws" {
  alias  = "b"
  region = var.region
  assume_role { role_arn = "arn:aws:iam::${var.tenant_accounts.B}:role/OrganizationAccountAccessRole" }
}

provider "aws" {
  alias  = "c"
  region = var.region
  assume_role { role_arn = "arn:aws:iam::${var.tenant_accounts.C}:role/OrganizationAccountAccessRole" }
}

# The scenario catalogue
data "aws_organizations_organization" "this" {}

locals {
  org_id = data.aws_organizations_organization.this.id
  lab = jsondecode(templatefile("${path.module}/scenarios.json.tftpl", {
    A = var.tenant_accounts.A, B = var.tenant_accounts.B, C = var.tenant_accounts.C, ORG = local.org_id
  }))

  # Everything is JSON-encoded so all map values share one type.
  roles = { for r in local.lab.roles : r.name => {
    tenant      = r.tenant
    entry       = r.entry
    scenario    = r.scenario
    trust_json  = jsonencode(r.trust)
    assume_json = jsonencode(r.assume)
    # This has to match build_environment in pathfinder/labspec.py.
    tags_json = jsonencode(merge(r.tags, {
      "pathfinder:lab"      = "true"
      "pathfinder:entry"    = tostring(r.entry)
      "pathfinder:scenario" = r.scenario
    }))
  } }

  entries   = { for k, v in local.roles : k => v if v.entry }
  scenarios = { for k, v in local.roles : k => v if !v.entry }
}

# Entry roles first: some trust policies name them explicitly as principals, and IAM
# rejects a trust policy whose principal ARN does not exist yet.
module "entry_a" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.a }
  for_each    = { for k, v in local.entries : k => v if v.tenant == "A" }
  name        = each.key
  account_id  = var.tenant_accounts.A
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

module "entry_b" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.b }
  for_each    = { for k, v in local.entries : k => v if v.tenant == "B" }
  name        = each.key
  account_id  = var.tenant_accounts.B
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

module "entry_c" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.c }
  for_each    = { for k, v in local.entries : k => v if v.tenant == "C" }
  name        = each.key
  account_id  = var.tenant_accounts.C
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

module "roles_a" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.a }
  depends_on  = [module.entry_a, module.entry_b, module.entry_c]
  for_each    = { for k, v in local.scenarios : k => v if v.tenant == "A" }
  name        = each.key
  account_id  = var.tenant_accounts.A
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

module "roles_b" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.b }
  depends_on  = [module.entry_a, module.entry_b, module.entry_c]
  for_each    = { for k, v in local.scenarios : k => v if v.tenant == "B" }
  name        = each.key
  account_id  = var.tenant_accounts.B
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

module "roles_c" {
  source      = "./modules/lab_role"
  providers   = { aws = aws.c }
  depends_on  = [module.entry_a, module.entry_b, module.entry_c]
  for_each    = { for k, v in local.scenarios : k => v if v.tenant == "C" }
  name        = each.key
  account_id  = var.tenant_accounts.C
  trust_json  = each.value.trust_json
  assume_json = each.value.assume_json
  tags_json   = each.value.tags_json
  scenario    = each.value.scenario
}

# Pipeline: export the IAM state, probe AWS for ground truth, then evaluate.
resource "local_file" "lab_config" {
  filename = "${path.module}/../output/lab_config.json"
  content = jsonencode({
    region      = var.region
    org_id      = local.org_id
    role_prefix = "pf-"
    tenants = {
      (var.tenant_accounts.A) = "A"
      (var.tenant_accounts.B) = "B"
      (var.tenant_accounts.C) = "C"
    }
  })
}

# IAM is eventually consistent; give new roles and policies time to propagate.
resource "time_sleep" "iam_propagation" {
  depends_on      = [module.roles_a, module.roles_b, module.roles_c]
  create_duration = "45s"
  triggers        = { lab = sha1(jsonencode(local.roles)) }
}

resource "null_resource" "pipeline" {
  count      = var.run_pipeline ? 1 : 0
  depends_on = [time_sleep.iam_propagation, local_file.lab_config]
  triggers   = { lab = sha1(jsonencode(local.roles)), run = var.run_id }

  provisioner "local-exec" {
    working_dir = "${path.module}/.."
    command     = "${var.python} -m pathfinder run --config output/lab_config.json --exports exports --out output --region ${var.region}"
  }
}

output "org_id" { value = local.org_id }
output "role_count" { value = length(local.roles) }
output "buckets" {
  value = compact(concat(
    [for m in module.roles_a : m.bucket], [for m in module.roles_b : m.bucket], [for m in module.roles_c : m.bucket]
  ))
}
