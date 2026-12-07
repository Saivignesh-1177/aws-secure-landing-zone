# Permission sets and who gets them where. Session length shrinks as power
# grows: admin is one hour, read-only is a working day.

locals {
  aws_managed = "arn:aws:iam::aws:policy"

  platform_engineer_inline = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # PowerUserAccess has no IAM. Platform engineers need roles for
        # EKS node groups, Lambda and the like, but only under /platform/.
        Sid    = "ManagePlatformRoles"
        Effect = "Allow"
        Action = [
          "iam:AddRoleToInstanceProfile",
          "iam:AttachRolePolicy",
          "iam:CreateInstanceProfile",
          "iam:CreateRole",
          "iam:DeleteInstanceProfile",
          "iam:DeleteRole",
          "iam:DeleteRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PassRole",
          "iam:PutRolePolicy",
          "iam:RemoveRoleFromInstanceProfile",
          "iam:TagRole",
          "iam:UpdateAssumeRolePolicy",
        ]
        Resource = [
          "arn:aws:iam::*:instance-profile/platform/*",
          "arn:aws:iam::*:role/platform/*",
        ]
      },
      {
        Sid      = "ServiceLinkedRoles"
        Effect   = "Allow"
        Action   = "iam:CreateServiceLinkedRole"
        Resource = "arn:aws:iam::*:role/aws-service-role/*"
      },
      {
        Sid      = "NoAdminPolicyOnPlatformRoles"
        Effect   = "Deny"
        Action   = ["iam:AttachRolePolicy"]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "iam:PolicyARN" = [
              "${local.aws_managed}/AdministratorAccess",
              "${local.aws_managed}/IAMFullAccess",
            ]
          }
        }
      },
    ]
  })

  incident_responder_inline = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "HopToIncidentResponseRoles"
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = "arn:aws:iam::*:role/LZ-IncidentResponse"
    }]
  })

  permission_sets = {
    BreakGlassAdmin = {
      description         = "Full admin for incidents when normal roles are not enough. One hour, then re-authenticate."
      session_duration    = "PT1H"
      managed_policy_arns = ["${local.aws_managed}/AdministratorAccess"]
    }
    SecurityAudit = {
      description         = "Read configuration and security findings. Cannot read object data or secrets."
      session_duration    = "PT8H"
      managed_policy_arns = ["${local.aws_managed}/SecurityAudit", "${local.aws_managed}/job-function/ViewOnlyAccess"]
    }
    IncidentResponder = {
      description         = "SecurityAudit in the Security account plus the hop into LZ-IncidentResponse in member accounts."
      session_duration    = "PT4H"
      managed_policy_arns = ["${local.aws_managed}/SecurityAudit"]
      inline_policy       = local.incident_responder_inline
    }
    PlatformEngineer = {
      description         = "Build and run shared infrastructure. IAM limited to the /platform/ path."
      session_duration    = "PT4H"
      managed_policy_arns = ["${local.aws_managed}/PowerUserAccess"]
      inline_policy       = local.platform_engineer_inline
    }
    Developer = {
      description          = "Build and run workloads, capped by LZ-DeveloperBoundary."
      session_duration     = "PT8H"
      managed_policy_arns  = ["${local.aws_managed}/PowerUserAccess"]
      boundary_policy_name = "LZ-DeveloperBoundary"
    }
  }

  group = var.identity_center_groups

  # Keys are built from names (core account role, workload map key), never
  # from account IDs, because vended IDs are unknown until apply.
  core_assignments = merge([
    for name, id in var.core_account_ids : {
      "BreakGlassAdmin|${name}" = { permission_set = "BreakGlassAdmin", principal_type = "GROUP", principal_id = local.group.break_glass_admins, account_id = id }
      "SecurityAudit|${name}"   = { permission_set = "SecurityAudit", principal_type = "GROUP", principal_id = local.group.security_auditors, account_id = id }
    }
  ]...)

  active_workloads = { for k, a in var.workload_accounts : k => a if a.ou != "Suspended" }

  workload_assignments = merge([
    for name, a in local.active_workloads : merge(
      {
        "BreakGlassAdmin|${name}"  = { permission_set = "BreakGlassAdmin", principal_type = "GROUP", principal_id = local.group.break_glass_admins, account_id = module.workload_accounts[name].account_id }
        "SecurityAudit|${name}"    = { permission_set = "SecurityAudit", principal_type = "GROUP", principal_id = local.group.security_auditors, account_id = module.workload_accounts[name].account_id }
        "PlatformEngineer|${name}" = { permission_set = "PlatformEngineer", principal_type = "GROUP", principal_id = local.group.platform_engineers, account_id = module.workload_accounts[name].account_id }
      },
      # Developers get write access outside prod only. In prod they deploy
      # through the pipeline, not the console.
      a.ou == "Workloads/Prod" ? {} : {
        "Developer|${name}" = { permission_set = "Developer", principal_type = "GROUP", principal_id = local.group.developers, account_id = module.workload_accounts[name].account_id }
      },
    )
  ]...)

  assignments = merge(
    local.core_assignments,
    local.workload_assignments,
    {
      "IncidentResponder|security" = { permission_set = "IncidentResponder", principal_type = "GROUP", principal_id = local.group.incident_responders, account_id = var.core_account_ids.security }
      "PlatformEngineer|network"   = { permission_set = "PlatformEngineer", principal_type = "GROUP", principal_id = local.group.platform_engineers, account_id = var.core_account_ids.network }
    },
  )
}
