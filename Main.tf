terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.9"
    }
  }
  required_version = ">= 1.0"
}

provider "google" {
  region = var.region
}

data "google_client_config" "current" {}

variable "region" {
  description = "GCP Region"
  type        = string
  default     = "us-central1"
}

variable "notification_emails" {
  description = "Email addresses for alerts"
  type        = list(string)
  validation {
    condition     = length(var.notification_emails) > 0
    error_message = "At least one email address is required."
  }
}

variable "alert_duration" {
  description = "Alert duration"
  type        = string
  default     = "300s"
}

variable "enable_scc_alerts" {
  description = "Enable Security Command Center alerts (set to false if SCC is not configured)"
  type        = bool
  default     = false
}

locals {
  project_id = data.google_client_config.current.project
  timestamp  = formatdate("YYYYMMDD-HHmm", timestamp())
}

# Enable APIs
resource "google_project_service" "required_apis" {
  for_each = toset([
    "monitoring.googleapis.com",
    "logging.googleapis.com",
    "securitycenter.googleapis.com",
    "cloudbilling.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudsupport.googleapis.com"
  ])

  service            = each.value
  disable_on_destroy = false
}

# Notification Channels
resource "google_monitoring_notification_channel" "email" {
  count        = length(var.notification_emails)
  display_name = "Security Alert Email ${count.index + 1}"
  type         = "email"

  labels = {
    email_address = var.notification_emails[count.index]
  }

  depends_on = [google_project_service.required_apis]
}

# CC-4: IAM Changes
resource "google_logging_metric" "iam_changes" {
  name   = "iam_security_alerts_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="iam.googleapis.com"
    AND (
      protoPayload.methodName="google.iam.admin.v1.CreateServiceAccount"
      OR protoPayload.methodName="SetIamPolicy"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_iam_metric" {
  depends_on      = [google_logging_metric.iam_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "iam_changes" {
  display_name = "Security: CC-4 IAM Changes Detected"
  combiner     = "OR"

  conditions {
    display_name = "IAM Changes"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.iam_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_iam_metric]
}

# CC-5: Audit Log Changes
resource "google_logging_metric" "audit_changes" {
  name   = "audit_security_alerts_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="logging.googleapis.com"
    AND (
      protoPayload.methodName="google.logging.v2.ConfigServiceV2.UpdateSink"
      OR protoPayload.methodName="google.logging.v2.ConfigServiceV2.DeleteSink"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_audit_metric" {
  depends_on      = [google_logging_metric.audit_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "audit_changes" {
  display_name = "Security: CC-5 Audit Log Changes"
  combiner     = "OR"

  conditions {
    display_name = "Audit Changes"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.audit_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_audit_metric]
}

# CC-6: SCC Critical Findings (conditional)
resource "google_monitoring_alert_policy" "scc_critical_findings" {
  count        = var.enable_scc_alerts ? 1 : 0
  display_name = "Security: CC-6 Critical SCC Findings"
  combiner     = "OR"
  enabled      = false

  conditions {
    display_name = "Critical Security Findings"
    condition_threshold {
      filter = <<-EOT
        resource.type="global"
        AND metric.type="securitycenter.googleapis.com/finding/count"
        AND metric.labels.severity="CRITICAL"
        AND metric.labels.state="ACTIVE"
      EOT

      duration              = var.alert_duration
      comparison            = "COMPARISON_GT"
      threshold_value       = 0

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_MEAN"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [google_project_service.required_apis]
}

# CC-6 Placeholder via Uptime Check when SCC is disabled
resource "google_monitoring_uptime_check_config" "scc_placeholder" {
  count        = var.enable_scc_alerts ? 0 : 1
  display_name = "CC-6 SCC Placeholder Uptime Check (Configure when SCC is ready)"
  timeout      = "10s"
  period       = "60s"

  monitored_resource {
    type = "uptime_url"
    labels = {
      host       = "example.com"
      project_id = local.project_id
    }
  }

  http_check {
    path         = "/"
    port         = 80
    use_ssl      = false
    validate_ssl = false
  }

  depends_on = [google_project_service.required_apis]
}

resource "google_monitoring_alert_policy" "scc_placeholder" {
  count        = var.enable_scc_alerts ? 0 : 1
  display_name = "Security: CC-6 SCC Placeholder (Uptime Check)"
  combiner     = "OR"
  enabled      = false

  conditions {
    display_name = "Uptime Check Failed"
    condition_absent {
      filter   = "metric.type=\"monitoring.googleapis.com/uptime_check/check_passed\" AND resource.type=\"uptime_url\" AND resource.labels.host=\"example.com\""
      duration = "300s"
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [google_monitoring_uptime_check_config.scc_placeholder]
}

# CC-7: Critical Service Disabling
resource "google_logging_metric" "service_disable" {
  name   = "service_disable_alerts_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="serviceusage.googleapis.com"
    AND protoPayload.methodName="google.api.serviceusage.v1.ServiceUsage.DisableService"
    AND (
      protoPayload.request.name=~".*logging.googleapis.com"
      OR protoPayload.request.name=~".*monitoring.googleapis.com"
      OR protoPayload.request.name=~".*securitycenter.googleapis.com"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_service_metric" {
  depends_on      = [google_logging_metric.service_disable]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "service_disable" {
  display_name = "Security: CC-7 Critical Service Disabling"
  combiner     = "OR"

  conditions {
    display_name = "Critical Services Disabled"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.service_disable.name}\""
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_service_metric]
}

# CC-8: Service Account Changes
resource "google_logging_metric" "sa_changes" {
  name   = "service_account_alerts_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="iam.googleapis.com"
    AND (
      protoPayload.methodName="google.iam.admin.v1.CreateServiceAccount"
      OR protoPayload.methodName="google.iam.admin.v1.DeleteServiceAccount"
      OR protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_sa_metric" {
  depends_on      = [google_logging_metric.sa_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "sa_changes" {
  display_name = "Security: CC-8 Service Account Changes"
  combiner     = "OR"

  conditions {
    display_name = "Service Account Changes"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.sa_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_sa_metric]
}

# CC-9: Resource Creation
resource "google_logging_metric" "resource_creation" {
  name   = "resource_creation_alerts_${local.timestamp}"
  filter = <<-EOT
    (
      protoPayload.serviceName="compute.googleapis.com"
      AND protoPayload.methodName=~".*instances.insert"
    )
    OR (
      protoPayload.serviceName="container.googleapis.com"
      AND protoPayload.methodName=~".*CreateCluster"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_resource_metric" {
  depends_on      = [google_logging_metric.resource_creation]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "resource_creation" {
  display_name = "Security: CC-9 Unauthorized Resource Creation"
  combiner     = "OR"

  conditions {
    display_name = "Resource Creation"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.resource_creation.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_resource_metric]
}

# CC-10: Billing Account Changes
resource "google_logging_metric" "billing_changes" {
  name   = "billing_account_changes_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="cloudbilling.googleapis.com"
    AND (
      protoPayload.methodName="google.cloud.billing.v1.CloudBilling.UpdateBillingAccount"
      OR protoPayload.methodName="google.cloud.billing.v1.CloudBilling.CreateBillingAccount"
      OR (
        protoPayload.methodName="SetIamPolicy"
        AND protoPayload.resourceName=~"billingAccounts/.*"
      )
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_billing_metric" {
  depends_on      = [google_logging_metric.billing_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "billing_changes_alert" {
  display_name = "Security: CC-10 Unexpected Billing Account Changes"
  combiner     = "OR"

  conditions {
    display_name = "Billing Account Change"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.billing_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_billing_metric]
}

# CC-11: Organization Policy Changes
resource "google_logging_metric" "org_policy_changes" {
  name   = "org_policy_changes_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="cloudresourcemanager.googleapis.com"
    AND (
      protoPayload.methodName="google.cloud.orgpolicy.v1.OrgPolicyService.SetOrgPolicy"
      OR protoPayload.methodName="google.cloud.orgpolicy.v1.OrgPolicyService.ClearOrgPolicy"
      OR protoPayload.methodName="SetIamPolicy"
    )
    AND protoPayload.resourceName=~".*organizations/.*"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_org_policy_metric" {
  depends_on      = [google_logging_metric.org_policy_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "org_policy_changes_alert" {
  display_name = "Security: CC-11 Unexpected Organization Policy Changes"
  combiner     = "OR"

  conditions {
    display_name = "Organization Policy Change"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.org_policy_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_org_policy_metric]
}

# CC-12: Project Ownership Changes
resource "google_logging_metric" "project_ownership_changes" {
  name   = "project_ownership_changes_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="cloudresourcemanager.googleapis.com"
    AND protoPayload.methodName="SetIamPolicy"
    AND protoPayload.resourceName=~"projects/.*"
    AND (
      protoPayload.request.policy.bindings.role="roles/owner"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_project_ownership_metric" {
  depends_on      = [google_logging_metric.project_ownership_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "project_ownership_changes_alert" {
  display_name = "Security: CC-12 Unexpected Project Ownership Changes"
  combiner     = "OR"

  conditions {
    display_name = "Project Ownership Change"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.project_ownership_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_project_ownership_metric]
}

# CC-13: Support Contact Changes
resource "google_logging_metric" "support_contact_changes" {
  name   = "support_contact_changes_${local.timestamp}"
  filter = <<-EOT
    protoPayload.serviceName="cloudsupport.googleapis.com"
    AND (
      protoPayload.methodName=~".*UpdateContact.*"
      OR protoPayload.methodName=~".*CreateContact.*"
      OR protoPayload.methodName=~".*DeleteContact.*"
      OR protoPayload.methodName=~".*UpdateSupportAccount.*"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.required_apis]
}

resource "time_sleep" "wait_for_support_contact_metric" {
  depends_on      = [google_logging_metric.support_contact_changes]
  create_duration = "180s"
}

resource "google_monitoring_alert_policy" "support_contact_changes_alert" {
  display_name = "Security: CC-13 Unexpected Support Contact Changes"
  combiner     = "OR"

  conditions {
    display_name = "Support Contact Change"
    condition_threshold {
      filter          = "resource.type=\"global\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.support_contact_changes.name}\""
      duration        = var.alert_duration
      comparison      = "COMPARISON_GT"
      threshold_value = 0

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  depends_on            = [time_sleep.wait_for_support_contact_metric]
}

# FIXED Outputs - Correct resource instance referencing
output "deployment_info" {
  value = {
    project_id       = local.project_id
    timestamp        = local.timestamp
    total_policies   = 10
    scc_enabled      = var.enable_scc_alerts
    alert_policies = {
      "CC-4_iam_changes"          = google_monitoring_alert_policy.iam_changes.id
      "CC-5_audit_changes"        = google_monitoring_alert_policy.audit_changes.id
      "CC-6_scc_findings"         = (
                                      var.enable_scc_alerts
                                        ? try(google_monitoring_alert_policy.scc_critical_findings[0].id, "Not created")
                                        : try(google_monitoring_alert_policy.scc_placeholder[0].id, "Not created")
                                    )
      "CC-7_service_disable"      = google_monitoring_alert_policy.service_disable.id
      "CC-8_sa_changes"           = google_monitoring_alert_policy.sa_changes.id
      "CC-9_resource_creation"    = google_monitoring_alert_policy.resource_creation.id
      "CC-10_billing_changes"     = google_monitoring_alert_policy.billing_changes_alert.id
      "CC-11_org_policy_changes"  = google_monitoring_alert_policy.org_policy_changes_alert.id
      "CC-12_project_ownership"   = google_monitoring_alert_policy.project_ownership_changes_alert.id
      "CC-13_support_contacts"    = google_monitoring_alert_policy.support_contact_changes_alert.id
    }
    notification_channels = [for nc in google_monitoring_notification_channel.email : nc.id]
  }
}