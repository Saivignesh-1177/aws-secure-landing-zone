# AWS Config recorder and delivery channel for one account and region.
# The org conformance pack and aggregator in modules/security-tooling only
# have something to evaluate once every account records.

locals {
  assume = {
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  }
}

resource "aws_iam_role" "config" {
  name                 = "LZ-ConfigRecorder"
  assume_role_policy   = jsonencode(local.assume)
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "lz-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported = true
    # Global resources (IAM) are recorded once, in the home region only,
    # otherwise every region bills for the same IAM changes.
    include_global_resource_types = var.is_home_region
  }

  recording_mode {
    recording_frequency = var.recording_frequency
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "lz-delivery"
  s3_bucket_name = var.delivery_bucket_name
  s3_kms_key_arn = var.delivery_kms_key_arn

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}
