mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::444444444444:role/LZ-ConfigRecorder" }
  }
}

variables {
  account_id           = "444444444444"
  delivery_bucket_name = "lz-org-logs-222222222222-us-east-1"
  delivery_kms_key_arn = "arn:aws:kms:us-east-1:222222222222:key/00000000-0000-0000-0000-000000000000"
}

run "recorder_records_everything_and_is_on" {
  command = apply

  assert {
    condition     = one(aws_config_configuration_recorder.this.recording_group).all_supported
    error_message = "Recorder must record all supported resource types."
  }

  assert {
    condition     = aws_config_configuration_recorder_status.this.is_enabled
    error_message = "Recorder must be started."
  }

  assert {
    condition     = aws_config_delivery_channel.this.s3_kms_key_arn == var.delivery_kms_key_arn
    error_message = "Delivery must be encrypted with the Log Archive CMK."
  }
}
