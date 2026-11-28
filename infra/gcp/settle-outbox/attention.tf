// Alert on storage finalizations, not container output. No object body is
// published, and the topic has no consumer or retained-message configuration.
data "google_storage_project_service_account" "outbox_notifications" {
  project = var.project_id
}

resource "google_pubsub_topic" "outbox_attention" {
  name = "settle-outbox-attention"
}

resource "google_pubsub_topic_iam_member" "outbox_attention_publisher" {
  topic  = google_pubsub_topic.outbox_attention.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${data.google_storage_project_service_account.outbox_notifications.email_address}"
}

resource "google_storage_notification" "outbox_attention" {
  for_each           = toset(["dead", "quarantine", "attention"])
  bucket             = google_storage_bucket.settle_outbox.name
  topic              = google_pubsub_topic.outbox_attention.id
  payload_format     = "NONE"
  event_types        = ["OBJECT_FINALIZE"]
  object_name_prefix = "trustedrouter-settle-outbox/v1/${each.value}/"
  depends_on         = [google_pubsub_topic_iam_member.outbox_attention_publisher]
}

resource "google_monitoring_alert_policy" "outbox_attention_without_stdout" {
  display_name          = "Settle outbox: storage attention event"
  combiner              = "OR"
  notification_channels = var.alert_notification_channels

  conditions {
    display_name = "Dead, quarantined, or sender refused"
    condition_threshold {
      filter          = "resource.type=\"pubsub_topic\" AND resource.labels.topic_id=\"${google_pubsub_topic.outbox_attention.name}\" AND metric.type=\"pubsub.googleapis.com/topic/send_request_count\" AND metric.labels.response_class=\"success\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }

  lifecycle {
    precondition {
      condition     = length(var.alert_notification_channels) > 0
      error_message = "Reuse the existing enabled settle-outbox pager channels before turning off stdout."
    }
  }
}
