// Plans the module as an operator would, with a made-up provider: no network and
// no credentials.
mock_provider "google" {}

run "records" {
  command = plan

  assert {
    condition = toset(google_dns_record_set.apex_txt_verify.rrdatas) == toset([
      "\"google-site-verification=n2y7GA2FN8RxHA1aO7r_JueOsymAgBjhqWgwRn7G8cU\"",
      "\"google-site-verification=GJCamb-CNNIXly29XpQ9tti6Mt8JTRQMhlcqX8AID6M\"",
      "\"google-site-verification=twHVwROkrIMatWES4EG-eQuGtipiHP6hCDBLDiyrnf4\"",
      "\"v=spf1 include:_spf.google.com include:amazonses.com ~all\"",
    ])
    error_message = "The TXT record must hold the live values: three site verifications and the SPF value of our mail."
  }

  assert {
    condition = alltrue([
      for region in ["us-central1", "europe-west4", "us-east4", "us-west1"] : contains(local.gateway_regions, region)
    ])
    error_message = "gateway_regions must be the regions of tools/gcp-enclave-migs.txt."
  }

  assert {
    condition = toset(keys(google_dns_record_set.quill_api_cold_alias)) == setsubtract(
      ["asia-northeast1", "asia-southeast1", "australia-southeast1", "europe-west2", "northamerica-northeast1"],
      local.gateway_regions,
    )
    error_message = "A region with gateways belongs to the reconciler and must have no alias here."
  }

  assert {
    condition = alltrue([
      for region, record in google_dns_record_set.quill_api_cold_alias :
      record.name == "api-${region}.quillrouter.com." && record.type == "CNAME" && record.rrdatas == tolist(["api.quillrouter.com."])
    ])
    error_message = "A cold region's name must be a CNAME to api.quillrouter.com."
  }
}
