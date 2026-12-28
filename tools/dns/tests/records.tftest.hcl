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
    condition = (
      google_dns_record_set.apex_txt_verify.name == "trustedrouter.com."
      && google_dns_record_set.apex_txt_verify.type == "TXT"
      && google_dns_record_set.apex_txt_verify.managed_zone == "trustedrouter-com"
    )
    error_message = "The TXT values belong to the name trustedrouter.com itself."
  }

  // Subtracted here from the real inventory too, so that a list frozen or cut short
  // in main.tf fails.
  assert {
    condition = toset(keys(google_dns_record_set.quill_api_cold_alias)) == setsubtract(
      ["asia-northeast1", "asia-southeast1", "australia-southeast1", "europe-west2", "northamerica-northeast1"],
      [for line in split("\n", file("../gcp-enclave-migs.txt")) : split(":", line)[0]],
    )
    error_message = "Every region without gateways has an alias; one with gateways belongs to the reconciler."
  }

  assert {
    condition = alltrue([
      for region, record in google_dns_record_set.quill_api_cold_alias :
      record.name == "api-${region}.quillrouter.com." && record.type == "CNAME"
      && record.managed_zone == "quillrouter-com" && record.rrdatas == tolist(["api.quillrouter.com."])
    ])
    error_message = "A cold region's name must be a CNAME to api.quillrouter.com."
  }
}

run "a_promoted_region_loses_its_alias" {
  command = plan

  variables {
    gateway_inventory = "tests/promoted-inventory.txt"
  }

  assert {
    condition = toset(keys(google_dns_record_set.quill_api_cold_alias)) == toset([
      "asia-northeast1", "asia-southeast1", "australia-southeast1", "northamerica-northeast1",
    ])
    error_message = "europe-west2 has gateways in this inventory; the four others have none."
  }
}
