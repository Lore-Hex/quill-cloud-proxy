// Cloud DNS records of trustedrouter.com and quillrouter.com that change
// rarely. Both domains are delegated to Google Cloud DNS alone.
//
// An operator applies this module by hand; no pipeline does. README.md says
// how, and which records belong elsewhere.
//
// NOT here: the API's own records. tools/reconcile-enclave-dns.py writes them
// every few minutes from the gateways that are healthy. A fixed address in this
// file would undo that and could send API traffic to an address we no longer
// hold.

terraform {
  required_version = ">= 1.7" // `removed` blocks
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.gcp_project
}

variable "gcp_project" {
  type        = string
  default     = "quill-cloud-proxy"
  description = "GCP project hosting the Cloud DNS managed zones."
}

variable "gateway_inventory" {
  type        = string
  default     = "../gcp-enclave-migs.txt"
  description = "The regions with gateways, one per line. Only the tests change it."
}

locals {
  // ─── trustedrouter.com ─────────────────────────────────────────────
  apex_ip           = "35.241.14.18"        // TR Cloud Run global LB
  trust_page_origin = "lore-hex.github.io." // GitHub Pages
  cloud_dns_zone    = "trustedrouter-com"

  // A name has one TXT record that holds all of its values, so a value that is
  // missing here is deleted by the next apply. Without the SPF value, mail we
  // send from trustedrouter.com can be rejected.
  apex_txt = [
    "google-site-verification=n2y7GA2FN8RxHA1aO7r_JueOsymAgBjhqWgwRn7G8cU",
    "google-site-verification=GJCamb-CNNIXly29XpQ9tti6Mt8JTRQMhlcqX8AID6M",
    "google-site-verification=twHVwROkrIMatWES4EG-eQuGtipiHP6hCDBLDiyrnf4",
    "v=spf1 include:_spf.google.com include:amazonses.com ~all",
  ]

  // Authoritative nameservers delegated at the registrar for trustedrouter.com.
  all_nameservers = [
    "ns-cloud-b1.googledomains.com.",
    "ns-cloud-b2.googledomains.com.",
    "ns-cloud-b3.googledomains.com.",
    "ns-cloud-b4.googledomains.com.",
  ]

  // ─── quillrouter.com ───────────────────────────────────────────────
  // A region without gateways has api-<region>.quillrouter.com as a CNAME to
  // api.quillrouter.com. Once a region is in gcp-enclave-migs.txt, the
  // reconciler gives that name the addresses of the region's gateways, and it
  // is no longer declared here.
  quill_cloud_dns_zone = "quillrouter-com"
  gateway_regions      = regexall("(?m)^[a-z0-9-]+", file("${path.module}/${var.gateway_inventory}"))
  cold_regions = setsubtract([
    "asia-northeast1",
    "asia-southeast1",
    "australia-southeast1",
    "europe-west2",
    "northamerica-northeast1",
  ], local.gateway_regions)

  // Authoritative nameservers delegated at the registrar for quillrouter.com.
  quill_all_nameservers = [
    "ns-cloud-d1.googledomains.com.",
    "ns-cloud-d2.googledomains.com.",
    "ns-cloud-d3.googledomains.com.",
    "ns-cloud-d4.googledomains.com.",
  ]
}

// ─── trustedrouter.com ──────────────────────────────────────────────────

resource "google_dns_record_set" "apex_a" {
  name         = "trustedrouter.com."
  type         = "A"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = [local.apex_ip]
}

resource "google_dns_record_set" "apex_txt_verify" {
  name         = "trustedrouter.com."
  type         = "TXT"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = [for value in local.apex_txt : "\"${value}\""]
}

resource "google_dns_record_set" "trust_cname" {
  name         = "trust.trustedrouter.com."
  type         = "CNAME"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = [local.trust_page_origin]
}

resource "google_dns_record_set" "www_cname" {
  name         = "www.trustedrouter.com."
  type         = "CNAME"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = ["trustedrouter.com."]
}

resource "google_dns_record_set" "eu_a" {
  // EU landing page hosted on the same control-plane global LB as the
  // apex. The app dispatches by Host header and renders the EU page at
  // eu.trustedrouter.com; production cert config must include this host.
  name         = "eu.trustedrouter.com."
  type         = "A"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = [local.apex_ip]
}

resource "google_dns_record_set" "status_a" {
  // Status page on the same global LB as the apex. The app dispatches by
  // Host header.
  name         = "status.trustedrouter.com."
  type         = "A"
  ttl          = 300
  managed_zone = local.cloud_dns_zone
  rrdatas      = [local.apex_ip]
}

// Apex NS record matching the registrar-delegated Google Cloud DNS set.
resource "google_dns_record_set" "apex_ns" {
  name         = "trustedrouter.com."
  type         = "NS"
  ttl          = 21600
  managed_zone = local.cloud_dns_zone
  rrdatas      = local.all_nameservers
}

// ─── quillrouter.com ────────────────────────────────────────────────────

resource "google_dns_record_set" "quill_api_cold_alias" {
  for_each     = local.cold_regions
  name         = "api-${each.key}.quillrouter.com."
  type         = "CNAME"
  ttl          = 300
  managed_zone = local.quill_cloud_dns_zone
  rrdatas      = ["api.quillrouter.com."]
}

resource "google_dns_record_set" "quill_apex_ns" {
  name         = "quillrouter.com."
  type         = "NS"
  ttl          = 21600
  managed_zone = local.quill_cloud_dns_zone
  rrdatas      = local.quill_all_nameservers
}

// Until December 2026 this module also declared the API records that the
// reconciler writes. A state file from before then still lists them, and these
// blocks make Terraform forget them without touching the live records. Keep them
// until no such state file is left.

removed {
  from = google_dns_record_set.trustedrouter_api_cname
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_dns_record_set.quill_api_a
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_dns_record_set.quill_api_eu_a
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_dns_record_set.quill_api_us_east4_a
  lifecycle {
    destroy = false
  }
}

output "verification_commands" {
  description = "After an apply, run these to see what Google's name servers answer."
  value       = <<-EOT
    # trustedrouter.com
    for ns in ns-cloud-b1.googledomains.com ns-cloud-b2.googledomains.com; do
      echo "  via $ns:"
      echo "    apex A → $(dig +short trustedrouter.com @$ns)"
      echo "    trust  → $(dig +short trust.trustedrouter.com @$ns)"
      echo "    www    → $(dig +short www.trustedrouter.com @$ns)"
      echo "    eu     → $(dig +short eu.trustedrouter.com @$ns)"
      echo "    status → $(dig +short status.trustedrouter.com @$ns)"
      echo "    TXT    → $(dig +short TXT trustedrouter.com @$ns)"
      echo "    NS     → $(dig +short NS trustedrouter.com @$ns | xargs)"
    done

    # quillrouter.com
    for ns in ns-cloud-d1.googledomains.com ns-cloud-d2.googledomains.com; do
      echo "  via $ns:"
      for ep in ${join(" ", [for region in local.cold_regions : "api-${region}"])}; do
        echo "    $ep.quillrouter.com → $(dig +short "$ep.quillrouter.com" @$ns | head -1)"
      done
      echo "    NS     → $(dig +short NS quillrouter.com @$ns | xargs)"
    done
  EOT
}
