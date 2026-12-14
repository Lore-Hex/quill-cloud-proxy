//! Isolated public-evidence verifier for one ACI gateway and one embedding CVM.
//! No prompts, vectors, API keys, caller-selected origins or policy overrides.
use aci_protocol::{
    digest::{jcs_bytes, sha256_hex},
    types::AttestationReport,
};
use aci_verify::{dstack::*, quote::*, report::verify_report_binding};
use anyhow::{anyhow, bail, ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use dcap_qvl::{
    collateral::{CollateralClient, PHALA_PCCS_URL},
    configs::DefaultConfig,
    http::{HttpClient, HttpResponse},
    quote::{Report, TDReport10},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const FRONT: &str = "inference.phala.com";
const FRONT_TLS: &str = "506c4c558fb9e1c9555c773777838196f04ccdaab012709306eddeee85e17775";
const MODEL: &str = "qwen/qwen3-embedding-8b";
const WORKER: &str = "https://qwen3-embedding-8b.usw10-fast.phala.com";
const WORKER_APP: &str = "f98e0d68ad168190908917062851300216e2c3ca";
const WORKER_COMPOSE: &str = "921aec1a612a86b4cb58ade62a6da94f8cb579de60718e9fce2a192e706453d9";
const WORKER_OS: &str = "e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5";

// Never follow a CRL URL supplied by evidence to an arbitrary destination.
struct Pccs(reqwest::Client);
impl HttpClient for Pccs {
    async fn get(&self, url: &str) -> Result<HttpResponse> {
        ensure!(url.starts_with("https://pccs.phala.network/"));
        let mut r = self.0.get(url).send().await?;
        let status = r.status().as_u16();
        let mut headers = std::collections::BTreeMap::new();
        for (k, v) in r.headers() {
            headers.insert(k.as_str().to_owned(), v.to_str()?.to_owned());
        }
        let mut body = Vec::new();
        while let Some(chunk) = r.chunk().await? {
            ensure!(body.len() + chunk.len() <= 4 * 1024 * 1024);
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

type PccsClient = CollateralClient<DefaultConfig, Pccs>;
async fn tdx(pccs: &PccsClient, e: &Value, now: u64) -> Result<TDReport10> {
    let raw = quote_bytes(e)?;
    let collateral = pccs.fetch(&raw).await?;
    let q = dcap_qvl::verify::rustcrypto::verify(&raw, &collateral, now)?;
    ensure!(q.status == "UpToDate");
    let t = match q.report {
        Report::TD10(t) => t,
        Report::TD15(t) => t.base,
        Report::TD15Ex(t) => t.base.base,
        _ => bail!("not TDX"),
    };
    ensure!(t.td_attributes[0] & 1 == 0);
    Ok(t)
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or_else(|| anyhow!("missing field"))
}

fn check_gpu(g: &Value) -> Result<()> {
    ensure!(g["provider"] == "nvidia" && g["devices"] == 1 && g["cc_mode"] == "on");
    ensure!(g["dbgstat"] == "disabled" && g["secboot"] == true && g["devtools"] == false);
    Ok(())
}

// Recomputed using the dstack-mr CLI and release-pinned dstack-0.6.7
// image with QEMU 10.2.1, 32 vCPU, 192 GiB, one GPU, 8 TiB PCI hole.
const WORKER_BOOT: [&str; 4] = [
    "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
    "a45647438ded59076290efd959f846920fdde4e6a671eab8f207f7b54a0dd2a788fb9eb2f0fa0a23311b6a55543ab8d8",
    "21d36d7a206505748362d8d6621add7d1ffd286f9f0621a9186f78f4cf83d7534453349f8ba88e4855e43c083628c33a",
    "d234c5ee806a40c0290470f72eba805ef56d002a03b671b663370d9567a4fde7e0e9b16860a12bf4c5bbafa75f5a85a6",
];

fn check_boot(registers: [[u8; 48]; 4]) -> Result<()> {
    ensure!(registers.map(hex::encode) == WORKER_BOOT);
    Ok(())
}

async fn worker(pccs: &PccsClient, s: &Value, sid: &str, now: u64) -> Result<u64> {
    ensure!(sha256_hex(&jcs_bytes(s)?) == format!("sha256:{sid}"));
    ensure!(
        s["api_version"] == "aci/1" && s["verifier_id"] == "private-ai-verifier/phala-direct/v1"
    );
    ensure!(s["endpoint"] == WORKER && s["upstream_name"] == "phala-434");
    let start = s["established_at"].as_u64().ok_or(anyhow!("start"))?;
    let end = s["expires_at"].as_u64().ok_or(anyhow!("end"))?;
    ensure!(start <= now && now < end && end - start <= 3600);
    let claims = &s["claims"];
    for claim in [
        "tee_attested",
        "no_unattested_accelerators",
        "tcb_up_to_date",
    ] {
        ensure!(
            claims[claim]["status"] == "asserted" && claims[claim]["source"] == "hardware_proven"
        );
    }
    let x = &claims["extra"];
    ensure!(
        x["canonical_model_id"] == MODEL
            && x["attestation_version"] == 2
            && x["evidence_scope"] == "model_instance"
    );
    ensure!(
        x["tdx_debug_mode"] == false
            && x["os_image_hash"] == WORKER_OS
            && x["production_os_image"] == true
    );
    ensure!(
        x["app_id"] == WORKER_APP
            && x["compose_hash"] == WORKER_COMPOSE
            && x["compose_hash_verified"] == true
    );
    ensure!(x["num_gpus"] == 1 && x["num_nvswitches"] == 0 && x["hotplug_off"] == true);
    ensure!(x["tls_spki_from_report_data"] == true && x["report_data_nonce_matched"] == true);
    let raw = STANDARD.decode(
        field(&s["evidence"], "data")?
            .strip_prefix("data:application/json;base64,")
            .ok_or(anyhow!("format"))?,
    )?;
    ensure!(sha256_hex(&raw) == s["evidence"]["digest"]);
    let mut e: Value = serde_json::from_slice(&raw)?;
    ensure!(e["quote"] == e["intel_quote"]);
    let td = tdx(pccs, &e, now).await?;
    check_boot([td.mr_td, td.rt_mr0, td.rt_mr1, td.rt_mr2])?;
    let addr = hex::decode(field(&e, "signing_address")?.trim_start_matches("0x"))?;
    let spki = field(&e, "tls_cert_fingerprint")?;
    ensure!(addr.len() == 20 && spki.len() == 64);
    ensure!(
        s["channel_binding"]
            == json!([{"origin":WORKER,"type":"tls_spki_sha256","spki_sha256":spki}])
    );
    let binding = Sha256::new()
        .chain_update(addr)
        .chain_update(hex::decode(spki)?)
        .finalize();
    ensure!(
        td.report_data[..32] == binding[..]
            && hex::encode(&td.report_data[32..]) == e["request_nonce"]
    );
    let events =
        verify_dstack_event_log(&e, Some(&td.rt_mr3)).map_err(|_| anyhow!("worker log"))?;
    e["app_compose"] = e["info"]["tcb_info"]["app_compose"].clone();
    ensure!(
        verify_dstack_compose_measurement(&e, &events)
            .ok()
            .as_deref()
            == Some(WORKER_COMPOSE)
    );
    ensure!(hex::encode(dstack_app_id(&events).map_err(|_| anyhow!("worker app"))?) == WORKER_APP);
    let mut boot = events.boot_events().ok_or(anyhow!("boot"))?;
    let os = boot
        .find(|v| v.event == "os-image-hash")
        .ok_or(anyhow!("OS"))?;
    ensure!(hex::encode(&os.event_payload) == WORKER_OS);
    let gpu = boot
        .find(|v| v.event == "gpu-attestation")
        .ok_or(anyhow!("GPU"))?;
    check_gpu(&serde_json::from_slice(&gpu.event_payload)?)?;
    Ok(end)
}

async fn verify(input: Value) -> Result<Value> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let nonce = field(&input, "nonce")?;
    ensure!(hex::decode(nonce)?.len() == 32);
    let report: AttestationReport = serde_json::from_value(input["report"].clone())?;
    let a = &report.attestation;
    ensure!(report.api_version == "aci/1" && a.tee_type == "tdx");
    ensure!(
        report.service_capabilities.serving == "aggregator"
            && report.service_capabilities.tee_only == Some(true)
    );
    let bound = verify_report_binding(&report, Some(nonce))?;
    let keys = &bound.keyset;
    ensure!(!keys.is_expired_at(now) && keys.receipt_signing_keys.len() == 1);
    ensure!(keys
        .tls_public_keys
        .iter()
        .any(|k| k.domain.as_deref() == Some(FRONT) && k.spki_sha256_hex == FRONT_TLS));
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    let pccs = PccsClient::new(Pccs(client), PHALA_PCCS_URL);
    let e = &a.evidence;
    let td = tdx(&pccs, e, now).await?;
    quote_binds_report_data(e, &td.report_data, bound.report_data)?;
    // Published gateway-stable-2026-12-07 boot profile, not values learned from the network.
    ensure!(hex::encode(td.mr_td)=="20038376b145055508e1a8538a864857e8180f989ea8aac4954d432c494872aa48e6946b381fe6bb28d8b9e703ed65d3");
    ensure!(hex::encode(td.rt_mr0)=="d6118f0eeb30e9d9178d2b9106dddd002d979b6fa79bdec415051afae2021384c29a32d2f6454fa369617598378ffb5e");
    ensure!(hex::encode(td.rt_mr1)=="786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec");
    ensure!(hex::encode(td.rt_mr2)=="255b32bf5ea23ac7f1d2b94926a500abb532d6f640d26dd5c07eff7011bac2f271420a433a4c0041cad889009296ffae");
    let events = verify_dstack_event_log(e, Some(&td.rt_mr3)).map_err(|_| anyhow!("front log"))?;
    ensure!(
        verify_dstack_compose_measurement(e, &events)
            .ok()
            .as_deref()
            == Some("86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1")
    );
    let app = dstack_app_id(&events).map_err(|_| anyhow!("app id"))?;
    ensure!(hex::encode(&app) == "89c51ab856bee41efe78c40309a4deb277a02a0f");
    let custody = verify_dstack_kms_receipt_custody(e, keys, &app)?;
    ensure!(
        custody.root_public_key
            == "02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721"
    );
    let key = &keys.receipt_signing_keys[0];
    ensure!(key.algo == "ed25519" && key.public_key_hex == custody.receipt_public_key);
    let sid = field(&input, "session_id")?;
    let end = worker(&pccs, &input["session"], sid, now).await?;
    Ok(
        json!({"session_id":sid,"key_id":key.key_id,"public_key":key.public_key_hex,
              "digest":bound.keyset_digest,"not_after":end.min(keys.not_after),"spki":FRONT_TLS}),
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let input = serde_json::from_reader(io::stdin().lock().take(8 << 20))?;
    println!("{}", verify(input).await?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_boot_register_matters() {
        let registers = WORKER_BOOT.map(|v| hex::decode(v).unwrap().try_into().unwrap());
        check_boot(registers).unwrap();
        for i in 0..4 {
            let mut bad = registers;
            bad[i][0] ^= 1;
            assert!(check_boot(bad).is_err());
        }
    }

    #[test]
    fn measured_gpu_must_be_unique_and_protected() {
        let good = json!({"provider":"nvidia","devices":1,"cc_mode":"on","dbgstat":"disabled",
            "secboot":true,"devtools":false});
        check_gpu(&good).unwrap();
        for (k, v) in [
            ("provider", json!("other")),
            ("devices", json!(2)),
            ("cc_mode", json!("off")),
            ("dbgstat", json!("enabled")),
            ("secboot", json!(false)),
            ("devtools", json!(true)),
        ] {
            let mut bad = good.clone();
            bad[k] = v;
            assert!(check_gpu(&bad).is_err());
            bad[k] = Value::Null;
            assert!(check_gpu(&bad).is_err());
        }
    }
}
