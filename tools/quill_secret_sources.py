#!/usr/bin/env python3
"""Resolve the deploy's secret values from the operator's own files.

There is no cloud read here. Every cloud is provisioned from these files, so no
cloud is a hub another one needs in order to come up.

TWO SOURCES, because the values are two different shapes
========================================================

1. A shell-style env file (default ~/.quill_cloud_keys.private) holding the
   provider API keys. They are short single-line tokens and already live there.
   Its names are the operator's own (CLAUDE_API_KEY), not the deploy's
   (trustedrouter-anthropic-api-key), so PROVIDER_KEY_ALIASES maps between them.

2. A directory of one file per secret (default ~/.quill-secrets/), named for the
   logical secret. Prompts are multi-KB documents with newlines and quotes;
   putting them in an env file means escaping them, and an escaping bug in a
   prompt is a silent behaviour change rather than a loud failure. The
   device-key blob is JSON for the same reason.

A file in the directory always WINS over the env file. The directory is the more
specific statement, and a rotation that lands in one place should not be shadowed
by a stale value in the other.

Values are returned to the caller and never logged. Callers print names.
The CLI creates output with mode 0600, regardless of the caller's umask.
Existing outputs must already be caller-owned, mode-0600 regular files with
one link (including the wrappers' mktemp files). Symlinks and unsafe existing
outputs are refused without truncation or permission changes. Use an output
directory you trust; this does not isolate secrets from processes with your UID.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

#: Operator's env-file name -> the deploy's logical secret name.
#:
#: Explicit rather than derived. A rule like "strip the prefix and lowercase it"
#: gets CLAUDE_API_KEY -> claude, which is not what anthropic's key is called
#: here, and the failure is a provider silently missing from a cloud rather than
#: an error. Anything not in this table is simply not a bundle input.
PROVIDER_KEY_ALIASES: dict[str, str] = {
    "CLAUDE_API_KEY": "trustedrouter-anthropic-api-key",
    "CHATGPT_API_KEY": "trustedrouter-openai-api-key",
    "GEMINI_API_KEY": "trustedrouter-gemini-api-key",
    "CEREBRAS_API_KEY": "trustedrouter-cerebras-api-key",
    "MISTRAL_API_KEY": "trustedrouter-mistral-api-key",
    "DEEPSEEK_API_KEY": "trustedrouter-deepseek-api-key",
    "KIMI_API_KEY": "trustedrouter-kimi-api-key",
    "ZAI_API_KEY": "trustedrouter-zai-api-key",
    "TOGETHER_API_KEY": "trustedrouter-together-api-key",
    "VENICE_API_KEY": "trustedrouter-venice-api-key",
    "PHALA_CONFIDENTIAL_API_KEY": "trustedrouter-phala-confidential-api-key",
    "SILICON_FLOW_API_KEY": "trustedrouter-siliconflow-api-key",
    "NOVITA_API_KEY": "trustedrouter-novita-api-key",
    "TINFOIL_API_KEY": "trustedrouter-tinfoil-api-key",
    "NEAR_API_KEY": "trustedrouter-near-ai-api-key",
    "GROK_API_KEY": "trustedrouter-grok-api-key",
    "GMI_API_KEY": "trustedrouter-gmi-api-key",
    "XIAOMI_API_KEY": "trustedrouter-xiaomi-api-key",
    "DEEPINFRA_API_KEY": "trustedrouter-deepinfra-api-key",
    "LIGHTNING_API_KEY": "trustedrouter-lightning-api-key",
    "NEBIUS_API_KEY": "trustedrouter-nebius-api-key",
    "MINIMAX_API_KEY": "trustedrouter-minimax-api-key",
    "MINIMAX_API_KEY_STANDBY": "trustedrouter-minimax-standby-api-key",
    "PARASAIL_API_KEY": "trustedrouter-parasail-api-key",
    "COHERE_API_KEY": "trustedrouter-cohere-api-key",
    "VOYAGE_API_KEY": "trustedrouter-voyage-api-key",
    "FIREWORKS_API_KEY": "trustedrouter-fireworks-api-key",
    "FRIENDLI_API_KEY": "trustedrouter-friendli-api-key",
    "BASETEN_API_KEY": "trustedrouter-baseten-api-key",
    "MAKORA_API_KEY": "trustedrouter-makora-api-key",
    "WAFER_API_KEY": "trustedrouter-wafer-api-key",
    "CRUSOE_API_KEY": "trustedrouter-crusoe-api-key",
    "THINKING_MACHINES_API_KEY": "trustedrouter-thinking-machines-api-key",
    "OPENROUTER_API_KEY": "quill-openrouter-key",
    "ALIBABA_API_KEY": "trustedrouter-alibaba-api-key",
    "AZURE_FOUNDRY_API_KEY": "trustedrouter-azure-api-key",
    "AZURE_API_KEY": "trustedrouter-azure-api-key",
    "ATLAS_CLOUD_API_KEY": "trustedrouter-atlas-cloud-api-key",
    "CHUTES_API_KEY": "trustedrouter-chutes-api-key",
    "CLOUDFLARE_WORKERS_AI_API_TOKEN": "trustedrouter-cloudflare-workers-ai-api-token",
    "DATABRICKS_TOKEN": "trustedrouter-databricks-token",
    "DATABRICKS_UNITY_TOKEN": "trustedrouter-databricks-unity-token",
    "DATABRICKS_HOST": "trustedrouter-databricks-host",
    "DIGITAL_OCEAN_API_KEY": "trustedrouter-digitalocean-api-key",
    "ENGY_API_KEY": "trustedrouter-engy-api-key",
    "EXA_API_KEY": "trustedrouter-exa-api-key",
    "CONTEXT_DEV_API_KEY": "trustedrouter-context-dev-api-key",
    "NIMBLEWAY_API_KEY": "trustedrouter-nimbleway-api-key",
    "INCEPTRON_API_KEY": "trustedrouter-inceptron-api-key",
    "KLING_API_KEY": "trustedrouter-kling-api-key",
    "LTX_API_KEY": "trustedrouter-ltx-api-key",
    "MORPH_API_KEY": "trustedrouter-morph-api-key",
    "NEUROMETRIC_API_KEY": "trustedrouter-neurometric-api-key",
    "PEARL_RESEARCH_API_KEY": "trustedrouter-pearl-api-key",
    "STEPFUN_API_KEY": "trustedrouter-stepfun-api-key",
    "RELACE_API_KEY": "trustedrouter-relace-api-key",
    "NEXTBIT_API_KEY": "trustedrouter-nextbit-api-key",
    "AION_LABS_API_KEY": "trustedrouter-aion-labs-api-key",
    "SAMBANOVA_API_KEY": "trustedrouter-sambanova-api-key",
    "INCEPTION_API_KEY": "trustedrouter-inception-api-key",
    "AKASHML_API_KEY": "trustedrouter-akashml-api-key",
    "ARCEE_API_KEY": "trustedrouter-arcee-api-key",
    "UPSTAGE_API_KEY": "trustedrouter-upstage-api-key",
    "REKA_API_KEY": "trustedrouter-reka-api-key",
    "SAIL_RESEARCH_API_KEY": "trustedrouter-sail-research-api-key",
    "MANCER_API_KEY": "trustedrouter-mancer-api-key",
    "ABLITERATE_API_KEY": "trustedrouter-abliterate-api-key",
    "META_API_KEY": "trustedrouter-meta-api-key",
    "IONET_API_KEY": "trustedrouter-io-net-api-key",
    "IO_NET_API_KEY": "trustedrouter-io-net-api-key",
    "SCALEWAY_SECRET_KEY": "trustedrouter-scaleway-api-key",
    "FEATHERLESS_API_KEY": "trustedrouter-featherless-api-key",
    "JINA_API_KEY": "trustedrouter-jina-api-key",
    "SAKANA_API_KEY": "trustedrouter-sakana-api-key",
    "NVIDIA_NIM_API_KEY": "trustedrouter-nvidia-nim-api-key",
    "WANDB_API_KEY": "trustedrouter-wandb-api-key",
    "NSCALE_API_KEY": "trustedrouter-nscale-api-key",
    "REGOLO_API_KEY": "trustedrouter-regolo-api-key",
    "LYCEUM_API_KEY": "trustedrouter-lyceum-api-key",
    "BEDROCK_API_KEY": "trustedrouter-bedrock-api-key",
    "ELEVEN_LABS_API_KEY": "trustedrouter-elevenlabs-api-key",
    "FISH_AUDIO_API_KEY": "trustedrouter-fish-audio-api-key",
    "GREENFERENCE_API_KEY": "trustedrouter-greenference-api-key",
    "HIXTUBE_API_KEY": "trustedrouter-hixtube-api-key",
    "MUNA_API_KEY": "trustedrouter-muna-api-key",
    "NEGBETA_API_KEY": "trustedrouter-negbeta-api-key",
    "LYBER_API_KEY": "trustedrouter-lyber-api-key",
    "ABLITERATION_API_KEY": "trustedrouter-abliteration-api-key",
    "CORALBRICKS_API_KEY": "trustedrouter-coralbricks-api-key",
    "FORTANIX_API_KEY": "trustedrouter-fortanix-api-key",
    "BOUNDLESS_API_KEY": "trustedrouter-boundless-api-key",
    "ZRO_API_KEY": "trustedrouter-zro-api-key",
    "SYSTEM1MODELS_GLOBAL_API_KEY": "trustedrouter-system1models-global-api-key",
    "SYSTEM1MODELS_EU_API_KEY": "trustedrouter-system1models-eu-api-key",
    "PRIVATEMODE_API_KEY": "trustedrouter-privatemode-api-key",
    "MAPLE_API_KEY": "trustedrouter-maple-api-key",
    "CONFIDENTIAL_AI_API_KEY": "trustedrouter-confidential-ai-api-key",
    "SCALEDOWN_API_KEY": "trustedrouter-scaledown-api-key",
    "PERPLEXITY_API_KEY": "trustedrouter-perplexity-api-key",
    "KREA_API_KEY": "trustedrouter-krea-api-key",
    "FAL_API_KEY": "trustedrouter-fal-api-key",
    "FAL_API_KEY_STANDBY": "trustedrouter-fal-standby-api-key",
    "BYTEPLUS_API_KEY": "trustedrouter-byteplus-api-key",
    "TENCENT_API_KEY": "trustedrouter-tencent-tokenhub-api-key",
    "VULTR_API_KEY": "trustedrouter-vultr-api-key",
    "HUGGING_FACE_API_KEY": "trustedrouter-huggingface-api-key",
    # One decision model (typesafe-ai/jev), two hosts: the vendor, and the relay
    # the gateway fails over to. The operator file calls the relay key
    # VERCEL_API_KEY; the longer name is what the control plane's secrets.sh reads.
    "TYPESAFE_API_KEY": "trustedrouter-typesafe-api-key",
    "TELLUVIAN_API_KEY": "trustedrouter-telluvian-api-key",
    "VERCEL_AI_GATEWAY_API_KEY": "trustedrouter-vercel-ai-gateway-api-key",
    "VERCEL_API_KEY": "trustedrouter-vercel-ai-gateway-api-key",
    "DARKBLOOM_API_KEY": "trustedrouter-darkbloom-api-key",
    "BAIDU_API_KEY": "trustedrouter-baidu-api-key",
    "RIVERFLOW_API_KEY": "trustedrouter-riverflow-api-key",
    "DECART_API_KEY": "trustedrouter-decart-api-key",
    "RECRAFT_API_KEY": "trustedrouter-recraft-api-key",
    "BFL_API_KEY": "trustedrouter-bfl-api-key",
    "RUNWAY_API_KEY": "trustedrouter-runway-api-key",
    "STREAMLAKE_API_KEY": "trustedrouter-streamlake-api-key",
    "TELNYX_API_KEY": "trustedrouter-telnyx-api-key",
    "ZERO_G_API_KEY": "trustedrouter-zero-g-api-key",
    # The all-model key is the preferred 0G credential when both exist.
    "ZERO_G_ALL_API_KEY": "trustedrouter-zero-g-api-key",
    # Control-plane secrets. AWS needs these; Azure's enclave bundle does not.
    "STRIPE_SECRET_KEY": "trustedrouter-stripe-secret-key",
    "STRIPE_WEBHOOK_SECRET": "trustedrouter-stripe-webhook-secret",
    "SENTRY_DSN": "trustedrouter-sentry-dsn",
    "GOOGLE_CLIENT_ID": "trustedrouter-google-client-id",
    "GOOGLE_CLIENT_SECRET": "trustedrouter-google-client-secret",
    "GITHUB_CLIENT_ID": "trustedrouter-github-client-id",
    "GITHUB_CLIENT_SECRET": "trustedrouter-github-client-secret",
    "PAYPAL_CLIENT_ID": "trustedrouter-paypal-client-id",
    "PAYPAL_CLIENT_SECRET": "trustedrouter-paypal-client-secret",
    "PAYPAL_WEBHOOK_ID": "trustedrouter-paypal-webhook-id",
    "PHALA_API_KEY": "trustedrouter-phala-api-key",
    "AXIOM_API_TOKEN": "trustedrouter-axiom-api-token",
    "TR_SYNTHETIC_MONITOR_API_KEY": "trustedrouter-synthetic-monitor-api-key",
    "TR_API_KEY_FOR_SELF_HEAL": "trustedrouter-tr-api-key-for-self-heal",
    "CLOUDFLARE_API_TOKEN": "cloudflare-api-token",
    # ASSUMPTION worth checking: the env file holds TWO zone ids
    # (CLOUDFLARE_ZONE_ID_TRUSTEDROUTER and _QUILLROUTER) while the deploy asks
    # for one unqualified "cloudflare-zone-id". Mapped to the trustedrouter.com
    # zone because that is the domain the enclave fleet publishes under. If DNS
    # reconciliation ever edits the wrong zone, this line is why.
    "CLOUDFLARE_ZONE_ID_TRUSTEDROUTER": "cloudflare-zone-id",
}

# One operator value can intentionally populate more than one cloud-local
# logical secret. OpenAI's video API uses the same credential as chat, but the
# enclave keeps separate fields so either can be rotated independently later.
COPIED_KEY_ALIASES: dict[str, tuple[str, ...]] = {
    "CHATGPT_API_KEY": ("trustedrouter-openai-video-key",),
    "NEXTBIT_API_KEY": ("trustedrouter-nextbit-eu-api-key",),
}

DEFAULT_KEYS_FILE = Path.home() / ".quill_cloud_keys.private"
DEFAULT_SECRETS_DIR = Path.home() / ".quill-secrets"

#: Extensions stripped when matching a file to a logical name, so
#: `trustedrouter-advisor-prompt-v1.txt` resolves to that secret.
_STRIPPABLE = (".txt", ".json", ".md", ".prompt", ".secret")


def parse_env_file(path: Path) -> dict[str, str]:
    """Read KEY=value lines. Tolerant of `export`, quotes and comments."""
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text().splitlines():
        match = re.match(r'\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*(.*)$', line)
        if not match:
            continue
        name, raw = match.group(1), match.group(2).strip()
        if raw[:1] in ("'", '"') and raw[-1:] == raw[:1] and len(raw) >= 2:
            raw = raw[1:-1]
        values[name] = raw
    return values


def read_secrets_dir(path: Path) -> dict[str, str]:
    """One file per secret, named for the logical secret."""
    values: dict[str, str] = {}
    if not path.is_dir():
        return values
    for entry in sorted(path.iterdir()):
        if not entry.is_file() or entry.name.startswith("."):
            continue
        name = entry.name
        for ext in _STRIPPABLE:
            if name.endswith(ext):
                name = name[: -len(ext)]
                break
        # Trailing newlines are what a text editor adds, not part of the secret.
        # A prompt keeps its internal newlines; a token loses the stray one that
        # would otherwise become a 401 that reads as a bad key.
        values[name] = entry.read_text().rstrip("\n")
    return values


def resolve(
    required: list[str],
    *,
    keys_file: Path = DEFAULT_KEYS_FILE,
    secrets_dir: Path = DEFAULT_SECRETS_DIR,
) -> tuple[dict[str, str], list[str], dict[str, str]]:
    """Return (values, missing, provenance) for the requested logical names."""
    env_values = parse_env_file(keys_file)
    dir_values = read_secrets_dir(secrets_dir)

    from_env: dict[str, str] = {}
    for env_name, logical in PROVIDER_KEY_ALIASES.items():
        raw = env_values.get(env_name, "")
        if raw.strip():
            from_env[logical] = raw
    for env_name, logicals in COPIED_KEY_ALIASES.items():
        raw = env_values.get(env_name, "")
        if raw.strip():
            for logical in logicals:
                from_env[logical] = raw

    values: dict[str, str] = {}
    provenance: dict[str, str] = {}
    missing: list[str] = []
    for name in required:
        # The directory wins: it is the more specific statement, and a rotation
        # landing there must not be shadowed by a stale line in the env file.
        if dir_values.get(name, "").strip():
            values[name] = dir_values[name]
            provenance[name] = f"dir:{secrets_dir.name}"
        elif from_env.get(name, "").strip():
            value = from_env[name]
            if name == "trustedrouter-friendli-api-key" and "FRIENDLI_TEAM_ID" in env_values:
                team = env_values["FRIENDLI_TEAM_ID"]
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", team):
                    raise ValueError("Invalid FRIENDLI_TEAM_ID")
                value = json.dumps({"api_key": value, "team_id": team}, separators=(",", ":"))
            values[name] = value
            provenance[name] = f"env:{keys_file.name}"
        else:
            missing.append(name)
    return values, missing, provenance


def write_private_output(path: Path, values: dict[str, str]) -> None:
    """Admit the opened inode before truncation; never follow an output link."""
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        fd = os.open(path, flags)
        created = False
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        info = os.fstat(output.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1):
            raise ValueError("unsafe output inode")
        if created:
            # Creation is private even with umask 000; also handle a umask that
            # removes owner bits. Only this exclusively created inode is chmodded.
            os.fchmod(output.fileno(), 0o600)
        elif stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("existing output must have mode 0600")
        output.truncate(0)
        json.dump(values, output)


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: quill_secret_sources.py NEEDED_JSON OUT_JSON "
              "[KEYS_FILE] [SECRETS_DIR]", file=sys.stderr)
        return 2
    needed = sorted(json.load(open(sys.argv[1])))
    keys_file = Path(sys.argv[3]) if len(sys.argv) > 3 else DEFAULT_KEYS_FILE
    secrets_dir = Path(sys.argv[4]) if len(sys.argv) > 4 else DEFAULT_SECRETS_DIR

    values, missing, provenance = resolve(
        needed, keys_file=keys_file, secrets_dir=secrets_dir
    )
    try:
        write_private_output(Path(sys.argv[2]), values)
    except (OSError, ValueError):
        print("cannot write private output: require an owned mode-0600 regular file or a new path",
              file=sys.stderr)
        return 1

    from collections import Counter
    counts = Counter(provenance.values())
    print(f"    required : {len(needed)}")
    print(f"    resolved : {len(values)}  ({', '.join(f'{v} from {k}' for k, v in sorted(counts.items())) or 'none'})")
    if missing:
        print(f"    MISSING  : {missing}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
