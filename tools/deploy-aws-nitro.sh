#!/usr/bin/env bash
# Provision the AWS us-west-2 multi-cloud failover infrastructure for
# the Quill enclave (Stage 4 of the multi-region expansion plan).
#
# What this script provisions, idempotently, in us-west-2:
#
#   - quill-enclave-iam-role             EC2 instance role
#   - quill-enclave-iam-instance-profile attached to the launch template
#   - quill-enclave-kms-cmk              wrapping key for GCP SA + BYOK envelopes
#   - quill-enclave-sg                   security group (443 in/out, no SSH)
#   - quill-enclave-vpc                  VPC + 3 AZ subnets (or use default)
#   - quill-enclave                      ECR repo for the cloud_aws,llm_multi image
#   - quill-enclave-lt-NNN               launch template, Nitro Enclaves enabled
#   - quill-enclave-asg                  AutoScalingGroup (min=1, max=50)
#   - quill-enclave-nlb                  Network Load Balancer (TLS passthrough)
#   - quill-enclave-tg                   target group on :443
#   - service-quota request for m5.xlarge instance limit
#
# The script is idempotent: every step checks for existing resources
# and skips creation if found. Re-running is safe.
#
# Usage:
#   bash tools/deploy-aws-nitro.sh                                  # dry-run all
#   bash tools/deploy-aws-nitro.sh --apply                          # apply all phases
#   bash tools/deploy-aws-nitro.sh --apply --phase iam              # apply one phase
#
# Phases (run in order; each is idempotent):
#   iam        IAM role + policies + instance profile (requires existing CMKs)
#   oidc       GitHub Actions OIDC identity provider + deployer role
#   kms        KMS CMK for GCP-SA-key + BYOK envelope wrapping
#   network    VPC + subnets + security group
#   ecr        ECR repo for the enclave image
#   compute    Launch template + Auto Scaling Group + NLB + target group
#   quotas     Submit Service Quotas request for m5.xlarge
#   cross-cloud-key  Create GCP SA, mint a key, wrap with AWS KMS, store in
#                    AWS Secrets Manager. Run by name it rotates the key;
#                    as part of "all" it leaves a stored key alone.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TR_CONTROL_PLANE_BASE_URL="${TR_CONTROL_PLANE_BASE_URL:-https://trustedrouter.com}"
CONTROL_PLANE_VALIDATOR="$SCRIPT_DIR/validate-control-plane-endpoints.py"

AWS_REGION="${AWS_REGION:-us-west-2}"
PROJECT_TAG="${PROJECT_TAG:-quill-enclave}"
ECR_REPO_NAME="${ECR_REPO_NAME:-quill-enclave}"
PARENT_ECR_REPO_NAME="${PARENT_ECR_REPO_NAME:-quill-parent}"
PARENT_PUMP_ECR_REPO_NAME="${PARENT_PUMP_ECR_REPO_NAME:-quill-parent-pump}"
# Mandatory signed CI artifacts for compute changes. Existing instances are
# unaffected until a separately gated candidate/fleet rollout consumes them.
AWS_EIF_MANIFEST="${AWS_EIF_MANIFEST:-}"
AWS_EIF_SIGNATURE="${AWS_EIF_SIGNATURE:-}"
AWS_EIF_SOURCE_COMMIT="${AWS_EIF_SOURCE_COMMIT:-}"
CANDIDATE_TEMPLATE_ONLY="${CANDIDATE_TEMPLATE_ONLY:-0}"
# Parent mode is a staged operator choice, not an enclave trust override.
# The strict enclave image never falls back regardless of this setting.
AWS_BOOTSTRAP_MODE="${AWS_BOOTSTRAP_MODE:-v2-only}"
# The release image has run ACME since 2026-08-23. Keep this overrideable for
# the standalone self-signed deployment, whose separation model deliberately
# carries no cross-cloud GCP credential and therefore must skip the ACME-only
# preflight below.
QUILL_TLS_MODE="${QUILL_TLS_MODE:-acme}"
# Nitro Enclaves require ≥2 vCPU for the enclave + ≥2 for the host, so
# *.xlarge (4 vCPU) is the practical floor; *.large (2 vCPU) can't run
# enclaves at all. Default is m5.xlarge — 4 vCPU + 16 GB at ~$138/mo,
# down from m5n.xlarge's ~$171/mo. The "n" variant gives 25 Gbps
# networking vs 10 Gbps; we don't need that for the LLM-proxy workload
# where the bottleneck is upstream provider RTT, not bandwidth.
# c6i.xlarge would shave another ~$16/mo but only has 8 GB RAM, which
# gets tight when the host runs parent Python + parent-pump Go +
# Docker + Nitro allocator after carving out 4 GB for the enclave.
INSTANCE_TYPE="${INSTANCE_TYPE:-m5.xlarge}"
ASG_MIN="${ASG_MIN:-0}"
ASG_MAX="${ASG_MAX:-50}"
# desired=0 lets the infra (launch template, ASG, NLB, target group)
# land WITHOUT spinning a real instance. Once the bootstrap script is
# observed working on a manually-launched test instance, bump to 1 for
# the steady-state warmup pattern (1% Cloudflare-LB trickle keeps the
# AWS path warmed under real traffic so its bugs surface in metrics
# rather than during an outage).
# Whether the caller set ASG_DESIRED explicitly. When they did NOT, an
# update of an EXISTING ASG preserves whatever capacity is currently
# running (see phase_compute). Re-running `--phase compute` to publish a
# new launch template is a routine operation, and it must not double as
# "scale the running deployment to zero" -- which is exactly what the bare
# default did: it took the live eu-west-1 enclave down mid-session, and
# the terminate-and-wait that followed then had nothing to replace.
ASG_DESIRED_EXPLICIT=0
[ -n "${ASG_DESIRED+x}" ] && ASG_DESIRED_EXPLICIT=1
ASG_DESIRED="${ASG_DESIRED:-0}"

DRY_RUN=1
PHASE="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) DRY_RUN=0; shift ;;
    --phase) PHASE="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ "$DRY_RUN" -eq 0 ]; then
  source "${SCRIPT_DIR}/cloud-rollout-guard.sh"
  require_cloud_rollout aws
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "FATAL: python3 is required to encode EC2 user data" >&2
  exit 1
fi
python3 "$CONTROL_PLANE_VALIDATOR" "$TR_CONTROL_PLANE_BASE_URL"

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }
run() {
  if [ $DRY_RUN -eq 1 ]; then
    echo "  [dry-run] aws $*" >&2
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

acme_sa_key_wrap_recipe() {
  log "  The SecretString must be produced exactly as bootstrap_server.py documents:"
  log "    aws kms encrypt --output text --query CiphertextBlob > b64"
  log "    aws secretsmanager create-secret --secret-string file://b64"
}

preflight_acme_sa_key() {
  local secret_id="quill/trustedrouter-aws-cross-cloud-sa-key"
  local secret_value

  # ACME reads and renews through GCP, so a host launched without this key
  # cannot merely limp along: the parent cannot unwrap credentials for the
  # shared cert cache or authoritative Cloud DNS. This was invisible while
  # the fleet used self-signed TLS, then made every ACME enclave die before it
  # could say why. Validate the stored representation before any deployment
  # mutates AWS, while keeping ResourceNotFound distinct from every other
  # Secrets Manager failure (an auth error or throttle is not "absent").
  if ! secret_value=$(aws secretsmanager get-secret-value \
      --region "$AWS_REGION" \
      --secret-id "$secret_id" \
      --query SecretString \
      --output text 2>&1); then
    if [[ "$secret_value" == *ResourceNotFoundException* ]]; then
      log "FATAL: ACME preflight: $secret_id is absent from Secrets Manager in $AWS_REGION."
    else
      log "FATAL: ACME preflight: Secrets Manager GetSecretValue failed in $AWS_REGION; this is an API error, not evidence that $secret_id is absent."
      log "  aws CLI: $secret_value"
    fi
    acme_sa_key_wrap_recipe
    return 1
  fi

  if [ -z "$secret_value" ] || [ "$secret_value" = "None" ]; then
    log "FATAL: ACME preflight: $secret_id has no SecretString in $AWS_REGION."
    acme_sa_key_wrap_recipe
    return 1
  fi
  if [ "${secret_value:0:1}" = "{" ]; then
    log "FATAL: ACME preflight: $secret_id contains raw JSON, but the parent requires base64-of-KMS-ciphertext wrapped by alias/${PROJECT_TAG}-cmk in $AWS_REGION."
    acme_sa_key_wrap_recipe
    return 1
  fi
  if ! printf '%s' "$secret_value" | python3 -c \
      'import base64, sys; base64.b64decode(sys.stdin.buffer.read(), validate=True)' \
      >/dev/null 2>&1; then
    log "FATAL: ACME preflight: $secret_id is not valid base64-of-KMS-ciphertext in $AWS_REGION."
    acme_sa_key_wrap_recipe
    return 1
  fi

  log "ACME preflight: $secret_id is present and base64-wrapped in $AWS_REGION"
}

latest_ecr_tag() {
  local repo="$1"
  local prefix="$2"
  aws ecr describe-images \
    --repository-name "$repo" --region "$AWS_REGION" \
    --output json 2>/dev/null | python3 -c '
import json
import sys

prefix = sys.argv[1]
payload = json.load(sys.stdin)
candidates = []
for image in payload.get("imageDetails", []):
    pushed_at = image.get("imagePushedAt") or ""
    for tag in image.get("imageTags") or []:
        if tag.startswith(prefix):
            candidates.append((pushed_at, tag))
if not candidates:
    print("None")
else:
    candidates.sort(key=lambda item: item[0])
    print(candidates[-1][1])
' "$prefix"
}

if ! aws sts get-caller-identity --region "$AWS_REGION" >/dev/null 2>&1; then
  log "FATAL: aws CLI not authenticated. Run 'aws configure' or set AWS_PROFILE." >&2
  exit 1
fi
AWS_ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
log "AWS account: $AWS_ACCOUNT region: $AWS_REGION"
log "Mode: $([ $DRY_RUN -eq 1 ] && echo DRY-RUN || echo APPLY) phase: $PHASE tls: $QUILL_TLS_MODE"

# The cross-cloud-key phase is the one deliberate escape hatch: it creates or
# repairs the value this guard checks. Every other ACME deploy path must prove
# the current region is bootable before it changes infrastructure.
if [ "$QUILL_TLS_MODE" = "acme" ] && [ "$PHASE" != "cross-cloud-key" ] && [ "$AWS_BOOTSTRAP_MODE" != "v2-only" ]; then
  preflight_acme_sa_key
fi

# ─── Phase: IAM ────────────────────────────────────────────────────────────
phase_iam() {
  log "=== phase: iam ==="
  python3 "$SCRIPT_DIR/aws_kms_admission.py" require-legacy-provisioning
  local role_name="${PROJECT_TAG}-role"
  local profile_name="${PROJECT_TAG}-instance-profile"
  local trust_doc='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'

  # Permissions: read provider secrets + decrypt KMS-wrapped GCP SA key
  # + pull ECR image. Tight scope; the EC2 host (parent of the Nitro
  # enclave) needs these to bootstrap the enclave.
  #
  # The cross-cloud GCP SA key is wrapped with our CMK and then stored
  # in Secrets Manager. The bootstrap_server unwraps via direct
  # kms:Decrypt — NOT through Secrets Manager's auto-decrypt path.
  # The IAM role is GLOBAL but enclave hosts now run in several regions,
  # so this policy has to cover every one of them. It previously pinned
  # AWS_REGION into each ARN, which meant re-running `--phase iam` for a
  # NEW region silently rewrote the policy to that region alone and
  # revoked the existing region's access — a second-region rollout that
  # breaks the first. Enumerate the regions instead.
  #
  # eu-west-3 hosts hit exactly this: GetSecretValue denied on
  # quill/quill-openrouter-key because the ARN said eu-west-1. The
  # symptom is a bootstrap that never binds vsock 9100, so the enclave
  # dies with ECONNRESET and /health honestly reports 503.
  local regions="${ENCLAVE_REGIONS:-eu-west-1 eu-west-3}"
  local cmk_alias="alias/${PROJECT_TAG}-cmk"
  local cmk_arns="" r key_id
  for r in $regions; do
    if ! key_id=$(aws kms list-aliases --region "$r" \
      --query "Aliases[?AliasName=='${cmk_alias}'].TargetKeyId" \
      --output text); then
      log "FATAL: cannot resolve ${cmk_alias} in ${r}; no IAM changes made"
      return 1
    fi
    if [[ "$key_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
      cmk_arns="${cmk_arns}\"arn:aws:kms:${r}:${AWS_ACCOUNT}:key/${key_id}\","
    else
      log "FATAL: ${cmk_alias} missing or invalid in ${r}; provision its CMK explicitly before IAM. No wildcard decrypt grant is permitted."
      return 1
    fi
  done
  if [ -z "$cmk_arns" ]; then
    log "FATAL: no enclave KMS regions resolved; no IAM changes made"
    return 1
  fi
  cmk_arns="[${cmk_arns%,}]"
  log "  IAM policy covers regions: ${regions}"

  local policy_doc
  policy_doc=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadProviderSecrets",
      "Effect": "Allow",
      "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
      "Resource": "arn:aws:secretsmanager:*:${AWS_ACCOUNT}:secret:quill/*"
    },
    {
      "Sid": "DecryptKMSViaSecretsManager",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:DescribeKey"],
      "Resource": "arn:aws:kms:*:${AWS_ACCOUNT}:key/*",
      "Condition": {"StringLike": {"kms:ViaService": "secretsmanager.*.amazonaws.com"}}
    },
    {
      "Sid": "DecryptCrossCloudSAKeyDirect",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:DescribeKey"],
      "Resource": ${cmk_arns}
    },
    {
      "Sid": "PullECR",
      "Effect": "Allow",
      "Action": ["ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
      "Resource": "*"
    },
    {
      "Sid": "Logs",
      "Effect": "Allow",
      "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:${AWS_REGION}:${AWS_ACCOUNT}:log-group:/quill/*"
    }
  ]
}
EOF
)

  if aws iam get-role --role-name "$role_name" >/dev/null 2>&1; then
    log "  role $role_name already exists"
  else
    log "  creating role $role_name"
    if [ $DRY_RUN -eq 0 ]; then
      aws iam create-role --role-name "$role_name" \
        --assume-role-policy-document "$trust_doc" \
        --description "Quill enclave EC2 host role (us-west-2 multi-cloud failover)"
    fi
  fi

  log "  attaching/updating inline policy"
  if [ $DRY_RUN -eq 0 ]; then
    aws iam put-role-policy --role-name "$role_name" \
      --policy-name "${PROJECT_TAG}-policy" \
      --policy-document "$policy_doc"
  fi

  if aws iam get-instance-profile --instance-profile-name "$profile_name" >/dev/null 2>&1; then
    log "  instance profile $profile_name already exists"
  else
    log "  creating instance profile $profile_name"
    if [ $DRY_RUN -eq 0 ]; then
      aws iam create-instance-profile --instance-profile-name "$profile_name"
      aws iam add-role-to-instance-profile --instance-profile-name "$profile_name" --role-name "$role_name"
    fi
  fi

  # Attach AmazonSSMManagedInstanceCore so SSM Session Manager + Run
  # Command work on the bootstrapped instances. Without this the SSM
  # agent (preinstalled on AL2023) can't register with the SSM
  # endpoint, and we can't tail /var/log/quill-bootstrap.log without
  # a key pair / EC2 Instance Connect dance. attach-role-policy is
  # idempotent; AWS no-ops if the policy is already attached.
  log "  attaching AmazonSSMManagedInstanceCore for SSM access"
  if [ $DRY_RUN -eq 0 ]; then
    aws iam attach-role-policy --role-name "$role_name" \
      --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore >/dev/null
  fi
}

# ─── Phase: OIDC (GitHub Actions deployer role) ────────────────────────────
# Lets .github/workflows/deploy-enclave-aws.yml authenticate to AWS via
# OIDC (no static keys checked into the repo / GHA secrets). Sets up:
#   1. The IAM OIDC identity provider for token.actions.githubusercontent.com
#   2. The role quill-enclave-github-deployer with a trust policy that
#      restricts AssumeRole to the Lore-Hex/quill-cloud-proxy repo on main.
#   3. An attached policy granting ECR push + ASG instance-refresh
#      (the workflow's only AWS responsibilities for now).
phase_oidc() {
  log "=== phase: oidc ==="
  local oidc_url="token.actions.githubusercontent.com"
  local oidc_provider_arn="arn:aws:iam::${AWS_ACCOUNT}:oidc-provider/${oidc_url}"
  local role_name="${PROJECT_TAG}-github-deployer"
  local repo_path="${GITHUB_REPO_PATH:-Lore-Hex/quill-cloud-proxy}"

  # 1. OIDC identity provider
  if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$oidc_provider_arn" \
       >/dev/null 2>&1; then
    log "  OIDC provider already exists"
  else
    log "  creating OIDC provider for $oidc_url"
    if [ $DRY_RUN -eq 0 ]; then
      # Thumbprint is GitHub's well-known cert thumbprint as of 2024.
      # If GitHub rotates, this needs updating; aws-actions/configure-aws-credentials
      # documents the current thumbprint.
      aws iam create-open-id-connect-provider \
        --url "https://${oidc_url}" \
        --client-id-list "sts.amazonaws.com" \
        --thumbprint-list "6938fd4d98bab03faadb97b34396831e3780aea1" \
                         "1c58a3a8518e8759bf075b76b750d4f2df264fcd"
    fi
  fi

  # 2. Role with GitHub-specific trust policy
  local trust_doc
  trust_doc=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "${oidc_provider_arn}"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "${oidc_url}:aud": "sts.amazonaws.com"
        },
        "StringLike": {
          "${oidc_url}:sub": "repo:${repo_path}:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF
)

  # 3. Tight policy: only the operations the build+push + rollout workflow needs.
  # The rollout job runs phase_compute, which creates a new launch-template
  # version and keeps the NLB/TG/ASG wiring idempotently current before
  # starting the instance refresh. Keep this scoped to the one project tag's
  # resources where AWS supports resource-level permissions; Describe APIs and
  # CreateLaunchTemplateVersion still require "*".
  local policy_doc
  policy_doc=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ECRPush",
      "Effect": "Allow",
      "Action": [
        "ecr:GetAuthorizationToken",
        "ecr:BatchCheckLayerAvailability",
        "ecr:BatchGetImage",
        "ecr:InitiateLayerUpload",
        "ecr:UploadLayerPart",
        "ecr:CompleteLayerUpload",
        "ecr:PutImage",
        "ecr:DescribeImages"
      ],
      "Resource": [
        "arn:aws:ecr:${AWS_REGION}:${AWS_ACCOUNT}:repository/${ECR_REPO_NAME}",
        "arn:aws:ecr:${AWS_REGION}:${AWS_ACCOUNT}:repository/${PARENT_ECR_REPO_NAME}",
        "arn:aws:ecr:${AWS_REGION}:${AWS_ACCOUNT}:repository/${PARENT_PUMP_ECR_REPO_NAME}",
        "*"
      ]
    },
    {
      "Sid": "ComputeRead",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeLaunchTemplates",
        "ec2:DescribeLaunchTemplateVersions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeImages",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeListeners",
        "ssm:GetParameter",
        "iam:GetInstanceProfile"
      ],
      "Resource": "*"
    },
    {
      "Sid": "LaunchTemplateRollout",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateLaunchTemplate",
        "ec2:CreateLaunchTemplateVersion",
        "ec2:ModifyLaunchTemplate",
        "ec2:RunInstances",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PassEnclaveInstanceRole",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::${AWS_ACCOUNT}:role/${PROJECT_TAG}-role",
      "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    },
    {
      "Sid": "LoadBalancerRollout",
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:CreateLoadBalancer",
        "elasticloadbalancing:CreateTargetGroup",
        "elasticloadbalancing:ModifyTargetGroupAttributes",
        "elasticloadbalancing:CreateListener",
        "elasticloadbalancing:AddTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ASGRefresh",
      "Effect": "Allow",
      "Action": [
        "autoscaling:CreateAutoScalingGroup",
        "autoscaling:UpdateAutoScalingGroup",
        "autoscaling:StartInstanceRefresh",
        "autoscaling:DescribeAutoScalingGroups",
        "autoscaling:DescribeInstanceRefreshes"
      ],
      "Resource": "*"
    }
  ]
}
EOF
)

  if aws iam get-role --role-name "$role_name" >/dev/null 2>&1; then
    log "  role $role_name already exists; refreshing trust + policy"
    if [ $DRY_RUN -eq 0 ]; then
      aws iam update-assume-role-policy --role-name "$role_name" \
        --policy-document "$trust_doc"
    fi
  else
    log "  creating role $role_name"
    if [ $DRY_RUN -eq 0 ]; then
      aws iam create-role --role-name "$role_name" \
        --assume-role-policy-document "$trust_doc" \
        --description "GitHub Actions deployer for the AWS Nitro enclave (OIDC-authenticated, restricted to ${repo_path}@main)"
    fi
  fi
  if [ $DRY_RUN -eq 0 ]; then
    aws iam put-role-policy --role-name "$role_name" \
      --policy-name "${PROJECT_TAG}-github-deployer-policy" \
      --policy-document "$policy_doc"
    log "  role ARN: arn:aws:iam::${AWS_ACCOUNT}:role/${role_name}"
  fi
}

# ─── Phase: KMS ────────────────────────────────────────────────────────────
phase_kms() {
  log "=== phase: kms ==="
  local alias_name="alias/${PROJECT_TAG}-cmk"

  # Look up by alias. KMS CMKs can't be looked up by name directly.
  local existing
  existing=$(aws kms list-aliases --region "$AWS_REGION" \
    --query "Aliases[?AliasName=='${alias_name}'].TargetKeyId" \
    --output text 2>/dev/null || echo "")
  if [ -n "$existing" ] && [ "$existing" != "None" ]; then
    log "  KMS CMK $alias_name already exists (key id: $existing)"
    return
  fi

  log "  creating KMS CMK $alias_name"
  if [ $DRY_RUN -eq 0 ]; then
    local key_id
    key_id=$(aws kms create-key \
      --description "Quill enclave envelope-wrap CMK (wraps GCP SA key + BYOK envelopes for the AWS-side Nitro enclave)" \
      --tags TagKey=Project,TagValue="$PROJECT_TAG" \
      --region "$AWS_REGION" \
      --query KeyMetadata.KeyId --output text)
    aws kms create-alias --alias-name "$alias_name" --target-key-id "$key_id" --region "$AWS_REGION"
    log "  created CMK $key_id aliased to $alias_name"
  fi
}

# ─── Phase: Network ────────────────────────────────────────────────────────
phase_network() {
  log "=== phase: network ==="
  # Use default VPC if present; otherwise create a dedicated one. For
  # most accounts the default VPC has subnets in every AZ already, which
  # is what we want for ASG multi-AZ placement.
  local vpc_id
  vpc_id=$(aws ec2 describe-vpcs --region "$AWS_REGION" \
    --filters Name=isDefault,Values=true \
    --query 'Vpcs[0].VpcId' --output text)
  if [ -z "$vpc_id" ] || [ "$vpc_id" = "None" ]; then
    log "  no default VPC; creating $PROJECT_TAG-vpc (TODO: implement)"
    log "  (skipping for now — default VPC is fine for v1)"
    return
  fi
  log "  using default VPC $vpc_id"

  local sg_name="${PROJECT_TAG}-sg"
  local sg_id
  sg_id=$(aws ec2 describe-security-groups --region "$AWS_REGION" \
    --filters "Name=vpc-id,Values=$vpc_id" "Name=group-name,Values=$sg_name" \
    --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || echo "")
  if [ -n "$sg_id" ] && [ "$sg_id" != "None" ]; then
    log "  security group $sg_name already exists ($sg_id)"
  else
    log "  creating security group $sg_name in $vpc_id"
    if [ $DRY_RUN -eq 0 ]; then
      sg_id=$(aws ec2 create-security-group --region "$AWS_REGION" \
        --group-name "$sg_name" \
        --description "Quill enclave (NLB target on :443; no SSH)" \
        --vpc-id "$vpc_id" \
        --query GroupId --output text)
      # Allow 443 inbound from anywhere (NLB passthrough). No SSH (22).
      aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
        --group-id "$sg_id" \
        --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null
      log "  created $sg_id"
    fi
  fi

  # NLB sends both health checks and (in instance-target mode with
  # preserve_client_ip=false) data-plane traffic FROM IPs in the VPC
  # CIDR. The TG health check probes :8443 (parent's FastAPI /health)
  # and the listener forwards :443 → :8444 (parent-pump's TCP→vsock
  # forwarder). Both ports have to be reachable from VPC CIDR or the
  # NLB sees the instance as unhealthy and drops it.
  #
  # We deliberately do NOT open these to 0.0.0.0/0 — the NLB is the
  # only thing that should ever speak to :8443/:8444 directly. Public
  # traffic terminates TLS inside the enclave via :443 → :8444 →
  # vsock, so opening :8444 publicly would skip TLS entirely.
  if [ -n "$sg_id" ] && [ "$sg_id" != "None" ] && [ $DRY_RUN -eq 0 ]; then
    local vpc_cidr
    vpc_cidr=$(aws ec2 describe-vpcs --region "$AWS_REGION" \
      --vpc-ids "$vpc_id" --query "Vpcs[0].CidrBlock" --output text)
    for port in 8443 8444; do
      if aws ec2 describe-security-groups --region "$AWS_REGION" \
           --group-ids "$sg_id" \
           --query "SecurityGroups[0].IpPermissions[?FromPort==\`$port\`].IpRanges[?CidrIp=='$vpc_cidr']" \
           --output text 2>/dev/null | grep -q "$vpc_cidr"; then
        log "  $sg_name already allows :$port from $vpc_cidr"
      else
        log "  authorizing :$port from $vpc_cidr (NLB health check + data plane)"
        aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
          --group-id "$sg_id" \
          --protocol tcp --port "$port" --cidr "$vpc_cidr" >/dev/null \
          || log "    (rule may already exist; non-fatal)"
      fi
    done
  fi
}

# ─── Phase: ECR ────────────────────────────────────────────────────────────
phase_ecr() {
  log "=== phase: ecr ==="
  if aws ecr describe-repositories --region "$AWS_REGION" \
       --repository-names "$ECR_REPO_NAME" >/dev/null 2>&1; then
    log "  ECR repo $ECR_REPO_NAME already exists"
    return
  fi
  log "  creating ECR repo $ECR_REPO_NAME"
  if [ $DRY_RUN -eq 0 ]; then
    aws ecr create-repository --region "$AWS_REGION" \
      --repository-name "$ECR_REPO_NAME" \
      --image-tag-mutability IMMUTABLE \
      --image-scanning-configuration scanOnPush=true \
      --tags Key=Project,Value="$PROJECT_TAG" >/dev/null
    log "  ECR URI: ${AWS_ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com/${ECR_REPO_NAME}"
  fi
}

# ─── Phase: Compute (Launch Template + ASG + NLB + parent + enclave) ─────
resolve_parent_image() {
  local repo="$1" prefix="$2" approved_digest="$3"
  local selector digest tag
  if [ -n "$approved_digest" ]; then
    [[ "$approved_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
      log "  ERROR: invalid approved parent image digest for $repo"
      return 1
    }
    selector="imageDigest=$approved_digest"
  else
    tag=$(latest_ecr_tag "$repo" "$prefix") || return 1
    [ -n "$tag" ] && [ "$tag" != None ] || {
      log "  ERROR: no parent image found in ECR $repo"
      return 1
    }
    selector="imageTag=$tag"
  fi
  digest=$(aws ecr describe-images --region "$AWS_REGION" --repository-name "$repo" \
    --image-ids "$selector" --query 'imageDetails[0].imageDigest' --output text) || return 1
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    log "  ERROR: ECR did not return an immutable parent digest for $repo"
    return 1
  }
  [ -z "$approved_digest" ] || [ "$digest" = "$approved_digest" ] || {
    log "  ERROR: approved parent image differs from ECR for $repo"
    return 1
  }
  printf '%s.dkr.ecr.%s.amazonaws.com/%s@%s\n' "$AWS_ACCOUNT" "$AWS_REGION" "$repo" "$digest"
}

phase_compute() {
  log "=== phase: compute ==="
  log "  prerequisites: signed CI-built EIF published in both regional buckets"
  log "  prerequisites: ECR has the parent image (parent/Dockerfile.parent)"
  log "  prerequisites: IAM role + KMS CMK + security group provisioned"
  log "  prerequisites: Service Quotas approved m5.xlarge to >= ASG_MAX"

  # Resolve everything we need from earlier phases. Each lookup fails
  # the run early if a prereq is missing — better than producing a
  # half-wired ASG.
  local parent_image parent_digest="${AWS_PARENT_IMAGE_DIGEST:-}"
  local bootstrap_mode="${AWS_BOOTSTRAP_MODE:-v2-only}" bootstrap_key
  bootstrap_key=$(python3 "$SCRIPT_DIR/aws_kms_admission.py" parent-key \
    --region "$AWS_REGION" --mode "$bootstrap_mode")
  if [ "$bootstrap_mode" != legacy ] && [ -z "$parent_digest" ]; then
    log "  ERROR: attested bootstrap requires an explicitly reviewed AWS_PARENT_IMAGE_DIGEST"
    return 1
  fi
  if [ -n "$parent_digest" ] && ! [[ "$parent_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    log "  ERROR: AWS_PARENT_IMAGE_DIGEST must be an immutable SHA256 digest"
    return 1
  fi
  if [ "$AWS_ACCOUNT" != "330422590279" ] || [ -z "$AWS_EIF_MANIFEST" ] || [ -z "$AWS_EIF_SIGNATURE" ] || [ -z "$AWS_EIF_SOURCE_COMMIT" ]; then
    log "  ERROR: compute requires the approved AWS account and signed CI manifest, signature and source commit"
    return 1
  fi
  if [ "$CANDIDATE_TEMPLATE_ONLY" != 0 ] && [ "$CANDIDATE_TEMPLATE_ONLY" != 1 ]; then
    log "  ERROR: CANDIDATE_TEMPLATE_ONLY must be 0 or 1"
    return 1
  fi
  local verified_eif eif_sha eif_size eif_source eif_pcr0
  # No template or fleet changes before signed public and runtime admission.
  # check-ready is read-only and independently checks the shared rollout fence.
  if [ "$DRY_RUN" -eq 0 ]; then
    (cd "$SCRIPT_DIR/.." && python3 -m tools.aws_eif_admission check-ready \
      --manifest "$AWS_EIF_MANIFEST" --signature "$AWS_EIF_SIGNATURE" \
      --expected-source "$AWS_EIF_SOURCE_COMMIT")
  fi
  verified_eif=$(python3 "$SCRIPT_DIR/aws_eif_manifest.py" verify \
    --manifest "$AWS_EIF_MANIFEST" --signature "$AWS_EIF_SIGNATURE" \
    --expected-source "$AWS_EIF_SOURCE_COMMIT")
  read -r eif_sha eif_size eif_source eif_pcr0 < <(printf '%s' "$verified_eif" | python3 -c \
    'import json,sys; r=json.load(sys.stdin); print(r["eif_sha256"],r["eif_size_bytes"],r["source_commit"],r["measurements"]["PCR0"])')
  local eif_bucket="quill-enclave-eif-${AWS_REGION}-${AWS_ACCOUNT}"
  local eif_object_key="releases/${eif_source}/${eif_sha}/enclave.eif"
  local ami_id
  case "$AWS_REGION" in
    eu-west-1) ami_id="ami-00fcaf85b81e85b1d" ;;
    eu-west-3) ami_id="ami-07dcdf1066ae9dad3" ;;
    *) log "  ERROR: no reviewed, pinned Nitro host AMI for $AWS_REGION"; return 1 ;;
  esac
  # An authenticated manifest must not produce a template for a missing or
  # partially published EIF. S3's own checksum is over the uploaded bytes.
  local eif_head
  eif_head=$(aws s3api head-object --region "$AWS_REGION" --bucket "$eif_bucket" \
    --key "$eif_object_key" --checksum-mode ENABLED --output json)
  printf '%s' "$eif_head" | python3 -c \
    'import base64,json,sys; h=json.load(sys.stdin); assert h.get("ContentLength")==int(sys.argv[2]) and h.get("ChecksumSHA256")==base64.b64encode(bytes.fromhex(sys.argv[1])).decode(), "published EIF checksum/size mismatch"' \
    "$eif_sha" "$eif_size"
  log "  verified EIF: s3://${eif_bucket}/${eif_object_key} PCR0=${eif_pcr0}"

  parent_image=$(resolve_parent_image "$PARENT_ECR_REPO_NAME" "parent-aws-release-" "$parent_digest")
  log "  parent image:  ${parent_image}"

  # The parent-pump is the Go replacement for the Python TCP pump on
  # the data path. It runs as a separate small (~3.5 MB) container on
  # the host alongside the Python parent. The Python parent handles
  # /admin, /trust, /health, and the bootstrap RPC server (all off the
  # data path). The Go binary handles the TCP-to-vsock pump where
  # latency matters.
  local parent_pump_image
  parent_pump_image=$(resolve_parent_image "$PARENT_PUMP_ECR_REPO_NAME" "parent-pump-aws-release-" "${AWS_PARENT_PUMP_IMAGE_DIGEST:-}")
  log "  pump image:    ${parent_pump_image}"

  local sg_id
  sg_id=$(aws ec2 describe-security-groups --region "$AWS_REGION" \
    --filters "Name=group-name,Values=${PROJECT_TAG}-sg" \
    --query "SecurityGroups[0].GroupId" --output text 2>/dev/null)
  if [ -z "$sg_id" ] || [ "$sg_id" = "None" ]; then
    log "  ERROR: security group ${PROJECT_TAG}-sg not found; run phase network first"
    return 1
  fi

  local vpc_id subnet_ids
  vpc_id=$(aws ec2 describe-security-groups --region "$AWS_REGION" \
    --group-ids "$sg_id" --query "SecurityGroups[0].VpcId" --output text)
  # Public subnets only. Enclave hosts have no NAT of their own: they get a
  # public IP from the subnet and egress through the internet gateway, the
  # way eu-west-1 has always run. Picking every subnet in the VPC put Paris's
  # hosts into the two tr-eu-private-* subnets that aws-private-egress.sh
  # created for App Runner, which made two NAT gateways ($76/mo) load-bearing
  # for hosts that never needed them (2026-09).
  subnet_ids=$(aws ec2 describe-subnets --region "$AWS_REGION" \
    --filters "Name=vpc-id,Values=${vpc_id}" "Name=map-public-ip-on-launch,Values=true" \
    --query "Subnets[].SubnetId" --output text | tr '\t' ',')
  log "  VPC: $vpc_id  subnets: $subnet_ids"

  local instance_profile_name="${PROJECT_TAG}-instance-profile"
  if ! aws iam get-instance-profile --instance-profile-name "$instance_profile_name" \
       >/dev/null 2>&1; then
    log "  ERROR: instance profile $instance_profile_name not found; run phase iam first"
    return 1
  fi

  log "  pinned AL2023 AMI: $ami_id; host Nitro CLI: 1.5.0-0.amzn2023"

  # Build the user-data script. This runs on every fresh EC2 boot.
  # The script:
  #   1. Installs Nitro Enclaves CLI + Docker
  #   2. Configures the enclave allocator (CPU + memory)
  #   3. Logs in to ECR
  #   4. Pulls + runs the parent container (FastAPI + TCP pump + bootstrap RPC)
  #   5. Downloads the CI-built EIF, verifies bytes, runs the enclave
  #
  # The parent container is started with --network host so it can bind
  # 8443 (FastAPI) and 8444 (TCP pump) on the host's interfaces and reach
  # AF_VSOCK without a Docker bridge in the way.
  local user_data
  user_data=$(cat <<EOS
#!/bin/bash
set -euxo pipefail
exec > >(tee -a /var/log/quill-bootstrap.log) 2>&1

# Patch the host trust store even when the launch template still pins an older
# AL2023 AMI. ALAS2023-2026-3337 removes the compromised CA trust paths.
dnf update -y ca-certificates awscli-2 --releasever=2023.12.20261028
# The packaged AWS CLI has an independent CA bundle, even in 2.38.0.
# Use the patched system bundle for bootstrap and later operator commands.
export AWS_CA_BUNDLE=/etc/pki/tls/certs/ca-bundle.crt
aws configure set ca_bundle /etc/pki/tls/certs/ca-bundle.crt
sudo -Hu ec2-user aws configure set ca_bundle /etc/pki/tls/certs/ca-bundle.crt

# 1. Nitro Enclaves CLI + Docker
dnf install -y aws-nitro-enclaves-cli-1.5.0-0.amzn2023 docker --releasever=2023.12.20261028
test "\$(nitro-cli --version)" = "Nitro CLI 1.5.0"
usermod -aG ne ec2-user
usermod -aG docker ec2-user

# 2. Allocator: 2 vCPU + 4 GB for the enclave; rest stays with the host.
# m5.xlarge has 4 vCPU + 16 GiB so the host gets 2 vCPU + ~12 GiB.
sed -i 's/^cpu_count: .*/cpu_count: 2/' /etc/nitro_enclaves/allocator.yaml
sed -i 's/^memory_mib: .*/memory_mib: 4096/' /etc/nitro_enclaves/allocator.yaml

systemctl enable --now docker
systemctl enable --now nitro-enclaves-allocator.service

# 2b. vsock-proxy daemon — provides outbound network for the enclave.
# Nitro Enclaves have no NIC; every outbound HTTPS call from inside
# the enclave must travel via vsock to a parent-side proxy that does
# the real DNS+TCP. AWS ships vsock-proxy with aws-nitro-enclaves-cli
# (already installed above). It reads /etc/nitro_enclaves/vsock-proxy.yaml
# for the host allowlist; we need an entry per upstream the enclave
# dials.
#
# This list MUST stay in lockstep with awsProviderTunnels in
# enclave-go/internal/llm/http_client_aws.go. Adding a provider is
# a 2-line edit there + a 1-line yaml entry here. The enclave's
# vsockhttp.Transport fails closed for unlisted hosts, so a missing
# yaml entry surfaces as UnconfiguredHostError on the first request
# rather than a cryptic timeout.
cat > /etc/nitro_enclaves/vsock-proxy.yaml <<'YAML'
allowlist:
  - {address: api.context.dev,               port: 443}
  - {address: api.nimbleway.com,             port: 443}
  # LLM provider direct-API endpoints (port assignments match
  # http_client_aws.go::awsProviderTunnels)
  - {address: api.anthropic.com,             port: 443}
  - {address: api.openai.com,                port: 443}
  - {address: api.cerebras.ai,               port: 443}
  - {address: api.deepseek.com,              port: 443}
  - {address: api.mistral.ai,                port: 443}
  - {address: api.moonshot.ai,               port: 443}
  - {address: generativelanguage.googleapis.com, port: 443}
  - {address: api.z.ai,                      port: 443}
  - {address: api.together.xyz,              port: 443}
  - {address: api.fireworks.ai,              port: 443}
  - {address: api.x.ai,                      port: 443}
  - {address: api.novita.ai,                 port: 443}
  - {address: api.redpill.ai,                port: 443}
  - {address: api.siliconflow.com,           port: 443}
  - {address: inference.tinfoil.sh,          port: 443}
  # Chutes discovery and ciphertext relay. TLS still terminates inside the
  # enclave and application payloads are additionally encrypted to the
  # attested GPU instance.
  - {address: llm.chutes.ai,                 port: 443}
  - {address: api.chutes.ai,                 port: 443}
  # ATTESTATION SIDECAR egress. The enclave has NO network and NO DNS: every
  # outbound host must be listed here AND given a write_vsock_unit below, or
  # the sidecar dies with 'lookup <host> on [::1]:53: cannot assign requested
  # address' and takes the enclave down with it. inference.tinfoil.sh above is
  # the DATA path; these are the VERIFICATION path and are separate.
  - {address: api-github-proxy.tinfoil.sh, port: 443}
  # Rest of the tinfoil verification path. A unit without a matching
  # address entry here is silently refused by vsock-proxy itself.
  - {address: gh-attestation-proxy.tinfoil.sh, port: 443}
  - {address: kds-proxy.tinfoil.sh,            port: 443}
  # Chutes verification-only egress. These hosts receive TDX collateral
  # requests and signed GPU attestation evidence, never prompts or outputs.
  - {address: api.trustedservices.intel.com,    port: 443}
  - {address: nras.attestation.nvidia.com,      port: 443}
  # Makora inference. enclave-go/internal/llm/http_client_aws.go maps this
  # host to vsock 8029, so without both the address entry and the unit
  # below every Makora request from the enclave fails to connect.
  - {address: inference.makora.com,            port: 443}
  - {address: tuf-repo-cdn.sigstore.dev, port: 443}
  - {address: rekor.sigstore.dev,        port: 443}
  - {address: cdn.confidential.cloud,    port: 443}
  - {address: api.github.com,            port: 443}
  - {address: tuf-repo.github.com,       port: 443}
  - {address: api.venice.ai,                 port: 443}
  # 2026-05-11 batch (parasail / lightning / gmi). All OpenAI-compatible.
  - {address: api.parasail.io,               port: 443}
  - {address: lightning.ai,                  port: 443}
  - {address: api.gmi-serving.com,           port: 443}
  - {address: api.deepinfra.com,             port: 443}
  - {address: api.tokenfactory.nebius.com,   port: 443}
  - {address: api.minimax.io,                port: 443}
  - {address: api.friendli.ai,               port: 443}
  - {address: inference.baseten.co,          port: 443}
  - {address: tinker.thinkingmachines.dev,  port: 443}
  - {address: pass.wafer.ai,                 port: 443}
  - {address: api.inference.crusoecloud.com, port: 443}
  - {address: openrouter.ai,                  port: 443}
  - {address: ws-el6e4bpnggpx7g88.eu-central-1.maas.aliyuncs.com, port: 443}
  - {address: trustedrouter-foundry-eastus2.openai.azure.com, port: 443}
  - {address: trustedrouter-foundry-eastus2.services.ai.azure.com, port: 443}
  # Provider-owned endpoints verified against their authenticated /models and
  # /chat/completions APIs on 2026-08-22. tools/test_vsock_port_map.py derives
  # the required hosts from internal/directproviders and enforces lockstep.
  - {address: api.nextbit256.com,             port: 443}
  - {address: eu.api.nextbit256.com,          port: 443}
  - {address: api.aionlabs.ai,                port: 443}
  - {address: api.sambanova.ai,               port: 443}
  - {address: api.inceptionlabs.ai,           port: 443}
  - {address: api.akashml.com,                port: 443}
  - {address: api.arcee.ai,                   port: 443}
  - {address: api.upstage.ai,                 port: 443}
  - {address: api.reka.ai,                    port: 443}
  - {address: api.sailresearch.com,           port: 443}
  - {address: mancer.tech,                    port: 443}
  - {address: abliterate.ai,                  port: 443}
  - {address: api.meta.ai,                    port: 443}
  - {address: api.intelligence.io.solutions,  port: 443}
  - {address: api.scaleway.ai,                 port: 443}
  - {address: api.featherless.ai,              port: 443}
  - {address: api.jina.ai,                     port: 443}
  - {address: api.sakana.ai,                   port: 443}
  - {address: integrate.api.nvidia.com,         port: 443}
  - {address: api.inference.wandb.ai,           port: 443}
  - {address: inference.api.nscale.com,         port: 443}
  - {address: api.regolo.ai,                   port: 443}
  - {address: api.lyceum.technology,            port: 443}
  - {address: bedrock-mantle.us-east-1.api.aws,  port: 443}
  - {address: bedrock-runtime.us-east-1.amazonaws.com, port: 443}
  - {address: bedrock.us-east-1.amazonaws.com, port: 443}
  - {address: bedrock.us-east-2.amazonaws.com, port: 443}
  - {address: bedrock.us-west-2.amazonaws.com, port: 443}
  - {address: api.elevenlabs.io,                port: 443}
  - {address: api.fish.audio,                port: 443}
  - {address: models.relace.ai,              port: 443}
  - {address: api.xiaomimimo.com,            port: 443}
  - {address: api.telnyx.com,                port: 443}
  - {address: inference.do-ai.run,           port: 443}
  - {address: api.inceptron.io,              port: 443}
  - {address: api.morphllm.com,              port: 443}
  - {address: api.atlascloud.ai,             port: 443}
  - {address: vanchin.streamlake.ai,         port: 443}
  - {address: inference.pearlresearch.ai,    port: 443}
  - {address: api.engy.ai,                   port: 443}
  - {address: api.stepfun.ai,                port: 443}
  - {address: api.voyageai.com,              port: 443}
  - {address: router-api.0g.ai,              port: 443}
  - {address: eastus2.tts.speech.microsoft.com,  port: 443}
  - {address: llm.eu.greenference.com,          port: 443}
  - {address: api.hixtube.com,                  port: 443}
  - {address: inference.muna.ai,                  port: 443}
  - {address: inference.negbeta.com,              port: 443}
  - {address: api.lyber.ai,              port: 443}
  - {address: api.abliteration.ai,                port: 443}
  - {address: inference.coralbricks.ai,        port: 443}
  - {address: ctf.armet.ai,                    port: 443}
  - {address: api.inference.boundless.network, port: 443}
  - {address: zro.moonmath.ai,                  port: 443}
  - {address: api.system1models.ai,              port: 443}
  - {address: api.privatemode.ai,              port: 443}
  - {address: enclave.trymaple.ai,             port: 443}
  - {address: raw.githubusercontent.com,       port: 443}
  - {address: kdsintf.amd.com,                 port: 443}
  - {address: certificates.trustedservices.intel.com, port: 443}
  - {address: api.confidential.ai,             port: 443}
  - {address: api.scaledown.xyz,               port: 443}
  - {address: api.scaledown.ai,                port: 443}
  - {address: api.perplexity.ai,                port: 443}
  - {address: api.krea.ai,                      port: 443}
  - {address: api.vultrinference.com,           port: 443}
  - {address: router.huggingface.co,             port: 443}
  - {address: ai-gateway.vercel.sh,              port: 443}
  - {address: api.typesafe.ai,                   port: 443}
  - {address: wharf.neurometric.ai,               port: 443}
  - {address: api.telluvian.ai,                  port: 443}
  - {address: api.darkbloom.dev,                port: 443}
  - {address: qianfan.baidubce.com,             port: 443}
  - {address: design-api.sourceful.com,         port: 443}
  - {address: fal.run,                          port: 443}
  - {address: ark.ap-southeast.bytepluses.com,  port: 443}
  - {address: ark-acg-ap-southeast-1.tos-ap-southeast-1.volces.com, port: 443}
  - {address: tokenhub-intl.tencentcloudmaas.com, port: 443}
  - {address: queue.fal.run,                    port: 443}
  # GCP cross-cloud APIs — auth + Spanner + Bigtable + GCS (ACME cache)
  # + KMS (BYOK envelope-unwrap when an AWS-side request lands with a
  # customer-provided GCP-KMS-wrapped envelope).
  - {address: oauth2.googleapis.com,         port: 443}
  - {address: spanner.googleapis.com,        port: 443}
  - {address: bigtable.googleapis.com,       port: 443}
  - {address: bigtableadmin.googleapis.com,  port: 443}
  - {address: storage.googleapis.com,        port: 443}
  - {address: cloudkms.googleapis.com,       port: 443}
  # DNS-01 ACME renewal path. trustedrouter.com is authoritative in Cloud
  # DNS, so dns.googleapis.com is what makes renewal independent of whichever
  # backend Let's Encrypt dials. Cloudflare stays allowlisted for the older
  # provider, but is vestigial: quill/cloudflare-api-token has never been
  # provisioned. Port assignments below mirror dns01Tunnels exactly.
  - {address: api.cloudflare.com,                 port: 443}
  - {address: acme-v02.api.letsencrypt.org,       port: 443}
  - {address: acme-staging-v02.api.letsencrypt.org, port: 443}
  - {address: dns.googleapis.com,                 port: 443}
  - {address: dns.google,                         port: 443}
  - {address: cloudflare-dns.com,                 port: 443}
  # TR control plane (key lookup, settle, byok unwrap). Matches the
  # tunnel list in enclave-go/internal/trustedrouter/http_client_aws.go.
  - {address: trustedrouter.com,             port: 443}
YAML

# Start one vsock-proxy process per upstream port. Each listens on
# (CID 3, vsock_port) and forwards to (host, 443). We use a systemd
# template unit instance-per-port so each is independently restarted
# if it dies. Port assignments mirror awsProviderTunnels.
mkdir -p /etc/systemd/system

# Generate one static systemd unit per (port, host) pair so each is
# independently restartable. We avoid @.service template units
# because their ExecStart can't easily encode a per-instance
# upstream host without shell-parsing the instance name; static
# units keep the systemd journal output readable too.
write_vsock_unit() {
  local port="\$1"
  local host="\$2"
  local svc="quill-vsock-proxy-\${port}.service"
  # Refuse to reuse a port. Two calls with the same port render the SAME unit
  # file, so the second silently overwrites the first and one upstream becomes
  # unreachable. Worse, the trailing \`systemctl enable --now\` does NOT restart
  # an already-running service, so the unit file on disk and the running
  # process disagree until something restarts it — and which upstream is broken
  # then depends on restart history. This shipped: 8042 was assigned to both
  # api-github-proxy.tinfoil.sh and a MaaS host.
  if [ -e "/run/quill-vsock-ports/\${port}" ]; then
    echo "FATAL: vsock port \${port} is already assigned to \$(cat "/run/quill-vsock-ports/\${port}"); refusing to overwrite it with \${host}" >&2
    exit 1
  fi
  mkdir -p /run/quill-vsock-ports
  printf '%s' "\${host}" > "/run/quill-vsock-ports/\${port}"
  cat > "/etc/systemd/system/\${svc}" <<UNIT
[Unit]
Description=Quill Nitro vsock-proxy: vsock CID-LOCAL:\${port} -> \${host}:443
After=nitro-enclaves-allocator.service network-online.target
Wants=nitro-enclaves-allocator.service network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/vsock-proxy \${port} \${host} 443 --config /etc/nitro_enclaves/vsock-proxy.yaml
Restart=on-failure
RestartSec=2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT
  systemctl enable --now "\${svc}" || echo "  WARN: failed to start \${svc} (continuing)"
}

systemctl daemon-reload

# Pairs MUST match http_client_aws.go::awsProviderTunnels exactly.
# Adding a provider = 1 line here + 1 line in awsProviderTunnels.
write_vsock_unit 8003 api.anthropic.com
write_vsock_unit 8138 api.context.dev
write_vsock_unit 8144 api.nimbleway.com
write_vsock_unit 8004 api.openai.com
write_vsock_unit 8005 api.cerebras.ai
write_vsock_unit 8006 api.deepseek.com
write_vsock_unit 8007 api.mistral.ai
write_vsock_unit 8008 api.moonshot.ai
write_vsock_unit 8009 generativelanguage.googleapis.com
write_vsock_unit 8010 api.z.ai
write_vsock_unit 8011 api.together.xyz
write_vsock_unit 8012 api.fireworks.ai
write_vsock_unit 8013 api.x.ai
write_vsock_unit 8014 api.novita.ai
write_vsock_unit 8015 api.redpill.ai
write_vsock_unit 8016 api.siliconflow.com
write_vsock_unit 8017 inference.tinfoil.sh
write_vsock_unit 8042 api-github-proxy.tinfoil.sh
write_vsock_unit 8043 tuf-repo-cdn.sigstore.dev
write_vsock_unit 8044 rekor.sigstore.dev
write_vsock_unit 8045 gh-attestation-proxy.tinfoil.sh
write_vsock_unit 8046 kds-proxy.tinfoil.sh
write_vsock_unit 8148 cdn.confidential.cloud
write_vsock_unit 8149 api.github.com
write_vsock_unit 8150 tuf-repo.github.com
write_vsock_unit 8018 api.venice.ai
write_vsock_unit 8019 api.parasail.io
write_vsock_unit 8020 lightning.ai
write_vsock_unit 8021 api.gmi-serving.com
write_vsock_unit 8022 api.deepinfra.com
write_vsock_unit 8023 api.tokenfactory.nebius.com
write_vsock_unit 8024 api.minimax.io
write_vsock_unit 8025 api.friendli.ai
write_vsock_unit 8026 inference.baseten.co
write_vsock_unit 8039 tinker.thinkingmachines.dev
write_vsock_unit 8027 pass.wafer.ai
write_vsock_unit 8028 api.inference.crusoecloud.com
write_vsock_unit 8041 openrouter.ai
write_vsock_unit 8047 ws-el6e4bpnggpx7g88.eu-central-1.maas.aliyuncs.com
write_vsock_unit 8053 trustedrouter-foundry-eastus2.openai.azure.com
write_vsock_unit 8054 trustedrouter-foundry-eastus2.services.ai.azure.com
write_vsock_unit 8055 api.nextbit256.com
write_vsock_unit 8114 eu.api.nextbit256.com
write_vsock_unit 8056 api.aionlabs.ai
write_vsock_unit 8057 api.sambanova.ai
write_vsock_unit 8058 api.inceptionlabs.ai
write_vsock_unit 8059 api.akashml.com
write_vsock_unit 8060 api.arcee.ai
write_vsock_unit 8061 api.upstage.ai
write_vsock_unit 8062 api.reka.ai
write_vsock_unit 8063 api.sailresearch.com
write_vsock_unit 8064 mancer.tech
write_vsock_unit 8105 abliterate.ai
write_vsock_unit 8107 api.meta.ai
write_vsock_unit 8065 api.intelligence.io.solutions
write_vsock_unit 8066 api.scaleway.ai
write_vsock_unit 8067 api.featherless.ai
write_vsock_unit 8068 api.jina.ai
write_vsock_unit 8070 api.sakana.ai
write_vsock_unit 8071 integrate.api.nvidia.com
write_vsock_unit 8072 api.inference.wandb.ai
write_vsock_unit 8073 inference.api.nscale.com
write_vsock_unit 8087 api.regolo.ai
write_vsock_unit 8103 api.lyceum.technology
write_vsock_unit 8116 bedrock-mantle.us-east-1.api.aws
write_vsock_unit 8132 bedrock-runtime.us-east-1.amazonaws.com
write_vsock_unit 8133 bedrock.us-east-1.amazonaws.com
write_vsock_unit 8134 bedrock.us-east-2.amazonaws.com
write_vsock_unit 8135 bedrock.us-west-2.amazonaws.com
write_vsock_unit 8108 llm.eu.greenference.com
write_vsock_unit 8117 api.hixtube.com
write_vsock_unit 8130 inference.muna.ai
write_vsock_unit 8137 inference.negbeta.com
write_vsock_unit 8143 api.lyber.ai
write_vsock_unit 8131 api.abliteration.ai
write_vsock_unit 8115 inference.coralbricks.ai
write_vsock_unit 8113 ctf.armet.ai
write_vsock_unit 8109 api.elevenlabs.io
write_vsock_unit 8145 api.fish.audio
write_vsock_unit 8147 models.relace.ai
write_vsock_unit 8118 api.xiaomimimo.com
write_vsock_unit 8119 api.telnyx.com
write_vsock_unit 8120 inference.do-ai.run
write_vsock_unit 8121 api.inceptron.io
write_vsock_unit 8122 api.morphllm.com
write_vsock_unit 8123 api.atlascloud.ai
write_vsock_unit 8124 vanchin.streamlake.ai
write_vsock_unit 8125 inference.pearlresearch.ai
write_vsock_unit 8126 api.engy.ai
write_vsock_unit 8127 api.stepfun.ai
write_vsock_unit 8128 api.voyageai.com
write_vsock_unit 8129 router-api.0g.ai
write_vsock_unit 8111 api.inference.boundless.network
write_vsock_unit 8112 zro.moonmath.ai
write_vsock_unit 8110 eastus2.tts.speech.microsoft.com
write_vsock_unit 8104 api.system1models.ai
write_vsock_unit 8100 api.privatemode.ai
write_vsock_unit 8136 enclave.trymaple.ai
write_vsock_unit 8146 raw.githubusercontent.com
write_vsock_unit 8101 kdsintf.amd.com
write_vsock_unit 8102 certificates.trustedservices.intel.com
write_vsock_unit 8085 api.confidential.ai
write_vsock_unit 8086 api.scaledown.xyz
write_vsock_unit 8142 api.scaledown.ai
write_vsock_unit 8074 api.perplexity.ai
write_vsock_unit 8075 api.krea.ai
write_vsock_unit 8076 api.vultrinference.com
write_vsock_unit 8077 api.darkbloom.dev
write_vsock_unit 8078 qianfan.baidubce.com
write_vsock_unit 8079 design-api.sourceful.com
write_vsock_unit 8080 fal.run
write_vsock_unit 8081 ark.ap-southeast.bytepluses.com
write_vsock_unit 8106 ark-acg-ap-southeast-1.tos-ap-southeast-1.volces.com
write_vsock_unit 8083 tokenhub-intl.tencentcloudmaas.com
write_vsock_unit 8084 queue.fal.run
write_vsock_unit 8082 router.huggingface.co
write_vsock_unit 8088 ai-gateway.vercel.sh
write_vsock_unit 8089 api.typesafe.ai
write_vsock_unit 8090 wharf.neurometric.ai
write_vsock_unit 8099 api.telluvian.ai
write_vsock_unit 8049 llm.chutes.ai
write_vsock_unit 8050 api.chutes.ai
write_vsock_unit 8051 api.trustedservices.intel.com
write_vsock_unit 8052 nras.attestation.nvidia.com
write_vsock_unit 8029 inference.makora.com
write_vsock_unit 8030 oauth2.googleapis.com
write_vsock_unit 8031 spanner.googleapis.com
write_vsock_unit 8032 bigtable.googleapis.com
write_vsock_unit 8033 bigtableadmin.googleapis.com
write_vsock_unit 8034 storage.googleapis.com
write_vsock_unit 8035 cloudkms.googleapis.com
# These four assignments MUST mirror enclavetls::dns01Tunnels exactly. A host
# in only one map is unreachable from the enclave even though both files look
# independently complete.
write_vsock_unit 8036 api.cloudflare.com
write_vsock_unit 8037 acme-v02.api.letsencrypt.org
write_vsock_unit 8038 acme-staging-v02.api.letsencrypt.org
write_vsock_unit 8069 dns.googleapis.com
write_vsock_unit 8140 dns.google
write_vsock_unit 8141 cloudflare-dns.com
# TR control plane (must match internal/trustedrouter/http_client_aws.go)
write_vsock_unit 8040 trustedrouter.com

systemctl daemon-reload

# 3. ECR login (uses the instance profile's IAM permissions)
aws ecr get-login-password --region ${AWS_REGION} \\
  | docker login --username AWS --password-stdin ${AWS_ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com

# 4a. Parent container (Python) — FastAPI on :8443 (/health, /admin/usage,
# /trust) + the explicitly staged bootstrap mode. NOT the data-path pump.
#
# Env vars consumed by quill_parent.config.Settings (env_prefix=QUILL_):
#   QUILL_AWS_REGION             — Secrets Manager + KMS region (us-west-2)
#   QUILL_BOOTSTRAP_SERVER=true  — opt-in flag; off in dev/tests
#   QUILL_SECRET_PREFIX          — defaults to "quill/" (matches sync-secrets-to-aws.sh)
#   QUILL_GCP_SA_KMS_ALIAS       — wraps the cross-cloud SA key
#   QUILL_TR_CONTROL_PLANE_BASE_URL — Passed through verbatim to the enclave
#                                    as trustedrouter_base_url. The AWS public
#                                    service is observer-only, so the canonical
#                                    billing authority is the safe default.
docker pull ${parent_image}
docker run -d --restart=always --name=quill-parent \\
  --network=host \\
  --device=/dev/vsock \\
  --security-opt seccomp=unconfined \\
  -e QUILL_BOOTSTRAP_SERVER=true \\
  -e QUILL_BOOTSTRAP_MODE=${bootstrap_mode} \\
  -e QUILL_BOOTSTRAP_V2_CMK_ARN=${bootstrap_key} \\
  -e QUILL_AWS_REGION=${AWS_REGION} \\
  -e QUILL_SECRET_PREFIX=quill/ \\
  -e QUILL_GCP_SA_KMS_ALIAS=alias/${PROJECT_TAG}-cmk \\
  -e QUILL_TR_CONTROL_PLANE_BASE_URL=${TR_CONTROL_PLANE_BASE_URL} \\
  ${parent_image}

# 4b. Parent-pump container (Go) — listens on TCP :8444 and forwards
# to the enclave's vsock listener (CID 16, port 8001). Replaces the
# Python tcp_relay.py on the data path: io.Copy between two net.Conns
# instead of asyncio buffer-copy + GIL overhead. Tiny scratch image.
docker pull ${parent_pump_image}
# --security-opt seccomp=unconfined is required for the Go vsock
# library: Docker's default seccomp profile rejects socket(AF_VSOCK)
# with EPERM in scratch-based images. (Python/glibc images get the
# same family allowed via libc internals, which is why the parent
# container — same default seccomp — binds vsock fine on the bootstrap
# server side.) Confirmed by stripping seccomp on a live instance:
# vsock.Dial then succeeded.
docker run -d --restart=always --name=quill-parent-pump \\
  --network=host \\
  --device=/dev/vsock \\
  --security-opt seccomp=unconfined \\
  -e QUILL_PUMP_LISTEN_ADDR=:8444 \\
  -e QUILL_PUMP_ENCLAVE_CID=16 \\
  -e QUILL_PUMP_ENCLAVE_PORT=8001 \\
  ${parent_pump_image}

# 5. Download the signed CI artifact. Never build an EIF on a serving host.
# The deployment authenticated the manifest; these exact bytes and size are
# pinned into the launch template. A failed read/check never starts the EIF.
mkdir -p /opt/quill
aws s3api get-object --region ${AWS_REGION} --bucket ${eif_bucket} \\
  --key ${eif_object_key} /opt/quill/enclave.eif.tmp >/dev/null
test "\$(stat -c %s /opt/quill/enclave.eif.tmp)" = "${eif_size}"
printf '%s  %s\\n' '${eif_sha}' /opt/quill/enclave.eif.tmp | sha256sum --check --strict
chmod 0600 /opt/quill/enclave.eif.tmp
mv /opt/quill/enclave.eif.tmp /opt/quill/enclave.eif

# Run the enclave under systemd, NOT as a bare boot command. A bare
# run-enclave dies permanently on any crash (or a debug-mode test), taking
# attestation down until the whole host is replaced — the parent keeps
# serving 8443/8444 with a dead vsock peer behind it, so /attestation returns
# nothing and the TCP health check stays green while lying. Restart=always
# turns "the enclave stopped" into a few seconds of downtime instead of a
# manual host cycle. ExecStop terminates cleanly so a restart can re-run.
cat > /etc/systemd/system/quill-enclave.service <<UNIT
[Unit]
Description=Quill Nitro enclave
After=nitro-enclaves-allocator.service
Wants=nitro-enclaves-allocator.service

[Service]
Type=simple
# Do NOT use --attach-console here. On a NON-debug production EIF that flag does
# not give a long-running foreground process — nitro-cli returns/errors and the
# unit crash-loops (observed: NRestarts climbing, enclave up-then-gone within
# 20s). Instead: launch once, then a poll loop that blocks while the enclave is
# alive and exits (tripping Restart=always) only when it actually dies. That
# ties unit life to enclave life without the console dependency.
# terminate-all first so a leftover enclave from a prior start cannot collide
# on the CID.
ExecStartPre=-/usr/bin/nitro-cli terminate-enclave --all
ExecStart=/bin/bash -c '/usr/bin/nitro-cli run-enclave --eif-path /opt/quill/enclave.eif --cpu-count 2 --memory 4096 --enclave-cid 16 && while /usr/bin/nitro-cli describe-enclaves | grep -q EnclaveID; do sleep 10; done; echo "enclave exited" >&2; exit 1'
ExecStop=/usr/bin/nitro-cli terminate-enclave --all
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now quill-enclave.service

# Liveness signal: the parent's /health endpoint exits 0 once the enclave
# vsock socket accepts a connect. The ASG health check polls 8443 on TCP.
EOS
)
  local user_data_b64
  # EC2 accepts at most 16 KiB after base64 decoding. The provider egress
  # allowlist has grown beyond that as plain shell. Cloud-init natively detects
  # and inflates gzip user data, and the helper fails before any launch-template
  # mutation if even the compressed form exceeds EC2's hard limit.
  # Keep declaration and assignment separate: `local name=$(...)` masks a
  # failing command substitution and would defeat this fail-closed gate.
  user_data_b64=$(printf '%s' "$user_data" \
    | python3 "$SCRIPT_DIR/encode_ec2_user_data.py")

  # Launch template
  local lt_name="${PROJECT_TAG}-lt"
  local existing_lt_id
  existing_lt_id=$(aws ec2 describe-launch-templates --region "$AWS_REGION" \
    --filters "Name=launch-template-name,Values=${lt_name}" \
    --query "LaunchTemplates[0].LaunchTemplateId" --output text 2>/dev/null)
  if [ "$CANDIDATE_TEMPLATE_ONLY" -eq 1 ] && [ -n "$existing_lt_id" ] && [ "$existing_lt_id" != None ]; then
    # Creating a version is not isolated if an ASG follows $Latest. Refuse
    # rather than silently pinning or altering an existing serving group.
    local groups
    groups=$(aws autoscaling describe-auto-scaling-groups --region "$AWS_REGION" --output json)
    printf '%s' "$groups" | python3 -c '
import json, sys
groups = json.load(sys.stdin)["AutoScalingGroups"]
for group in groups:
    specs = [group.get("LaunchTemplate", {}), group.get("MixedInstancesPolicy", {}).get("LaunchTemplate", {}).get("LaunchTemplateSpecification", {})]
    specs += [override.get("LaunchTemplateSpecification", {}) for override in group.get("MixedInstancesPolicy", {}).get("LaunchTemplate", {}).get("Overrides", [])]
    for spec in specs:
        if (spec.get("LaunchTemplateId") == sys.argv[1] or spec.get("LaunchTemplateName") == sys.argv[2]) and spec.get("Version", "$Default") == "$Latest":
            sys.exit("candidate isolation refused: serving ASG follows $Latest")
' "$existing_lt_id" "$lt_name"
  fi
  local lt_data
  lt_data=$(cat <<EOJ
{
  "ImageId": "${ami_id}",
  "InstanceType": "${INSTANCE_TYPE}",
  "EnclaveOptions": {"Enabled": true},
  "IamInstanceProfile": {"Name": "${instance_profile_name}"},
  "SecurityGroupIds": ["${sg_id}"],
  "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
  "TagSpecifications": [{
    "ResourceType": "instance",
    "Tags": [
      {"Key": "Project", "Value": "${PROJECT_TAG}"},
      {"Key": "Name", "Value": "${PROJECT_TAG}"}
    ]
  }],
  "BlockDeviceMappings": [{
    "DeviceName": "/dev/xvda",
    "Ebs": {"VolumeSize": 30, "VolumeType": "gp3", "DeleteOnTermination": true}
  }],
  "UserData": "${user_data_b64}"
}
EOJ
)
  local lt_version="DRY_RUN"
  if [ -z "$existing_lt_id" ] || [ "$existing_lt_id" = "None" ]; then
    log "  creating launch template $lt_name"
    if [ $DRY_RUN -eq 0 ]; then
      lt_version=$(aws ec2 create-launch-template --region "$AWS_REGION" \
        --launch-template-name "$lt_name" \
        --launch-template-data "$lt_data" \
        --tag-specifications "ResourceType=launch-template,Tags=[{Key=Project,Value=${PROJECT_TAG}}]" \
        --query LaunchTemplate.LatestVersionNumber --output text)
    fi
  else
    log "  launch template $lt_name already exists; creating new version"
    if [ $DRY_RUN -eq 0 ]; then
      lt_version=$(aws ec2 create-launch-template-version --region "$AWS_REGION" \
        --launch-template-name "$lt_name" \
        --launch-template-data "$lt_data" \
        --source-version '$Latest' \
        --query LaunchTemplateVersion.VersionNumber --output text)
      [[ "$lt_version" =~ ^[1-9][0-9]*$ ]] || { log "invalid launch template version"; return 1; }
      if [ "$CANDIDATE_TEMPLATE_ONLY" -eq 0 ]; then
        aws ec2 modify-launch-template --region "$AWS_REGION" \
          --launch-template-name "$lt_name" \
          --default-version "$lt_version" \
          >/dev/null
      fi
    fi
  fi
  if [ "$DRY_RUN" -eq 0 ]; then
    [[ "$lt_version" =~ ^[1-9][0-9]*$ ]] || { log "invalid launch template version"; return 1; }
  fi

  if [ "$CANDIDATE_TEMPLATE_ONLY" -eq 1 ]; then
    log "  candidate launch-template version ${lt_version} created; default, ASG, targets and DNS unchanged"
    return 0
  fi

  # NLB
  local nlb_name="${PROJECT_TAG}-nlb"
  local nlb_arn
  nlb_arn=$(aws elbv2 describe-load-balancers --region "$AWS_REGION" \
    --names "$nlb_name" --query "LoadBalancers[0].LoadBalancerArn" \
    --output text 2>/dev/null || echo "")
  if [ -z "$nlb_arn" ] || [ "$nlb_arn" = "None" ]; then
    log "  creating NLB $nlb_name"
    if [ $DRY_RUN -eq 0 ]; then
      local subnets_args
      subnets_args=$(printf -- "--subnets %s" "$(echo "$subnet_ids" | tr ',' ' ')")
      # shellcheck disable=SC2086
      nlb_arn=$(aws elbv2 create-load-balancer --region "$AWS_REGION" \
        --name "$nlb_name" --type network --scheme internet-facing \
        $subnets_args \
        --tags Key=Project,Value="$PROJECT_TAG" \
        --query "LoadBalancers[0].LoadBalancerArn" --output text)
    fi
  else
    log "  NLB $nlb_name already exists ($nlb_arn)"
  fi

  # Target group on :8444 (parent's TCP pump). Health check on :8443
  # (parent's FastAPI /health) — distinct port for liveness vs the
  # ciphertext-only data path.
  local tg_name="${PROJECT_TAG}-tg"
  local tg_arn
  tg_arn=$(aws elbv2 describe-target-groups --region "$AWS_REGION" \
    --names "$tg_name" --query "TargetGroups[0].TargetGroupArn" \
    --output text 2>/dev/null || echo "")
  if [ -z "$tg_arn" ] || [ "$tg_arn" = "None" ]; then
    log "  creating target group $tg_name (port 8444, health-check 8443)"
    if [ $DRY_RUN -eq 0 ]; then
      tg_arn=$(aws elbv2 create-target-group --region "$AWS_REGION" \
        --name "$tg_name" \
        --protocol TCP --port 8444 \
        --vpc-id "$vpc_id" \
        --health-check-protocol HTTP \
        --health-check-port 8443 \
        --health-check-path "/health" \
        --health-check-interval-seconds 30 \
        --health-check-timeout-seconds 10 \
        --healthy-threshold-count 2 \
        --unhealthy-threshold-count 3 \
        --target-type instance \
        --tags Key=Project,Value="$PROJECT_TAG" \
        --query "TargetGroups[0].TargetGroupArn" --output text)
    fi
  else
    log "  target group $tg_name already exists ($tg_arn)"
  fi

  # Disable preserve_client_ip on the TG so the NLB rewrites the
  # source IP to its own private IP (in the VPC CIDR). With preserve
  # enabled (the NLB default for instance-target mode), data-plane
  # traffic arrives at the instance with the public client's IP as
  # the source — which the SG would only allow if we opened :8444
  # to 0.0.0.0/0, defeating the SG's purpose. With preserve disabled,
  # the SG's existing VPC-CIDR ingress rule is sufficient.
  #
  # Idempotent — modify-target-group-attributes upserts. The Reason
  # column on healthy targets stays empty either way.
  if [ -n "$tg_arn" ] && [ "$tg_arn" != "None" ] && [ $DRY_RUN -eq 0 ]; then
    aws elbv2 modify-target-group-attributes --region "$AWS_REGION" \
      --target-group-arn "$tg_arn" \
      --attributes Key=preserve_client_ip.enabled,Value=false >/dev/null
    log "  preserve_client_ip disabled (NLB rewrites source IP to VPC range)"
  fi

  # NLB listener :443 → target group port 8444 (TCP passthrough — TLS
  # terminates inside the enclave).
  if [ $DRY_RUN -eq 0 ] && [ -n "$nlb_arn" ] && [ -n "$tg_arn" ]; then
    local listener_arn
    listener_arn=$(aws elbv2 describe-listeners --region "$AWS_REGION" \
      --load-balancer-arn "$nlb_arn" \
      --query "Listeners[?Port==\`443\`].ListenerArn" --output text 2>/dev/null \
      | head -1)
    if [ -z "$listener_arn" ] || [ "$listener_arn" = "None" ]; then
      log "  creating NLB listener :443 → tg :8444"
      aws elbv2 create-listener --region "$AWS_REGION" \
        --load-balancer-arn "$nlb_arn" \
        --protocol TCP --port 443 \
        --default-actions "Type=forward,TargetGroupArn=${tg_arn}" \
        --tags Key=Project,Value="$PROJECT_TAG" >/dev/null
    else
      log "  NLB listener :443 already exists"
    fi
  fi

  # ASG. We launch with desired=ASG_DESIRED (default 0) so the AWS path
  # is continuously warmed by the 1% Cloudflare-LB trickle. Healthcheck
  # type ELB so unhealthy bootstraps get auto-replaced.
  local asg_name="${PROJECT_TAG}-asg"
  if aws autoscaling describe-auto-scaling-groups --region "$AWS_REGION" \
       --auto-scaling-group-names "$asg_name" \
       --query "AutoScalingGroups[0].AutoScalingGroupName" --output text 2>/dev/null \
       | grep -q "$asg_name"; then
    # Preserve running capacity unless the caller asked for a specific
    # value. Publishing a launch template must not scale the deployment.
    local update_desired="$ASG_DESIRED"
    if [ "$ASG_DESIRED_EXPLICIT" -eq 0 ]; then
      local current_desired
      current_desired=$(aws autoscaling describe-auto-scaling-groups \
        --region "$AWS_REGION" --auto-scaling-group-names "$asg_name" \
        --query "AutoScalingGroups[0].DesiredCapacity" --output text 2>/dev/null)
      case "$current_desired" in
        ''|None|*[!0-9]*) : ;;   # unreadable -> fall back to the default
        *) update_desired="$current_desired" ;;
      esac
    fi
    log "  ASG $asg_name already exists; updating to latest LT version (desired=$update_desired)"
    if [ $DRY_RUN -eq 0 ]; then
      aws autoscaling update-auto-scaling-group --region "$AWS_REGION" \
        --auto-scaling-group-name "$asg_name" \
        --launch-template "LaunchTemplateName=${lt_name},Version=${lt_version}" \
        --min-size "$ASG_MIN" --max-size "$ASG_MAX" \
        --desired-capacity "$update_desired" \
        --vpc-zone-identifier "$subnet_ids"
    fi
  else
    log "  creating ASG $asg_name (min=$ASG_MIN max=$ASG_MAX desired=$ASG_DESIRED)"
    if [ $DRY_RUN -eq 0 ]; then
      aws autoscaling create-auto-scaling-group --region "$AWS_REGION" \
        --auto-scaling-group-name "$asg_name" \
        --launch-template "LaunchTemplateName=${lt_name},Version=${lt_version}" \
        --min-size "$ASG_MIN" --max-size "$ASG_MAX" \
        --desired-capacity "$ASG_DESIRED" \
        --vpc-zone-identifier "$subnet_ids" \
        --target-group-arns "$tg_arn" \
        --health-check-type ELB \
        --health-check-grace-period 300 \
        --tags "Key=Project,Value=${PROJECT_TAG},PropagateAtLaunch=true" \
               "Key=Name,Value=${PROJECT_TAG},PropagateAtLaunch=true"
    fi
  fi

  if [ $DRY_RUN -eq 0 ]; then
    local nlb_dns
    nlb_dns=$(aws elbv2 describe-load-balancers --region "$AWS_REGION" \
      --names "$nlb_name" --query "LoadBalancers[0].DNSName" --output text)
    log ""
    log "  Compute phase complete."
    log "  NLB DNS: $nlb_dns"
    log "  Point Cloudflare LB's AWS pool at this DNS (record stays raw IP via 'A,DNS-only')"
    log "  Watch ASG instance health: aws autoscaling describe-auto-scaling-groups"
    log "    --auto-scaling-group-names ${asg_name}"
  fi
}

# ─── Phase: Service Quotas ─────────────────────────────────────────────────
phase_quotas() {
  log "=== phase: quotas ==="
  # Default account quota for "Running On-Demand m5n instances" in
  # us-west-2 is small (often 0 or 5 vCPUs). m5.xlarge = 4 vCPUs;
  # ASG_MAX=50 needs 200 vCPUs of quota. Submit a request.
  local quota_code="L-1216C47A"   # Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances
  local desired_value=$((ASG_MAX * 4))   # m5.xlarge has 4 vCPUs

  log "  current quota:"
  if [ $DRY_RUN -eq 0 ]; then
    aws service-quotas get-service-quota \
      --service-code ec2 --quota-code "$quota_code" \
      --region "$AWS_REGION" \
      --query 'Quota.{Name:QuotaName,Value:Value}' --output table
  fi

  log "  requesting quota increase to $desired_value vCPUs"
  log "  (this is paperwork; AWS support typically approves in 1-3 business days)"
  if [ $DRY_RUN -eq 0 ]; then
    aws service-quotas request-service-quota-increase \
      --service-code ec2 --quota-code "$quota_code" \
      --desired-value "$desired_value" \
      --region "$AWS_REGION" || log "  (request may already exist; non-fatal)"
  fi
}

# ─── Phase: cross-cloud-key (GCP SA → AWS KMS-wrapped → Secrets Manager) ─
phase_cross_cloud_key() {
  log "=== phase: cross-cloud-key ==="
  python3 "$SCRIPT_DIR/aws_kms_admission.py" require-legacy-provisioning
  # The AWS-side enclave needs to talk to GCP Spanner + Bigtable + KMS +
  # Secret Manager (cross-cloud). It does that with a GCP service-account
  # JSON key, wrapped at rest by an AWS KMS CMK and stored in AWS Secrets
  # Manager. This legacy path was decrypted by the parent, not gated by
  # recipient attestation. After activation, rotate through complete off-host
  # sealed bundles instead; the guard above refuses to mint a key that the
  # serving sealed bootstrap would never receive.
  #
  # This phase is responsible for:
  #   1. GCP service account: tr-aws-cross-cloud@quill-cloud-proxy.iam.gserviceaccount.com
  #   2. Minimum IAM bindings (datastore.user for Spanner,
  #      cloudkms.cryptoKeyDecrypter on byok-envelope, secretmanager.secretAccessor
  #      on the trustedrouter-* secrets).
  #   3. Mint a fresh JSON key.
  #   4. Wrap with AWS KMS (alias/quill-enclave-cmk).
  #   5. Store in AWS Secrets Manager as quill/trustedrouter-aws-cross-cloud-sa-key.
  #   6. Wipe the local plaintext key file.
  #
  # Running this phase by name ROTATES the key: a new JSON key is minted, the
  # existing AWS secret is updated, and previous key versions are left
  # on the GCP SA for cleanup via a separate rotation policy.
  #
  # Phase "all" provisions; it does not rotate. With a wrapped key already
  # stored and an enabled key on the GCP account it stops after the IAM
  # bindings: every mint adds a key to the GCP account that nothing here
  # removes, and a full re-run is not a decision to rotate.

  local gcp_project="${GCP_PROJECT:-quill-cloud-proxy}"
  local sa_email="tr-aws-cross-cloud@${gcp_project}.iam.gserviceaccount.com"
  local sa_id="tr-aws-cross-cloud"
  local kms_alias="alias/${PROJECT_TAG}-cmk"
  local aws_secret_name="quill/trustedrouter-aws-cross-cloud-sa-key"

  # Sanity check that gcloud is configured.
  if ! command -v gcloud >/dev/null 2>&1; then
    log "FATAL: gcloud CLI not installed. Need it to mint the SA key." >&2
    exit 1
  fi
  if ! gcloud auth list --format='value(account)' --filter='status:ACTIVE' >/dev/null 2>&1; then
    log "FATAL: gcloud not authenticated. Run 'gcloud auth login'." >&2
    exit 1
  fi

  # 1. Create the GCP service account if it doesn't exist.
  local sa_was_created=0
  if gcloud iam service-accounts describe "$sa_email" --project="$gcp_project" >/dev/null 2>&1; then
    log "  GCP SA $sa_email already exists"
  else
    log "  creating GCP SA $sa_email"
    if [ $DRY_RUN -eq 0 ]; then
      gcloud iam service-accounts create "$sa_id" \
        --project="$gcp_project" \
        --display-name="Quill AWS-side cross-cloud reader" \
        --description="Used by the AWS Nitro enclave to read GCP Spanner+Bigtable+KMS+Secrets cross-cloud. Key is wrapped by AWS KMS and stored in AWS Secrets Manager."
      sa_was_created=1
    fi
  fi

  # GCP IAM is eventually consistent — a freshly-created SA is visible to
  # the SA describe call immediately but takes 5-30s to be visible to
  # `projects.add-iam-policy-binding`. Poll until the SA shows up in the
  # project IAM context (or give up after 60s) before granting bindings.
  if [ $DRY_RUN -eq 0 ] && [ $sa_was_created -eq 1 ]; then
    log "  waiting for SA to propagate to project IAM (eventually-consistent)..."
    local waited=0
    until gcloud iam service-accounts get-iam-policy "$sa_email" \
            --project="$gcp_project" >/dev/null 2>&1; do
      sleep 3
      waited=$((waited + 3))
      if [ $waited -ge 60 ]; then
        log "  WARN: SA propagation took longer than 60s; proceeding anyway"
        break
      fi
    done
  fi

  # 2. IAM bindings. Each call is idempotent — gcloud add-iam-policy-binding
  #    no-ops if the binding already exists.
  log "  granting IAM bindings to $sa_email"
  # Bigtable was retired 2026-10-01 and its binding removed from this SA;
  # re-granting it here would silently restore a privilege on every key
  # rotation. Rotation must never widen access.
  for role in \
      roles/spanner.databaseUser \
      roles/secretmanager.secretAccessor; do
    if [ $DRY_RUN -eq 0 ]; then
      gcloud projects add-iam-policy-binding "$gcp_project" \
        --member="serviceAccount:${sa_email}" \
        --role="$role" \
        --condition=None \
        --quiet >/dev/null
      log "    + ${role}"
    else
      log "    [dry-run] would grant ${role}"
    fi
  done

  # KMS decrypt is granted on the specific BYOK envelope key, not project-wide.
  # The key was set up during the original GCP enclave provisioning and lives
  # in us-central1 (regional). The AWS enclave makes cross-region KMS calls
  # against this key from us-west-2 — KMS supports cross-region without
  # extra setup.
  local kms_keyring_loc="${BYOK_KMS_LOCATION:-us-central1}"
  local kms_keyring_name="${BYOK_KMS_KEYRING:-trusted-router}"
  local kms_key_name="${BYOK_KMS_KEY:-byok-envelope}"
  if [ $DRY_RUN -eq 0 ]; then
    if gcloud kms keys describe "$kms_key_name" \
         --keyring="$kms_keyring_name" --location="$kms_keyring_loc" \
         --project="$gcp_project" >/dev/null 2>&1; then
      gcloud kms keys add-iam-policy-binding "$kms_key_name" \
        --keyring="$kms_keyring_name" --location="$kms_keyring_loc" \
        --project="$gcp_project" \
        --member="serviceAccount:${sa_email}" \
        --role="roles/cloudkms.cryptoKeyDecrypter" \
        --quiet >/dev/null
      log "    + roles/cloudkms.cryptoKeyDecrypter on ${kms_keyring_loc}/${kms_keyring_name}/${kms_key_name}"
    else
      log "    WARN: BYOK envelope key not found at ${kms_keyring_loc}/${kms_keyring_name}/${kms_key_name} — skipping KMS binding"
    fi
  else
    log "    [dry-run] would grant cloudkms.cryptoKeyDecrypter on ${kms_keyring_loc}/${kms_keyring_name}/${kms_key_name}"
  fi

  if [ "$PHASE" = "all" ]; then
    # Only a secret that Secrets Manager says is absent lets a full run mint.
    # An auth error or a throttle is not evidence of absence, and a key minted
    # on one is never stored: the AWS calls after the mint fail the same way.
    local described enabled_keys
    if described=$(aws secretsmanager describe-secret \
        --secret-id "$aws_secret_name" --region "$AWS_REGION" 2>&1); then
      # The secret exists. Its key is certainly dead if the GCP account has no
      # enabled user-managed key left, and a full run should then repair it.
      # --verbosity=error: with no key carrying a `disabled` field, gcloud
      # warns on stderr that the filter key is absent, and that warning,
      # captured here, would read as a key.
      if ! enabled_keys=$(gcloud iam service-accounts keys list \
          --iam-account="$sa_email" --project="$gcp_project" \
          --managed-by=user --filter='disabled!=true' --format='value(name)' \
          --verbosity=error 2>&1); then
        log "FATAL: could not list the keys of $sa_email; not minting a key on an unknown state."
        log "  gcloud: $enabled_keys"
        return 1
      fi
      if [ -n "$enabled_keys" ]; then
        log "  $aws_secret_name exists and $sa_email has an enabled key; not minting another"
        log "  (this does not prove the stored key is that one; rotate with --phase cross-cloud-key)"
        return
      fi
      log "  $aws_secret_name exists but $sa_email has no enabled key: the stored key is dead, minting a new one"
    elif [[ "$described" != *ResourceNotFoundException* ]]; then
      log "FATAL: Secrets Manager DescribeSecret failed in $AWS_REGION; this is an API error, not evidence that $aws_secret_name is absent. Not minting a key."
      log "  aws CLI: $described"
      return 1
    fi
  fi

  # 3. Mint a JSON key and 4-5. wrap+store. We do this in a temp dir that
  # gets shredded on exit so the plaintext doesn't linger.
  local tmpdir
  tmpdir=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmpdir'" EXIT
  local plain_key="${tmpdir}/sa-key.json"
  local wrapped_key="${tmpdir}/sa-key.wrapped.b64"

  if [ $DRY_RUN -eq 1 ]; then
    log "  [dry-run] would mint a new JSON key for $sa_email"
    log "  [dry-run] would wrap it with AWS KMS $kms_alias"
    log "  [dry-run] would store wrapped blob in AWS Secrets Manager $aws_secret_name"
    return
  fi

  log "  minting fresh JSON key for $sa_email"
  gcloud iam service-accounts keys create "$plain_key" \
    --iam-account="$sa_email" \
    --project="$gcp_project" \
    --key-file-type=json >/dev/null

  log "  wrapping JSON key with AWS KMS $kms_alias"
  # Use --output text + base64-encoded ciphertext so the value is safe to
  # round-trip through Secrets Manager as a plain string. Decryption on the
  # enclave side base64-decodes and calls KMS Decrypt.
  aws kms encrypt \
    --key-id "$kms_alias" \
    --plaintext "fileb://${plain_key}" \
    --region "$AWS_REGION" \
    --output text \
    --query CiphertextBlob > "$wrapped_key"

  # 5. Create-or-update the AWS secret.
  if aws secretsmanager describe-secret --secret-id "$aws_secret_name" \
       --region "$AWS_REGION" >/dev/null 2>&1; then
    log "  updating existing AWS secret $aws_secret_name"
    aws secretsmanager put-secret-value \
      --secret-id "$aws_secret_name" \
      --secret-string "file://${wrapped_key}" \
      --region "$AWS_REGION" >/dev/null
  else
    log "  creating new AWS secret $aws_secret_name"
    aws secretsmanager create-secret \
      --name "$aws_secret_name" \
      --description "GCP service-account JSON key for ${sa_email}, wrapped by AWS KMS ${kms_alias}. The Nitro enclave unwraps inside the measured boundary." \
      --secret-string "file://${wrapped_key}" \
      --region "$AWS_REGION" \
      --tags 'Key=Source,Value=gcp-iam-sa-key' \
             "Key=GcpServiceAccount,Value=${sa_email}" \
             "Key=KmsCmkAlias,Value=${kms_alias}" >/dev/null
  fi

  # 6. Wipe plaintext (the temp dir auto-shreds via the EXIT trap, but
  #    overwrite first for paranoia).
  if command -v shred >/dev/null 2>&1; then
    shred -u "$plain_key" 2>/dev/null || rm -f "$plain_key"
  else
    rm -f "$plain_key"
  fi
  log "  cross-cloud-key phase complete; SA key wrapped + stored, plaintext shredded"
}

# ─── Dispatch ──────────────────────────────────────────────────────────────
case "$PHASE" in
  iam) phase_iam ;;
  oidc) phase_oidc ;;
  kms) phase_kms ;;
  network) phase_network ;;
  ecr) phase_ecr ;;
  compute) phase_compute ;;
  quotas) phase_quotas ;;
  cross-cloud-key) phase_cross_cloud_key ;;
  all)
    phase_iam
    phase_oidc
    phase_kms
    phase_network
    phase_ecr
    phase_quotas
    phase_cross_cloud_key  # depends on kms (CMK exists) + GCP project access
    phase_compute          # last; needs the others
    ;;
  *) log "unknown phase: $PHASE"; exit 2 ;;
esac

log "done"
