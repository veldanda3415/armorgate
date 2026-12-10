#!/usr/bin/env bash
# Enable Model Armor and create the armorgate templates (PLAN.md §5).
# Usage: PROJECT_ID=my-project [LOCATION=us-central1] [MODEL_ARMOR_FILTER_VERSION=v3] ./deploy/model-armor-setup.sh
#
# MODEL_ARMOR_FILTER_VERSION pins the filter version on every template this script manages.
#   v3 (default)   the version the published results used
#   vN             any other version, e.g. v4
#   stable|latest  follow an alias instead; the version then changes when Google moves the alias
# Templates that already exist are not recreated, but their filter version is updated to this value.
set -euo pipefail

: "${PROJECT_ID:?set PROJECT_ID}"
LOCATION="${LOCATION:-us-central1}"
FILTER_VERSION="${MODEL_ARMOR_FILTER_VERSION:-v3}"

# One selector, three spellings: gcloud flag (text templates), REST JSON (image template).
case "$FILTER_VERSION" in
  v[0-9]*)       GCLOUD_SELECTOR=(--filter-version-selector="$FILTER_VERSION")
                 REST_SELECTOR="{\"version\":\"${FILTER_VERSION}\"}" ;;
  stable|latest) ALIAS_UPPER="$(echo "$FILTER_VERSION" | tr '[:lower:]' '[:upper:]')"
                 GCLOUD_SELECTOR=(--filter-version-selector-alias="filter-version-alias-${FILTER_VERSION}")
                 REST_SELECTOR="{\"alias\":\"FILTER_VERSION_ALIAS_${ALIAS_UPPER}\"}" ;;
  *) echo "MODEL_ARMOR_FILTER_VERSION must be vN, stable or latest (got '$FILTER_VERSION')" >&2; exit 1 ;;
esac
echo "Model Armor filter version: $FILTER_VERSION"

gcloud services enable modelarmor.googleapis.com --project="$PROJECT_ID"

# Model Armor is served from regional endpoints.
gcloud config set "api_endpoint_overrides/modelarmor" \
  "https://modelarmor.${LOCATION}.rep.googleapis.com/"

RAI_FILTERS='[{"filterType":"HATE_SPEECH","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"HARASSMENT","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"SEXUALLY_EXPLICIT","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"DANGEROUS","confidenceLevel":"MEDIUM_AND_ABOVE"}]'

# create_template NAME PI_LEVEL [SELECTOR_FLAG...]
create_template() {
  local name="$1" pi_level="$2"; shift 2
  local selector=("$@")
  if gcloud model-armor templates describe "$name" --project="$PROJECT_ID" --location="$LOCATION" >/dev/null 2>&1; then
    gcloud model-armor templates update "$name" --project="$PROJECT_ID" --location="$LOCATION" \
      "${selector[@]}" >/dev/null
    echo "template $name already exists; filter version set (${selector[*]})"
    return
  fi
  gcloud model-armor templates create "$name" \
    --project="$PROJECT_ID" --location="$LOCATION" \
    --rai-settings-filters="$RAI_FILTERS" \
    --basic-config-filter-enforcement=enabled \
    --pi-and-jailbreak-filter-settings-enforcement=enabled \
    --pi-and-jailbreak-filter-settings-confidence-level="$pi_level" \
    --malicious-uri-filter-settings-enforcement=enabled \
    --template-metadata-log-sanitize-operations \
    "${selector[@]}"
}

create_template armorgate-fin MEDIUM_AND_ABOVE "${GCLOUD_SELECTOR[@]}"
create_template armorgate-fin-high HIGH "${GCLOUD_SELECTOR[@]}"
# Always v4, whatever MODEL_ARMOR_FILTER_VERSION says: the v3-vs-v4 comparison (results/summary_v4.md).
create_template armorgate-fin-v4 MEDIUM_AND_ABOVE --filter-version-selector=v4

# Image screening (GA since 2026-11-10) works only on the `us` / `eu` multi-region endpoints,
# with MODALITY_IMAGE enabled. gcloud has no flag for modalities, so use REST.
IMAGE_LOCATION="${IMAGE_LOCATION:-us}"
IMAGE_BASE="https://modelarmor.${IMAGE_LOCATION}.rep.googleapis.com/v1/projects/${PROJECT_ID}/locations/${IMAGE_LOCATION}/templates"
TOKEN="$(gcloud auth print-access-token)"
BODY="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1])); t["templateMetadata"]["filterVersionSelector"]=json.loads(sys.argv[2]); print(json.dumps(t))' \
  "$(dirname "$0")/template-image.json" "$REST_SELECTOR")"
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  "${IMAGE_BASE}?templateId=armorgate-fin-img" -d "$BODY")"
if [[ "$code" == "200" ]]; then
  echo "Created template [armorgate-fin-img] in ${IMAGE_LOCATION}"
elif [[ "$code" == "409" ]]; then
  # Already exists: only set its filter version.
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PATCH \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
    "${IMAGE_BASE}/armorgate-fin-img?updateMask=templateMetadata.filterVersionSelector" \
    -d "{\"templateMetadata\":{\"filterVersionSelector\":${REST_SELECTOR}}}")"
  [[ "$code" == "200" ]] && echo "template armorgate-fin-img already exists; filter version set ($FILTER_VERSION)" \
    || echo "template armorgate-fin-img: filter version update failed (HTTP $code)" >&2
else
  echo "template armorgate-fin-img not created (HTTP $code)" >&2
fi
