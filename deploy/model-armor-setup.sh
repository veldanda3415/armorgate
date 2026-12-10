#!/usr/bin/env bash
# Enable Model Armor and create the two armorgate templates (PLAN.md §5).
# Usage: PROJECT_ID=my-project [LOCATION=us-central1] ./deploy/model-armor-setup.sh
set -euo pipefail

: "${PROJECT_ID:?set PROJECT_ID}"
LOCATION="${LOCATION:-us-central1}"

gcloud services enable modelarmor.googleapis.com --project="$PROJECT_ID"

# Model Armor is served from regional endpoints.
gcloud config set "api_endpoint_overrides/modelarmor" \
  "https://modelarmor.${LOCATION}.rep.googleapis.com/"

RAI_FILTERS='[{"filterType":"HATE_SPEECH","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"HARASSMENT","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"SEXUALLY_EXPLICIT","confidenceLevel":"MEDIUM_AND_ABOVE"},{"filterType":"DANGEROUS","confidenceLevel":"MEDIUM_AND_ABOVE"}]'

create_template() {
  local name="$1" pi_level="$2"
  if gcloud model-armor templates describe "$name" --project="$PROJECT_ID" --location="$LOCATION" >/dev/null 2>&1; then
    echo "template $name already exists, skipping"
    return
  fi
  gcloud model-armor templates create "$name" \
    --project="$PROJECT_ID" --location="$LOCATION" \
    --rai-settings-filters="$RAI_FILTERS" \
    --basic-config-filter-enforcement=enabled \
    --pi-and-jailbreak-filter-settings-enforcement=enabled \
    --pi-and-jailbreak-filter-settings-confidence-level="$pi_level" \
    --malicious-uri-filter-settings-enforcement=enabled \
    --template-metadata-log-sanitize-operations
}

create_template armorgate-fin MEDIUM_AND_ABOVE
create_template armorgate-fin-high HIGH

# Image screening (GA since 2026-11-10) works only on the `us` / `eu` multi-region endpoints,
# with MODALITY_IMAGE enabled. gcloud has no flag for modalities, so use REST.
IMAGE_LOCATION="${IMAGE_LOCATION:-us}"
TOKEN="$(gcloud auth print-access-token)"
curl -sf -X POST \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  "https://modelarmor.${IMAGE_LOCATION}.rep.googleapis.com/v1/projects/${PROJECT_ID}/locations/${IMAGE_LOCATION}/templates?templateId=armorgate-fin-img" \
  -d @"$(dirname "$0")/template-image.json" >/dev/null \
  && echo "Created template [armorgate-fin-img] in ${IMAGE_LOCATION}" \
  || echo "template armorgate-fin-img not created (it may already exist)"
