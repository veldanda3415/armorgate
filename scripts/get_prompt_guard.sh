#!/usr/bin/env bash
# Download Llama Prompt Guard 2 into ./models (gated on Hugging Face).
# 1. Accept Meta's license on the model page with your HF account:
#      https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M   (multilingual, ~1.1 GB)
#      https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M   (English only, ~0.3 GB)
# 2. Log in once:  hf auth login   (or export HF_TOKEN=...)
# 3. Run:          scripts/get_prompt_guard.sh [22M|86M]
# The screener only ever loads from the local directory; it never downloads at runtime.
set -euo pipefail
SIZE="${1:-22M}"
REPO="meta-llama/Llama-Prompt-Guard-2-${SIZE}"
DEST="models/Llama-Prompt-Guard-2-${SIZE}"
cd "$(dirname "$0")/.."
# One file per call: a multi-pattern --include has silently skipped config.json.
for f in config.json model.safetensors tokenizer.json tokenizer_config.json special_tokens_map.json LICENSE USE_POLICY.md; do
  hf download "$REPO" "$f" --local-dir "$DEST" >/dev/null
done
test -f "$DEST/config.json" || { echo "config.json missing in $DEST" >&2; exit 1; }
echo "Downloaded $REPO to $DEST. Set PROMPT_GUARD_MODEL=$DEST if not using the 22M default."
