#!/usr/bin/env bash
#
# add-pem-certs-to-pem.sh
# Adds all certificates from a source PEM file into a target PEM file.
# Skips certificates already present (same subject). Creates target if missing.
#
# Usage:
#   ./add-pem-certs-to-pem.sh <target.pem> <source.pem> [output.pem]
#
# If output.pem is omitted, target.pem is overwritten (use with care).
#

set -euo pipefail

usage() {
  echo "Usage: $0 <target.pem> <source.pem> [output.pem]"
  echo ""
  echo "  target.pem  PEM file to add certificates into (read; created if missing)"
  echo "  source.pem  PEM file containing one or more certificates to add"
  echo "  output.pem  Optional. New PEM path. Default: overwrites target.pem."
  exit 1
}

if [[ $# -lt 2 ]]; then
  usage
fi

TARGET_PEM="$1"
SOURCE_PEM="$2"
OUTPUT_PEM="${3:-$TARGET_PEM}"

if [[ ! -f "$SOURCE_PEM" ]]; then
  echo "Error: Source PEM file not found: $SOURCE_PEM" >&2
  exit 2
fi

TMPDIR=""
cleanup() {
  [[ -n "$TMPDIR" && -d "$TMPDIR" ]] && rm -rf "$TMPDIR"
}
trap cleanup EXIT
TMPDIR=$(mktemp -d)

# Extract certs from source PEM into separate files
SOURCE_CERTS_DIR="$TMPDIR/source_certs"
mkdir -p "$SOURCE_CERTS_DIR"
awk -v dir="$SOURCE_CERTS_DIR" '
  /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/cert" n ".pem"; }
  { if (f) print > f; }
  /-----END CERTIFICATE-----/ { f = ""; }
' "$SOURCE_PEM"

SOURCE_COUNT=$(find "$SOURCE_CERTS_DIR" -name "cert*.pem" 2>/dev/null | wc -l | tr -d ' ')
if [[ "$SOURCE_COUNT" -eq 0 ]]; then
  echo "Error: No certificates found in $SOURCE_PEM" >&2
  exit 3
fi

# Build set of existing subjects in target PEM
EXISTING_SUBJECTS="$TMPDIR/existing_subjects.txt"
touch "$EXISTING_SUBJECTS"

if [[ -f "$TARGET_PEM" && -s "$TARGET_PEM" ]]; then
  TARGET_CERTS_DIR="$TMPDIR/target_certs"
  mkdir -p "$TARGET_CERTS_DIR"
  awk -v dir="$TARGET_CERTS_DIR" '
    /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/cert" n ".pem"; }
    { if (f) print > f; }
    /-----END CERTIFICATE-----/ { f = ""; }
  ' "$TARGET_PEM"
  for c in "$TARGET_CERTS_DIR"/cert*.pem; do
    [[ -f "$c" ]] || continue
    openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject=//' >> "$EXISTING_SUBJECTS"
  done
  sort -u "$EXISTING_SUBJECTS" -o "$EXISTING_SUBJECTS"
fi

normalize_subject() {
  openssl x509 -noout -subject -in "$1" 2>/dev/null | sed 's/^subject=//' | tr -d '\n'
}

# Combined: existing target certs + new certs from source (no duplicates)
COMBINED_PEM="$TMPDIR/combined.pem"
true > "$COMBINED_PEM"
if [[ -f "$TARGET_PEM" && -s "$TARGET_PEM" ]]; then
  cat "$TARGET_PEM" >> "$COMBINED_PEM"
fi

for cert in "$SOURCE_CERTS_DIR"/cert*.pem; do
  [[ -f "$cert" ]] || continue
  subj=$(normalize_subject "$cert")
  [[ -z "$subj" ]] && continue
  if grep -qFx "$subj" "$EXISTING_SUBJECTS" 2>/dev/null; then
    echo "Skip (already in target): $subj"
    continue
  fi
  echo "Add: $subj"
  cat "$cert" >> "$COMBINED_PEM"
  echo "$subj" >> "$EXISTING_SUBJECTS"
done

cp "$COMBINED_PEM" "$OUTPUT_PEM"
echo "Done. Updated PEM: $OUTPUT_PEM"
