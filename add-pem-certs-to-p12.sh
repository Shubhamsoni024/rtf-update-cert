#!/usr/bin/env bash
#
# add-pem-certs-to-p12.sh
# Adds all certificates from a PEM file into a P12 file.
# - If the P12 has a private key: keeps key + existing cert(s), appends PEM certs to the chain.
# - If the P12 is cert-only (truststore): merges PEM certs in, skipping duplicates by subject.
#
# Usage:
#   ./add-pem-certs-to-p12.sh <p12_file> <pem_file> [output.p12] [password]
#
# If output.p12 is omitted, the input p12_file is overwritten (use with care).
# Environment: TRUSTSTORE_PASSWORD or P12_PASSWORD for passphrase if not given as argument.
#

set -euo pipefail

usage() {
  echo "Usage: $0 <p12_file> <pem_file> [output.p12] [password]"
  echo ""
  echo "  p12_file   P12 to add certificates into (read)"
  echo "  pem_file   PEM file containing one or more certificates"
  echo "  output.p12 Optional. New P12 path. Default: overwrites p12_file."
  echo "  password   Optional. P12 passphrase."
  echo ""
  echo "Environment: P12_PASSWORD or TRUSTSTORE_PASSWORD used if password not provided."
  exit 1
}

if [[ $# -lt 2 ]]; then
  usage
fi

P12_FILE="$1"
PEM_FILE="$2"
if [[ $# -ge 3 && "${3}" == *.p12 ]]; then
  OUTPUT_P12="$3"
  PASSWORD="${4:-${P12_PASSWORD:-${TRUSTSTORE_PASSWORD:-}}}"
else
  OUTPUT_P12="$P12_FILE"
  PASSWORD="${3:-${P12_PASSWORD:-${TRUSTSTORE_PASSWORD:-}}}"
fi

if [[ ! -f "$P12_FILE" ]]; then
  echo "Error: P12 file not found: $P12_FILE" >&2
  exit 2
fi
if [[ ! -f "$PEM_FILE" ]]; then
  echo "Error: PEM file not found: $PEM_FILE" >&2
  exit 3
fi

PASSIN="-passin pass:${PASSWORD}"
PASSOUT="-passout pass:${PASSWORD}"

TMPDIR=""
cleanup() {
  [[ -n "$TMPDIR" && -d "$TMPDIR" ]] && rm -rf "$TMPDIR"
}
trap cleanup EXIT
TMPDIR=$(mktemp -d)

# 1) Extract certs from PEM into separate files
PEM_CERTS_DIR="$TMPDIR/pem_certs"
mkdir -p "$PEM_CERTS_DIR"
awk -v dir="$PEM_CERTS_DIR" '
  /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/cert" n ".pem"; }
  { if (f) print > f; }
  /-----END CERTIFICATE-----/ { f = ""; }
' "$PEM_FILE"

PEM_COUNT=$(find "$PEM_CERTS_DIR" -name "cert*.pem" 2>/dev/null | wc -l | tr -d ' ')
if [[ "$PEM_COUNT" -eq 0 ]]; then
  echo "Error: No certificates found in $PEM_FILE" >&2
  exit 4
fi

# 2) Verify we can read the P12; prefer keytool, else openssl
if command -v keytool >/dev/null 2>&1; then
  if ! keytool -list -keystore "$P12_FILE" -storetype PKCS12 -storepass "$PASSWORD" -noprompt >/dev/null 2>/dev/null; then
    echo "Error: Could not read P12 (wrong password or invalid file)." >&2
    exit 5
  fi
else
  if ! openssl pkcs12 -legacy -in "$P12_FILE" $PASSIN -nodes 2>/dev/null > "$TMPDIR/p12_export.pem"; then
    echo "Error: Could not read P12 (wrong password or invalid file)." >&2
    exit 5
  fi
fi

# 3) Extract private key from P12 (if any); keytool cannot export keys, so use openssl
KEY_PEM="$TMPDIR/key.pem"
openssl pkcs12 -legacy -in "$P12_FILE" $PASSIN -nocerts -nodes 2>/dev/null > "$KEY_PEM" || true
HAS_KEY=false
[[ -s "$KEY_PEM" ]] && HAS_KEY=true

# 4) Extract all certs from P12; prefer keytool -list -rfc, else openssl
P12_CERTS="$TMPDIR/p12_certs.pem"
if command -v keytool >/dev/null 2>&1; then
  keytool -list -rfc -keystore "$P12_FILE" -storetype PKCS12 -storepass "$PASSWORD" 2>/dev/null > "$P12_CERTS" || true
fi
if [[ ! -s "$P12_CERTS" ]]; then
  openssl pkcs12 -legacy -in "$P12_FILE" $PASSIN -nokeys -nodes 2>/dev/null > "$P12_CERTS" || true
fi

# 5) Split P12 certs into individual files and collect subjects for dedupe
P12_CERTS_DIR="$TMPDIR/p12_certs"
mkdir -p "$P12_CERTS_DIR"
awk -v dir="$P12_CERTS_DIR" '
  /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/p12cert" n ".pem"; }
  { if (f) print > f; }
  /-----END CERTIFICATE-----/ { f = ""; }
' "$P12_CERTS"

# Subject extraction for dedupe: use openssl (consistent format). Keytool prints different RDN order.
EXISTING_SUBJECTS="$TMPDIR/existing_subjects.txt"
touch "$EXISTING_SUBJECTS"
for c in "$P12_CERTS_DIR"/p12cert*.pem; do
  [[ -f "$c" ]] || continue
  openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject=//' >> "$EXISTING_SUBJECTS"
done
sort -u "$EXISTING_SUBJECTS" -o "$EXISTING_SUBJECTS"

normalize_subject() {
  openssl x509 -noout -subject -in "$1" 2>/dev/null | sed 's/^subject=//' | tr -d '\n'
}

# 6) Build combined certs: existing P12 certs + PEM certs (skip duplicates by subject)
COMBINED_CERTS="$TMPDIR/combined_certs.pem"
cat "$P12_CERTS" > "$COMBINED_CERTS"
for cert in "$PEM_CERTS_DIR"/cert*.pem; do
  [[ -f "$cert" ]] || continue
  subj=$(normalize_subject "$cert")
  [[ -z "$subj" ]] && continue
  if grep -qFx "$subj" "$EXISTING_SUBJECTS" 2>/dev/null; then
    echo "Skip (already in P12): $subj"
    continue
  fi
  echo "Add: $subj"
  cat "$cert" >> "$COMBINED_CERTS"
  echo "$subj" >> "$EXISTING_SUBJECTS"
done

# 7) Write new P12
if [[ "$HAS_KEY" == true ]]; then
  # Key store: first cert is -in, rest go to -certfile. Prefer keytool for output (Java-compatible).
  SPLIT_DIR="$TMPDIR/split"
  mkdir -p "$SPLIT_DIR"
  awk -v dir="$SPLIT_DIR" '
    /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/cert" n ".pem"; }
    { if (f) print > f; }
    /-----END CERTIFICATE-----/ { f = ""; }
  ' "$COMBINED_CERTS"
  FIRST_CERT="$SPLIT_DIR/cert1.pem"
  CHAIN_PEM="$TMPDIR/chain.pem"
  true > "$CHAIN_PEM"
  for c in "$SPLIT_DIR"/cert*.pem; do
    [[ -f "$c" ]] || continue
    [[ "$c" == "$FIRST_CERT" ]] && continue
    cat "$c" >> "$CHAIN_PEM"
  done
  CERTFILE_ARG=()
  [[ -s "$CHAIN_PEM" ]] && CERTFILE_ARG=(-certfile "$CHAIN_PEM")
  if command -v keytool >/dev/null 2>&1; then
    TEMP_KEYSTORE="$TMPDIR/temp_keystore.p12"
    openssl pkcs12 -legacy -export -inkey "$KEY_PEM" -in "$FIRST_CERT" \
      "${CERTFILE_ARG[@]}" -out "$TEMP_KEYSTORE" $PASSOUT
    keytool -importkeystore -noprompt \
      -srckeystore "$TEMP_KEYSTORE" -srcstoretype PKCS12 -srcstorepass "$PASSWORD" \
      -destkeystore "$OUTPUT_P12" -deststoretype PKCS12 -deststorepass "$PASSWORD"
  else
    openssl pkcs12 -legacy -export -inkey "$KEY_PEM" -in "$FIRST_CERT" \
      "${CERTFILE_ARG[@]}" -out "$OUTPUT_P12" $PASSOUT
  fi
else
  # Cert-only (truststore). Prefer keytool (Java-compatible); fall back to OpenSSL if keytool missing.
  if command -v keytool >/dev/null 2>&1; then
    TRUSTSTORE_CERTS_DIR="$TMPDIR/truststore_certs"
    mkdir -p "$TRUSTSTORE_CERTS_DIR"
    awk -v dir="$TRUSTSTORE_CERTS_DIR" '
      /-----BEGIN CERTIFICATE-----/ { n++; f = dir "/tc" n ".pem"; }
      { if (f) print > f; }
      /-----END CERTIFICATE-----/ { f = ""; }
    ' "$COMBINED_CERTS"
    rm -f "$OUTPUT_P12"
    for c in "$TRUSTSTORE_CERTS_DIR"/tc*.pem; do
      [[ -f "$c" ]] || continue
      alias="cert-$(basename "$c" .pem | sed 's/^tc//')"
      keytool -importcert -trustcacerts -noprompt -file "$c" -alias "$alias" \
        -keystore "$OUTPUT_P12" -storetype PKCS12 -storepass "$PASSWORD" 2>/dev/null
    done
  else
    # Fallback: OpenSSL. Use -jdktrust if available (OpenSSL 3.2+), else Java may see 0 entries.
    if openssl pkcs12 -export -nokeys -in "$COMBINED_CERTS" -out "$OUTPUT_P12" $PASSOUT \
        -jdktrust anyExtendedKeyUsage 2>/dev/null; then
      : # success
    else
      openssl pkcs12 -legacy -export -nokeys -in "$COMBINED_CERTS" -out "$OUTPUT_P12" $PASSOUT
      echo "Warning: keytool not found and OpenSSL has no -jdktrust. P12 may show 0 entries in Java." >&2
    fi
  fi
fi

echo "Done. Updated P12: $OUTPUT_P12"
