#!/usr/bin/env bash
#
# refresh-ca
# Commands for managing the agent keystore (P12) and CA in Kubernetes secrets.
#
# Usage:
#   $0 retrieve-agent-truststore [options]   Download P12 from a secret key to a local file.
#   $0 retrieve-ca-pem [options]             Download CA PEM from a secret key to a local file.
#   $0 merge-pem-into-p12 [options]          Add all certs from a PEM into a local P12.
#   $0 merge-pem-into-pem [options]          Add all certs from a PEM into another PEM.
#
# retrieve-agent-truststore: -n namespace, -s secret, -k key (default agent-truststore.p12), -o file, -p password.
# retrieve-ca-pem: -n namespace, -s secret, -k key (default ca.pem), -o file (default ca-bk.pem); no password.
# merge-pem-into-p12: -i p12 (default agent-truststore-bk.p12), -c pem (default new-ca.pem), -o output (default agent-truststore-new.p12), -w password.
# merge-pem-into-pem: -i source (default ca-bk.pem), -c pem to add (default new-ca.pem), -o output (default new-ca.pem).
# update-truststore-in-secret: -n namespace (rtf), -s secret (agent-keystore), -k key (agent-truststore.p12), -i p12 (agent-truststore-new.p12).
# update-ca-pem-in-secret: -n namespace (rtf), -s secret (agent-keystore), -k key (ca.pem), -i pem (new-ca.pem).
# refresh-secret-with-pem: -n namespace, -s secret, -c pem to merge (new-ca.pem); same defaults as above.
#

set -euo pipefail

SCRIPT_NAME="${0##*/}"

# Defaults
DEFAULT_NAMESPACE="rtf"
DEFAULT_SECRET="agent-keystore"
DEFAULT_KEY="agent-truststore.p12"
DEFAULT_OUTPUT="agent-truststore-bk.p12"
DEFAULT_CA_KEY="ca.pem"
DEFAULT_CA_OUTPUT="ca-bk.pem"
DEFAULT_MERGE_P12="agent-truststore-bk.p12"
DEFAULT_MERGE_PEM="new-ca.pem"
DEFAULT_MERGE_OUTPUT="agent-truststore-new.p12"
DEFAULT_MERGE_PEM_SOURCE="ca-bk.pem"
DEFAULT_MERGE_PEM_ADD="new-ca.pem"
DEFAULT_MERGE_PEM_OUTPUT="ca-new.pem"
DEFAULT_UPLOAD_P12="agent-truststore-new.p12"
DEFAULT_UPLOAD_CA_PEM="ca-new.pem"
PASSWORD_KEY_IN_SECRET="truststore-password"

usage_global() {
  echo "Usage: $SCRIPT_NAME <command> [options]"
  echo ""
  echo "Commands:"
  echo "  retrieve-agent-truststore   Download P12 from a secret key to a local file"
  echo "  retrieve-ca-pem             Download CA PEM from a secret key to a local file"
  echo "  merge-pem-into-p12          Add all certificates from a PEM file into a local P12"
  echo "  merge-pem-into-pem         Add all certificates from a PEM file into another PEM file"
  echo "  update-truststore-in-secret Update the truststore key in a secret from a local P12 file"
  echo "  update-ca-pem-in-secret     Update the ca.pem key in a secret from a local PEM file"
  echo "  refresh-secret-with-pem    Retrieve truststore and CA, merge PEM into both, update secret"
  echo ""
  echo "Use $SCRIPT_NAME <command> -h for command-specific help."
  exit 1
}

usage_retrieve_agent_truststore() {
  echo "Usage: $SCRIPT_NAME retrieve-agent-truststore [-n namespace] [-s secret] [-k key] [-o output_file] [-p password]"
  echo ""
  echo "  -n namespace   Namespace (default: $DEFAULT_NAMESPACE)"
  echo "  -s secret      Secret name (default: $DEFAULT_SECRET)"
  echo "  -k key         Secret data key (default: $DEFAULT_KEY)"
  echo "  -o output_file Output P12 file (default: $DEFAULT_OUTPUT)"
  echo "  -p password   Password (default: value of key $PASSWORD_KEY_IN_SECRET in the secret)"
  echo ""
  echo "Downloads the base64 value of the given key from the secret and decodes it to the output file."
  exit 0
}

cmd_retrieve_agent_truststore() {
  local namespace="$DEFAULT_NAMESPACE"
  local secret="$DEFAULT_SECRET"
  local key="$DEFAULT_KEY"
  local output="$DEFAULT_OUTPUT"
  local password=""
  local password_provided=false

  while getopts "n:s:k:o:p:h" opt; do
    case "$opt" in
      n) namespace="$OPTARG" ;;
      s) secret="$OPTARG" ;;
      k) key="$OPTARG" ;;
      o) output="$OPTARG" ;;
      p) password="$OPTARG"; password_provided=true ;;
      h) usage_retrieve_agent_truststore ;;
      *) usage_retrieve_agent_truststore ;;
    esac
  done

  for cmd in kubectl jq base64; do
    if ! command -v "$cmd" &>/dev/null; then
      echo "Error: $cmd is required but not found." >&2
      exit 127
    fi
  done

  if ! kubectl get secret "$secret" -n "$namespace" &>/dev/null; then
    echo "Error: Secret $secret not found in namespace $namespace" >&2
    exit 2
  fi

  # Default password: value of key truststore-password in the secret
  if [[ "$password_provided" != true ]]; then
    local pass_b64
    pass_b64="$(kubectl get secret "$secret" -n "$namespace" -o json | jq -r --arg k "$PASSWORD_KEY_IN_SECRET" '.data[$k] // empty')"
    if [[ -z "$pass_b64" ]]; then
      echo "Error: Key '$PASSWORD_KEY_IN_SECRET' not found in secret $secret (used as default password)" >&2
      exit 3
    fi
    password="$(base64 -d <<< "$pass_b64" 2>/dev/null || base64 -D <<< "$pass_b64" 2>/dev/null)"
  fi

  B64="$(kubectl get secret "$secret" -n "$namespace" -o json | jq -r --arg k "$key" '.data[$k] // empty')"

  if [[ -z "$B64" ]]; then
    echo "Error: Key '$key' not found in secret $secret" >&2
    exit 3
  fi

  echo "Downloading P12 from secret $secret/$key (namespace: $namespace) to $output ..." >&2
  if base64 -d <<< "$B64" > "$output" 2>/dev/null || base64 -D <<< "$B64" > "$output" 2>/dev/null; then
    echo "Done. $output"
  else
    echo "Error: Failed to decode base64 value" >&2
    exit 4
  fi
}

usage_retrieve_ca_pem() {
  echo "Usage: $SCRIPT_NAME retrieve-ca-pem [-n namespace] [-s secret] [-k key] [-o output_file]"
  echo ""
  echo "  -n namespace   Namespace (default: $DEFAULT_NAMESPACE)"
  echo "  -s secret      Secret name (default: $DEFAULT_SECRET)"
  echo "  -k key         Secret data key (default: $DEFAULT_CA_KEY)"
  echo "  -o output_file Output PEM file (default: $DEFAULT_CA_OUTPUT)"
  echo ""
  echo "Downloads the base64 value of the given key from the secret and decodes it to the output file."
  exit 0
}

cmd_retrieve_ca_pem() {
  local namespace="$DEFAULT_NAMESPACE"
  local secret="$DEFAULT_SECRET"
  local key="$DEFAULT_CA_KEY"
  local output="$DEFAULT_CA_OUTPUT"

  while getopts "n:s:k:o:h" opt; do
    case "$opt" in
      n) namespace="$OPTARG" ;;
      s) secret="$OPTARG" ;;
      k) key="$OPTARG" ;;
      o) output="$OPTARG" ;;
      h) usage_retrieve_ca_pem ;;
      *) usage_retrieve_ca_pem ;;
    esac
  done

  for cmd in kubectl jq base64; do
    if ! command -v "$cmd" &>/dev/null; then
      echo "Error: $cmd is required but not found." >&2
      exit 127
    fi
  done

  if ! kubectl get secret "$secret" -n "$namespace" &>/dev/null; then
    echo "Error: Secret $secret not found in namespace $namespace" >&2
    exit 2
  fi

  B64="$(kubectl get secret "$secret" -n "$namespace" -o json | jq -r --arg k "$key" '.data[$k] // empty')"

  if [[ -z "$B64" ]]; then
    echo "Error: Key '$key' not found in secret $secret" >&2
    exit 3
  fi

  echo "Downloading PEM from secret $secret/$key (namespace: $namespace) to $output ..." >&2
  if base64 -d <<< "$B64" > "$output" 2>/dev/null || base64 -D <<< "$B64" > "$output" 2>/dev/null; then
    echo "Done. $output"
  else
    echo "Error: Failed to decode base64 value" >&2
    exit 4
  fi
}

usage_merge_pem_into_p12() {
  echo "Usage: $SCRIPT_NAME merge-pem-into-p12 [-i p12_file] [-c pem_file] [-o output_file] [-w password]"
  echo ""
  echo "  -i p12_file   Input P12 file (default: $DEFAULT_MERGE_P12)"
  echo "  -c pem_file   PEM file with certificates to add (default: $DEFAULT_MERGE_PEM)"
  echo "  -o output_file Output P12 file (default: $DEFAULT_MERGE_OUTPUT)"
  echo "  -w password   P12 passphrase for read/write (default: password)"
  echo ""
  echo "Adds all certificates from the PEM file into the P12 and writes the result to the output file."
  exit 0
}

cmd_merge_pem_into_p12() {
  local p12_file="$DEFAULT_MERGE_P12"
  local pem_file="$DEFAULT_MERGE_PEM"
  local output_file="$DEFAULT_MERGE_OUTPUT"
  local password="password"

  while getopts "i:c:o:w:h" opt; do
    case "$opt" in
      i) p12_file="$OPTARG" ;;
      c) pem_file="$OPTARG" ;;
      o) output_file="$OPTARG" ;;
      w) password="$OPTARG" ;;
      h) usage_merge_pem_into_p12 ;;
      *) usage_merge_pem_into_p12 ;;
    esac
  done

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  MERGE_SCRIPT="${SCRIPT_DIR}/add-pem-certs-to-p12.sh"

  if [[ ! -f "$MERGE_SCRIPT" ]]; then
    echo "Error: $MERGE_SCRIPT not found." >&2
    exit 127
  fi
  if [[ ! -f "$p12_file" ]]; then
    echo "Error: P12 file not found: $p12_file" >&2
    exit 2
  fi
  if [[ ! -f "$pem_file" ]]; then
    echo "Error: PEM file not found: $pem_file" >&2
    exit 3
  fi

  "$MERGE_SCRIPT" "$p12_file" "$pem_file" "$output_file" "$password"
}

usage_merge_pem_into_pem() {
  echo "Usage: $SCRIPT_NAME merge-pem-into-pem [-i source_pem] [-c pem_to_add] [-o output_file]"
  echo ""
  echo "  -i source_pem   Source/target PEM file to add into (default: $DEFAULT_MERGE_PEM_SOURCE)"
  echo "  -c pem_to_add   PEM file with certificates to add (default: $DEFAULT_MERGE_PEM_ADD)"
  echo "  -o output_file  Output PEM file (default: $DEFAULT_MERGE_PEM_OUTPUT)"
  echo ""
  echo "Adds all certificates from the second PEM into the first and writes the result to the output file."
  exit 0
}

cmd_merge_pem_into_pem() {
  local source_pem="$DEFAULT_MERGE_PEM_SOURCE"
  local pem_to_add="$DEFAULT_MERGE_PEM_ADD"
  local output_file="$DEFAULT_MERGE_PEM_OUTPUT"

  while getopts "i:c:o:h" opt; do
    case "$opt" in
      i) source_pem="$OPTARG" ;;
      c) pem_to_add="$OPTARG" ;;
      o) output_file="$OPTARG" ;;
      h) usage_merge_pem_into_pem ;;
      *) usage_merge_pem_into_pem ;;
    esac
  done

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  MERGE_SCRIPT="${SCRIPT_DIR}/add-pem-certs-to-pem.sh"

  if [[ ! -f "$MERGE_SCRIPT" ]]; then
    echo "Error: $MERGE_SCRIPT not found." >&2
    exit 127
  fi
  if [[ ! -f "$pem_to_add" ]]; then
    echo "Error: PEM file not found: $pem_to_add" >&2
    exit 2
  fi

  "$MERGE_SCRIPT" "$source_pem" "$pem_to_add" "$output_file"
}

usage_update_truststore_in_secret() {
  echo "Usage: $SCRIPT_NAME update-truststore-in-secret [-n namespace] [-s secret] [-k key] [-i p12_file]"
  echo ""
  echo "  -n namespace   Namespace (default: $DEFAULT_NAMESPACE)"
  echo "  -s secret      Secret name (default: $DEFAULT_SECRET)"
  echo "  -k key         Secret data key to update (default: $DEFAULT_KEY)"
  echo "  -i p12_file    Input P12 file (default: $DEFAULT_UPLOAD_P12)"
  echo ""
  echo "Encodes the P12 file as base64 and updates the given key in the secret."
  exit 0
}

cmd_update_truststore_in_secret() {
  local namespace="$DEFAULT_NAMESPACE"
  local secret="$DEFAULT_SECRET"
  local key="$DEFAULT_KEY"
  local p12_file="$DEFAULT_UPLOAD_P12"

  while getopts "n:s:k:i:h" opt; do
    case "$opt" in
      n) namespace="$OPTARG" ;;
      s) secret="$OPTARG" ;;
      k) key="$OPTARG" ;;
      i) p12_file="$OPTARG" ;;
      h) usage_update_truststore_in_secret ;;
      *) usage_update_truststore_in_secret ;;
    esac
  done

  for cmd in kubectl jq base64; do
    if ! command -v "$cmd" &>/dev/null; then
      echo "Error: $cmd is required but not found." >&2
      exit 127
    fi
  done

  if [[ ! -f "$p12_file" ]]; then
    echo "Error: P12 file not found: $p12_file" >&2
    exit 2
  fi

  if [[ "$(uname)" == Darwin ]]; then
    NEW_B64="$(base64 < "$p12_file" | tr -d '\n')"
  else
    NEW_B64="$(base64 -w 0 < "$p12_file")"
  fi

  PATCH_JSON="$(jq -n --arg k "$key" --arg b "$NEW_B64" '{data: {($k): $b}}')"

  if kubectl get secret "$secret" -n "$namespace" &>/dev/null; then
    echo "Updating secret $secret in namespace $namespace (key: $key) ..." >&2
    kubectl patch secret "$secret" -n "$namespace" --type=merge -p "$PATCH_JSON"
  else
    echo "Secret $secret not found in namespace $namespace; creating it with key $key ..." >&2
    kubectl create secret generic "$secret" -n "$namespace" --from-file="$key=$p12_file"
  fi

  echo "Done. Secret $secret/$key updated from $p12_file"
}

usage_update_ca_pem_in_secret() {
  echo "Usage: $SCRIPT_NAME update-ca-pem-in-secret [-n namespace] [-s secret] [-k key] [-i pem_file]"
  echo ""
  echo "  -n namespace   Namespace (default: $DEFAULT_NAMESPACE)"
  echo "  -s secret      Secret name (default: $DEFAULT_SECRET)"
  echo "  -k key         Secret data key to update (default: $DEFAULT_CA_KEY)"
  echo "  -i pem_file    Input PEM file (default: $DEFAULT_UPLOAD_CA_PEM)"
  echo ""
  echo "Encodes the PEM file as base64 and updates the given key in the secret."
  exit 0
}

cmd_update_ca_pem_in_secret() {
  local namespace="$DEFAULT_NAMESPACE"
  local secret="$DEFAULT_SECRET"
  local key="$DEFAULT_CA_KEY"
  local pem_file="$DEFAULT_UPLOAD_CA_PEM"

  while getopts "n:s:k:i:h" opt; do
    case "$opt" in
      n) namespace="$OPTARG" ;;
      s) secret="$OPTARG" ;;
      k) key="$OPTARG" ;;
      i) pem_file="$OPTARG" ;;
      h) usage_update_ca_pem_in_secret ;;
      *) usage_update_ca_pem_in_secret ;;
    esac
  done

  for cmd in kubectl jq base64; do
    if ! command -v "$cmd" &>/dev/null; then
      echo "Error: $cmd is required but not found." >&2
      exit 127
    fi
  done

  if [[ ! -f "$pem_file" ]]; then
    echo "Error: PEM file not found: $pem_file" >&2
    exit 2
  fi

  if [[ "$(uname)" == Darwin ]]; then
    NEW_B64="$(base64 < "$pem_file" | tr -d '\n')"
  else
    NEW_B64="$(base64 -w 0 < "$pem_file")"
  fi

  PATCH_JSON="$(jq -n --arg k "$key" --arg b "$NEW_B64" '{data: {($k): $b}}')"

  if kubectl get secret "$secret" -n "$namespace" &>/dev/null; then
    echo "Updating secret $secret in namespace $namespace (key: $key) ..." >&2
    kubectl patch secret "$secret" -n "$namespace" --type=merge -p "$PATCH_JSON"
  else
    echo "Secret $secret not found in namespace $namespace; creating it with key $key ..." >&2
    kubectl create secret generic "$secret" -n "$namespace" --from-file="$key=$pem_file"
  fi

  echo "Done. Secret $secret/$key updated from $pem_file"
}

# List certificate subjects in a PEM file (one per line)
list_certs_in_pem() {
  local pem_file="$1"
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap "rm -rf '$tmpdir'" RETURN
  awk -v d="$tmpdir" '/-----BEGIN CERTIFICATE-----/{n++; f=d"/c"n".pem"} f{print > f} /-----END CERTIFICATE-----/{f=""}' "$pem_file" 2>/dev/null || true
  local c
  for c in "$tmpdir"/c*.pem; do
    [[ -f "$c" ]] || continue
    openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject=//'
  done
}

# List certificate subjects in a P12 file (one per line)
list_certs_in_p12() {
  local p12_file="$1"
  local password="$2"
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap "rm -rf '$tmpdir'" RETURN
  openssl pkcs12 -legacy -in "$p12_file" -passin "pass:$password" -nokeys -nodes 2>/dev/null \
    | awk -v d="$tmpdir" '/-----BEGIN CERTIFICATE-----/{n++; f=d"/c"n".pem"} f{print > f} /-----END CERTIFICATE-----/{f=""}'
  local c
  for c in "$tmpdir"/c*.pem; do
    [[ -f "$c" ]] || continue
    openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject=//'
  done
}

usage_refresh_secret_with_pem() {
  echo "Usage: $SCRIPT_NAME refresh-secret-with-pem [-n namespace] [-s secret] [-c pem_file]"
  echo ""
  echo "  -n namespace   Namespace (default: $DEFAULT_NAMESPACE)"
  echo "  -s secret      Secret name (default: $DEFAULT_SECRET)"
  echo "  -c pem_file    PEM file to merge into truststore and CA (default: $DEFAULT_MERGE_PEM)"
  echo ""
  echo "Retrieves truststore and CA from the secret, merges the PEM into both, then updates both keys in the secret."
  echo "Uses same default file names as other commands (e.g. agent-truststore-bk.p12, ca-bk.pem, agent-truststore-new.p12, ca-new.pem)."
  exit 0
}

cmd_refresh_secret_with_pem() {
  local namespace="$DEFAULT_NAMESPACE"
  local secret="$DEFAULT_SECRET"
  local pem_file="$DEFAULT_MERGE_PEM"

  while getopts "n:s:c:h" opt; do
    case "$opt" in
      n) namespace="$OPTARG" ;;
      s) secret="$OPTARG" ;;
      c) pem_file="$OPTARG" ;;
      h) usage_refresh_secret_with_pem ;;
      *) usage_refresh_secret_with_pem ;;
    esac
  done

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  SELF="${SCRIPT_DIR}/${SCRIPT_NAME}"

  if [[ ! -f "$pem_file" ]]; then
    echo "Error: PEM file not found: $pem_file" >&2
    exit 2
  fi

  echo "Step 1/6: Retrieving truststore from secret ..." >&2
  "$SELF" retrieve-agent-truststore -n "$namespace" -s "$secret" -o "$DEFAULT_OUTPUT" || exit $?

  echo "Step 2/6: Retrieving CA from secret ..." >&2
  "$SELF" retrieve-ca-pem -n "$namespace" -s "$secret" -o "$DEFAULT_CA_OUTPUT" || exit $?

  # Get P12 password from secret for merge step
  local password
  password="$(kubectl get secret "$secret" -n "$namespace" -o json 2>/dev/null | jq -r --arg k "$PASSWORD_KEY_IN_SECRET" '.data[$k] // empty')"
  if [[ -n "$password" ]]; then
    password="$(base64 -d <<< "$password" 2>/dev/null || base64 -D <<< "$password" 2>/dev/null)"
  fi
  password="${password:-password}"

  echo "Step 3/6: Merging PEM into truststore ..." >&2
  cp "$DEFAULT_OUTPUT" "$DEFAULT_UPLOAD_P12"
  "$SELF" merge-pem-into-p12 -i "$DEFAULT_OUTPUT" -c "$pem_file" -o "$DEFAULT_UPLOAD_P12" -w "$password" || exit $?

  echo "Step 4/6: Merging PEM into CA ..." >&2
  cp "$DEFAULT_CA_OUTPUT" "$DEFAULT_UPLOAD_CA_PEM"
  "$SELF" merge-pem-into-pem -i "$DEFAULT_CA_OUTPUT" -c "$pem_file" -o "$DEFAULT_UPLOAD_CA_PEM" || exit $?

  echo "" >&2
  echo "--- Certificates in truststore ($DEFAULT_UPLOAD_P12) to be uploaded ---" >&2
  while IFS= read -r line; do echo "  $line"; done < <(list_certs_in_p12 "$DEFAULT_UPLOAD_P12" "$password") >&2
  echo "" >&2
  echo "--- Certificates in CA ($DEFAULT_UPLOAD_CA_PEM) to be uploaded ---" >&2
  while IFS= read -r line; do echo "  $line"; done < <(list_certs_in_pem "$DEFAULT_UPLOAD_CA_PEM") >&2
  echo "" >&2
  read -r -p "Upload truststore to secret $secret in namespace $namespace? [y/N] " reply
  if [[ ! "$reply" =~ ^[yY]([eE][sS])?$ ]]; then
    echo "Aborted. Secret not updated." >&2
    exit 0
  fi

  echo "Step 5/6: Updating truststore in secret ..." >&2
  "$SELF" update-truststore-in-secret -n "$namespace" -s "$secret" -i "$DEFAULT_UPLOAD_P12" || exit $?

  echo "" >&2
  echo "--- Certificates in CA ($DEFAULT_UPLOAD_CA_PEM) to be uploaded ---" >&2
  while IFS= read -r line; do echo "  $line"; done < <(list_certs_in_pem "$DEFAULT_UPLOAD_CA_PEM") >&2
  echo "" >&2
  read -r -p "Upload CA to secret $secret in namespace $namespace? [y/N] " reply
  if [[ ! "$reply" =~ ^[yY]([eE][sS])?$ ]]; then
    echo "Aborted. CA not updated in secret." >&2
    exit 0
  fi

  echo "Step 6/6: Updating CA in secret ..." >&2
  "$SELF" update-ca-pem-in-secret -n "$namespace" -s "$secret" -i "$DEFAULT_UPLOAD_CA_PEM" || exit $?

  echo "Done. Secret $secret updated with truststore and ca.pem."
}

# Main
if [[ $# -eq 0 ]]; then
  usage_global
fi

COMMAND="${1:-}"
shift || true

case "$COMMAND" in
  retrieve-agent-truststore)
    cmd_retrieve_agent_truststore "$@"
    ;;
  retrieve-ca-pem)
    cmd_retrieve_ca_pem "$@"
    ;;
  merge-pem-into-p12)
    cmd_merge_pem_into_p12 "$@"
    ;;
  merge-pem-into-pem)
    cmd_merge_pem_into_pem "$@"
    ;;
  update-truststore-in-secret)
    cmd_update_truststore_in_secret "$@"
    ;;
  update-ca-pem-in-secret)
    cmd_update_ca_pem_in_secret "$@"
    ;;
  refresh-secret-with-pem)
    cmd_refresh_secret_with_pem "$@"
    ;;
  -h|--help)
    usage_global
    ;;
  *)
    echo "Error: Unknown command: $COMMAND" >&2
    usage_global
    ;;
esac
