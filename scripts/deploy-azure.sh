#!/usr/bin/env bash
# One command for a dedicated USB Control console in the subscription you are logged into.
# This does not print passwords. A second run reuses the passwords already in Key Vault.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
customer="${CUSTOMER_NAME:-}"
location="${LOCATION:-eastus}"
group="${RESOURCE_GROUP:-}"
subscription="${SUBSCRIPTION:-}"
tenant="${TENANT:-}"
network="${NETWORK_MODE:-private}"
image="${CONTAINER_IMAGE:-}"
demo="${USBC_DEMO:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --customer) customer="$2"; shift 2 ;;
    --location) location="$2"; shift 2 ;;
    --resource-group) group="$2"; shift 2 ;;
    --subscription) subscription="$2"; shift 2 ;;
    --tenant) tenant="$2"; shift 2 ;;
    --network) network="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    --demo) demo="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$customer" || -z "$group" ]]; then
  echo "Usage: scripts/deploy-azure.sh --customer NAME --resource-group NAME [--location eastus] [--subscription ID] [--tenant ID] [--network public|private] [--image ACR/usb-control:tag]" >&2
  exit 2
fi

if [[ -n "$tenant" ]]; then
  az login --tenant "$tenant" >/dev/null
fi
if [[ -n "$subscription" ]]; then
  az account set --subscription "$subscription"
fi

az group create --name "$group" --location "$location" --tags product=usb-control customer="$customer" >/dev/null

vault="$(az keyvault list --resource-group "$group" --query "[?starts_with(name, 'usb-kv-')].name | [0]" -o tsv 2>/dev/null || true)"
postgres_password="${POSTGRES_ADMIN_PASSWORD:-}"
app_password="${POSTGRES_APP_PASSWORD:-}"
session_secret="${USBC_SESSION_SECRET:-}"
audit_key="${USBC_AUDIT_KEY:-}"
ca_passphrase="${USBC_CA_PASSPHRASE:-}"
reuse() {
  local name="$1"
  if [[ -n "$vault" ]]; then
    az keyvault secret show --vault-name "$vault" --name "$name" --query value -o tsv 2>/dev/null || true
  fi
}
if [[ -z "$postgres_password" ]]; then postgres_password="$(reuse postgres-admin-password)"; fi
if [[ -z "$app_password" ]]; then app_password="$(reuse postgres-app-password)"; fi
if [[ -z "$session_secret" ]]; then session_secret="$(reuse usbc-session-secret)"; fi
if [[ -z "$audit_key" ]]; then audit_key="$(reuse usbc-audit-key)"; fi
if [[ -z "$ca_passphrase" ]]; then ca_passphrase="$(reuse usbc-ca-passphrase)"; fi
if [[ -z "$postgres_password" ]]; then postgres_password="Aa1$(openssl rand -hex 16)"; fi
if [[ -z "$app_password" ]]; then app_password="$(openssl rand -hex 24)"; fi
if [[ -z "$session_secret" ]]; then session_secret="$(openssl rand -hex 32)"; fi
if [[ -z "$audit_key" ]]; then audit_key="$(openssl rand -hex 32)"; fi
if [[ -z "$ca_passphrase" ]]; then ca_passphrase="$(openssl rand -hex 24)"; fi

param_file="$(mktemp)"
chmod 600 "$param_file"
trap 'rm -f "$param_file"' EXIT
CUSTOMER_NAME="$customer" LOCATION="$location" NETWORK_MODE="$network" USBC_DEMO="$demo" \
POSTGRES_ADMIN_PASSWORD="$postgres_password" POSTGRES_APP_PASSWORD="$app_password" \
USBC_SESSION_SECRET="$session_secret" USBC_AUDIT_KEY="$audit_key" USBC_CA_PASSPHRASE="$ca_passphrase" \
CONTAINER_IMAGE="$image" \
ENTRA_CLIENT_ID="${ENTRA_CLIENT_ID:-}" ENTRA_CLIENT_SECRET="${ENTRA_CLIENT_SECRET:-}" \
ENTRA_TENANT_ID="${ENTRA_TENANT_ID:-}" ENTRA_REDIRECT_URI="${ENTRA_REDIRECT_URI:-}" \
AD_LDAPS_URL="${AD_LDAPS_URL:-}" AD_BIND_DN="${AD_BIND_DN:-}" AD_BIND_PASSWORD="${AD_BIND_PASSWORD:-}" \
python3 - "$param_file" <<'PY'
import json, os, sys
path = sys.argv[1]
params = {
  "customerName": {"value": os.environ["CUSTOMER_NAME"]},
  "location": {"value": os.environ["LOCATION"]},
  "networkMode": {"value": os.environ["NETWORK_MODE"]},
  "demoData": {"value": os.environ["USBC_DEMO"]},
  "postgresAdminPassword": {"value": os.environ["POSTGRES_ADMIN_PASSWORD"]},
  "postgresAppPassword": {"value": os.environ["POSTGRES_APP_PASSWORD"]},
  "sessionSecret": {"value": os.environ["USBC_SESSION_SECRET"]},
  "auditKey": {"value": os.environ["USBC_AUDIT_KEY"]},
  "caPassphrase": {"value": os.environ["USBC_CA_PASSPHRASE"]},
}
if os.environ.get("CONTAINER_IMAGE"):
  params["containerImage"] = {"value": os.environ["CONTAINER_IMAGE"]}
if os.environ.get("ENTRA_CLIENT_ID") and os.environ.get("ENTRA_CLIENT_SECRET"):
  params["entraClientId"] = {"value": os.environ["ENTRA_CLIENT_ID"]}
  params["entraClientSecret"] = {"value": os.environ["ENTRA_CLIENT_SECRET"]}
  params["entraTenantId"] = {"value": os.environ.get("ENTRA_TENANT_ID", "")}
  params["entraRedirectUri"] = {"value": os.environ.get("ENTRA_REDIRECT_URI", "")}
if os.environ.get("AD_LDAPS_URL") and os.environ.get("AD_BIND_PASSWORD"):
  params["adLdapsUrl"] = {"value": os.environ["AD_LDAPS_URL"]}
  params["adBindDn"] = {"value": os.environ.get("AD_BIND_DN", "")}
  params["adBindPassword"] = {"value": os.environ["AD_BIND_PASSWORD"]}
with open(path, "w") as handle:
  json.dump(params, handle)
PY

az deployment group create --resource-group "$group" --template-file "$root/infra/main.bicep" --parameters @"$param_file"
echo "Deployment finished. Passwords were not printed. Set any missing Entra and Active Directory secrets in Key Vault, then create a new revision if the container app was already running."
