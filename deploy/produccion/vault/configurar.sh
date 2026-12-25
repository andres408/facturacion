#!/bin/sh
# Dentro del contenedor de Vault, después de `vault login`. Lo corre
# scripts/configurar-vault.sh. Se puede repetir. Escribe en stdout
# "<archivo> <valor>" de las credenciales de cada servicio.
set -eu
{
  vault token lookup >/dev/null || { echo "ERROR: entre primero con: vault login" >&2; exit 1; }
  tiene() { vault "$1" list -format=json | grep -q "\"$2/\""; }
  # Auditoría a los logs del contenedor (Vault guarda los valores con HMAC).
  vault audit list -format=json 2>/dev/null | grep -q '"stdout/"' || vault audit enable -path=stdout file file_path=stdout
  tiene secrets secret  || vault secrets enable -path=secret -version=2 kv
  tiene secrets transit || vault secrets enable transit
  tiene auth approle    || vault auth enable approle
  # Emitir y firmar: nada de leer la llave, administrarla ni escribir secretos.
  vault policy write fe-servicio - <<'P'
path "transit/sign/firma-dian/*" { capabilities = ["update"] }
path "secret/data/fe/*" { capabilities = ["read"] }
P
  vault policy write fe-respaldo - <<'P'
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
P
  rol() { # $1 rol, $2 política. Token corto que el agente renueva.
    vault write "auth/approle/role/$1" token_policies="$2" token_no_default_policy=false \
      token_period=1h secret_id_ttl=0 secret_id_num_uses=0
  }
  rol fe-api fe-servicio
  rol fe-worker fe-servicio
  rol fe-respaldo fe-respaldo
  # Anula las credenciales y los tokens emitidos antes.
  for r in api worker respaldo; do
    for a in $(vault list -format=json "auth/approle/role/fe-${r}/secret-id" 2>/dev/null | tr -d '[]{}",'); do
      vault write "auth/approle/role/fe-${r}/secret-id-accessor/destroy" secret_id_accessor="${a}"
    done
  done
  vault lease revoke -prefix auth/approle/login
} >&2
for r in api worker respaldo; do
  echo "vault_${r}_role_id $(vault read -field=role_id "auth/approle/role/fe-${r}/role-id")"
  echo "vault_${r}_secret_id $(vault write -f -field=secret_id "auth/approle/role/fe-${r}/secret-id")"
done
