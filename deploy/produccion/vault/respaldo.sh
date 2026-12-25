#!/bin/sh
# Copia diaria de Vault. Va cifrada con las llaves de desbloqueo: sin 3 de las 5
# no se abre. fe-respaldo la lleva al destino de los respaldos.
set -eu
trap 'exit 0' TERM INT
entrar() {
  VAULT_TOKEN="$(vault write -field=token auth/approle/login role_id=@/run/secrets/role_id secret_id=@/run/secrets/secret_id)"
  export VAULT_TOKEN
}
while :; do
  espera=900
  ultima="$(ls /vault/logs | sed -n 's/^\([0-9]*\)\.snap$/\1/p' | sort -n | sed -n '$p')"
  if [ "$(date +%s)" -lt $(( ${ultima:-0} + 86400 )) ]; then
    espera=600
  elif entrar && vault operator raft snapshot save /vault/logs/parcial; then
    # La lee fe-respaldo, con otro usuario; el contenido ya va cifrado.
    chmod 0644 /vault/logs/parcial
    mv /vault/logs/parcial "/vault/logs/$(date +%s).snap"
    echo "copia de Vault guardada"
    ls /vault/logs | sed -n '/^[0-9]*\.snap$/p' | sort -rn | sed 1,14d | while IFS= read -r v; do rm -f "/vault/logs/${v}"; done
  else
    echo "no se pudo copiar Vault (¿sellado o sin configurar?); reintento en 15 min" >&2
    rm -f /vault/logs/parcial
  fi
  sleep "${espera}" & wait $!
done
