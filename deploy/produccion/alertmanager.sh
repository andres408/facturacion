#!/bin/sh
# Arma la configuración con el SMTP real a partir de la de desarrollo, para que
# las rutas y los textos de los avisos sean los mismos.
set -eu
conf=/tmp/alertmanager.yml
for v in "${FE_SMTP_HOST}" "${FE_SMTP_PUERTO}" "${FE_AVISOS_DE}" "${FE_AVISOS_PARA}"; do
  case "${v}" in ''|*[!A-Za-z0-9@._+,\ -]*) echo "valor SMTP inválido: ${v}" >&2; exit 1 ;; esac
done
smtp="  smtp_smarthost: '${FE_SMTP_HOST}:${FE_SMTP_PUERTO}'\n  smtp_from: '${FE_AVISOS_DE}'\n  smtp_require_tls: true"
usuario="$(tr -d '\r\n' < /run/secrets/smtp_usuario)"
if [ -n "${usuario}" ]; then
  case "${usuario}" in *[!A-Za-z0-9@._+=/-]*) echo "usuario SMTP inválido" >&2; exit 1 ;; esac
  smtp="${smtp}\n  smtp_auth_username: '${usuario}'\n  smtp_auth_password_file: /run/secrets/smtp_clave"
fi
[ -z "${FE_AVISOS_CA:-}" ] || smtp="${smtp}\n  smtp_tls_config: { ca_file: ${FE_AVISOS_CA} }"
sed -e "s|^  smtp_smarthost:.*|${smtp}|" -e '/^  smtp_from: .*fe-dev/d' -e '/^  smtp_require_tls: false/d' \
  -e "s|- to: operaciones@.*|- to: '${FE_AVISOS_PARA}'|" /etc/alertmanager/alertmanager.yml > "${conf}"
! grep -q 'fe-dev\|mailpit' "${conf}" || [ -n "${FE_AVISOS_CA:-}" ] || { echo "quedó configuración de desarrollo" >&2; exit 1; }
exec /bin/alertmanager --config.file="${conf}" --storage.path=/alertmanager --cluster.listen-address=
