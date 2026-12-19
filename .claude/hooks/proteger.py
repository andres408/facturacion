#!/usr/bin/env python3
"""Hook PreToolUse: bloquea el acceso a archivos .env y los comandos git commit / git push.

Se permite el acceso a plantillas sin secretos: .env.example, .env.sample, .env.template, .env.dist.
"""
import json
import os
import re
import sys

PLANTILLAS = {"example", "sample", "template", "dist"}

# Rutas tipo .env, .env.local, config/.env.prod, produccion.env
RE_ENV_EN_TEXTO = re.compile(r"(?:^|[\s/'\"=<>:(`])((?:[\w.-]*\.)?\.?env(?:\.[\w-]+)*)(?=$|[\s'\";|&)<>`*])")

# git [opciones] commit|push, también tras ; && || | ( $( `
RE_GIT = re.compile(
    r"(?:^|[;&|(`\s]|\$\()\s*(?:\S*/)?git\b(?:\s+(?:-[Cc]\s+\S+|--?[\w-]+(?:=\S+)?))*\s+(commit|push)\b"
)


def es_env(nombre: str) -> bool:
    base = os.path.basename(nombre.strip().strip("'\""))
    if not base:
        return False
    if base == ".env" or base.endswith(".env"):
        return True
    if base.startswith(".env."):
        sufijo = base[len(".env."):]
        return sufijo.lower() not in PLANTILLAS
    return False


def comando_toca_env(cmd: str) -> bool:
    for m in RE_ENV_EN_TEXTO.finditer(cmd):
        token = m.group(1)
        if "env" in token and (token.startswith(".env") or token.endswith(".env") or ".env." in token):
            if es_env(token):
                return True
    return False


def denegar(motivo: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": motivo,
        }
    }))
    sys.exit(0)


def main() -> None:
    try:
        datos = json.load(sys.stdin)
    except Exception:
        # Si no se puede leer la entrada, bloquear por seguridad.
        print("Hook proteger.py: entrada inválida", file=sys.stderr)
        sys.exit(2)

    herramienta = datos.get("tool_name", "")
    entrada = datos.get("tool_input", {}) or {}

    if herramienta == "Bash":
        cmd = entrada.get("command", "")
        if RE_GIT.search(cmd):
            denegar("Prohibido: git commit y git push están bloqueados en este proyecto. Los hace el usuario.")
        if comando_toca_env(cmd):
            denegar("Prohibido: no se permite acceder a archivos .env (use .env.example para plantillas).")
        return

    candidatos = [
        entrada.get("file_path"),
        entrada.get("notebook_path"),
        entrada.get("path"),
        entrada.get("pattern") if herramienta == "Glob" else None,
        entrada.get("glob") if herramienta == "Grep" else None,
    ]
    for c in candidatos:
        if isinstance(c, str) and c and (es_env(c) or comando_toca_env(c)):
            denegar(f"Prohibido: no se permite acceder a archivos .env ({os.path.basename(c)}).")


if __name__ == "__main__":
    main()
