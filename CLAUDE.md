# Facturación electrónica DIAN — Rust + Docker

Requisitos y plan por fases: [requisitos_proyecto_facturacion_docker_rust.md](requisitos_proyecto_facturacion_docker_rust.md).

## Prohibiciones generales (aplican a la sesión principal y a todos los agentes)
- **Prohibido hacer `git commit` y `git push`**, en cualquier forma. Los commits y pushes los hace el usuario.
- **Prohibido leer, crear o editar archivos `.env` / `.env.*`.** Solo se permiten plantillas con valores ficticios: `.env.example`, `.env.sample`, `.env.template`, `.env.dist`.
- Nada de secretos (PIN, clave técnica, llaves, certificados, contraseñas) en código, pruebas, logs, Dockerfiles ni compose.

Estas reglas las hace cumplir el hook `.claude/hooks/proteger.py` y las reglas `deny` de `.claude/settings.json`. No intentes evadirlas.

## Agentes (`.claude/agents/`)
| Agente | Rol |
| --- | --- |
| `orquestador` | Hilo principal: planifica por fases, delega y verifica criterios de salida. Iniciar con `claude --agent orquestador`. |
| `explorador` | Solo lectura: código y documentación oficial DIAN / crates. |
| `implementador` | Escribe código Rust, Docker, migraciones y pruebas. |
| `revisor` | Revisa corrección DIAN, seguridad y rendimiento; no edita. |

Flujo: orquestador → explorador (contexto) → implementador → revisor → (repetir hasta APROBADO) → orquestador verifica.

## Estándares mínimos
- `#![forbid(unsafe_code)]`, `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Dinero con `rust_decimal`, nunca `f64`. Hora con zona `-05:00`.
