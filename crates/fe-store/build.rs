//! `sqlx::migrate!` embebe `migrations/` en el binario: recompilar si cambia.
#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
