//! ajoq: a member's Falcon-512 tool.
//!   ajoq keygen <dir>/<name>           writes <name>.pk (897 B) and <name>.sk (keep private)
//!   ajoq hash <name>.pk                prints the key hash the circle stores
//!   ajoq sign <name> <hex-message>     prints a 666-byte signature as hex
use std::{env, fs, process::exit};

fn main() {
    let a: Vec<String> = env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("keygen") if a.len() == 3 => keygen(&a[2]),
        Some("hash") if a.len() == 3 => hash(&a[2]),
        Some("sign") if a.len() == 4 => sign(&a[2], &a[3]),
        _ => Err("usage: ajoq keygen <path/name> | hash <name.pk> | sign <path/name> <hex-message>".into()),
    };
    if let Err(e) = r {
        eprintln!("{e}");
        exit(1);
    }
}

fn keygen(base: &str) -> Result<(), String> {
    if fs::metadata(format!("{base}.sk")).is_ok() {
        return Err(format!("{base}.sk already exists; refusing to overwrite"));
    }
    let k = ajoq::Keypair::generate();
    fs::write(format!("{base}.pk"), k.pk).map_err(|e| e.to_string())?;
    write_private(&format!("{base}.sk"), k.secret_bytes())?;
    println!("{}", ajoq::hex(&k.key_hash()));
    Ok(())
}

fn hash(pk_path: &str) -> Result<(), String> {
    let pk: [u8; ajoq::PK_LEN] = fs::read(pk_path).map_err(|e| e.to_string())?.try_into().map_err(|_| "pk must be 897 bytes")?;
    println!("{}", ajoq::hex(&ajoq::key_hash(&pk)));
    Ok(())
}

fn sign(base: &str, msg_hex: &str) -> Result<(), String> {
    let pk = fs::read(format!("{base}.pk")).map_err(|e| e.to_string())?;
    let sk = fs::read(format!("{base}.sk")).map_err(|e| e.to_string())?;
    let k = ajoq::Keypair::from_bytes(&pk, &sk)?;
    println!("{}", ajoq::hex(&k.sign(&ajoq::unhex(msg_hex)?)));
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())
}
