//! ajoq: a member's Falcon-512 tool.
//!   ajoq keygen <dir>/<name>           writes <name>.pk (897 B) and <name>.sk (keep private)
//!   ajoq hash <name>.pk                prints the key hash the circle stores
//!   ajoq sign <name> <hex-message>     prints a 666-byte signature as hex
//!   ajoq sign-bind <name> <program> <circle> <member>
//!   ajoq sign-claim <name> <program> <circle> <member> <round> <recipient> <amount> <nonce> <expiry_slot>
//!   ajoq sign-approve <name> <program> <circle> <proposal> <kind> <target> <arg-hex> <member> <nonce>
//!     build the exact message the program checks (crate ajoq-msg) and print the signature as hex.
//!     Addresses are base58.
use std::{env, fs, process::exit};

fn main() {
    let a: Vec<String> = env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("keygen") if a.len() == 3 => keygen(&a[2]),
        Some("hash") if a.len() == 3 => hash(&a[2]),
        Some("sign") if a.len() == 4 => sign(&a[2], &a[3]),
        Some("sign-bind") if a.len() == 6 => (|| {
            let k = load(&a[2])?;
            let m = ajoq_msg::bind(&b58(&a[3])?, &b58(&a[4])?, &b58(&a[5])?, &k.key_hash());
            Ok(println!("{}", ajoq::hex(&k.sign(&m))))
        })(),
        Some("sign-claim") if a.len() == 11 => (|| {
            let k = load(&a[2])?;
            let m = ajoq_msg::claim(&b58(&a[3])?, &b58(&a[4])?, &b58(&a[5])?, num(&a[6])? as u8, &b58(&a[7])?,
                num(&a[8])?, num(&a[9])?, num(&a[10])?);
            Ok(println!("{}", ajoq::hex(&k.sign(&m))))
        })(),
        Some("sign-approve") if a.len() == 11 => (|| {
            let k = load(&a[2])?;
            let arg: [u8; 32] = ajoq::unhex(&a[8])?.try_into().map_err(|_| "arg must be 32 bytes hex")?;
            let m = ajoq_msg::approve(&b58(&a[3])?, &b58(&a[4])?, &b58(&a[5])?, num(&a[6])? as u8, &b58(&a[7])?,
                &arg, &b58(&a[9])?, num(&a[10])?);
            Ok(println!("{}", ajoq::hex(&k.sign(&m))))
        })(),
        _ => Err("usage: ajoq keygen|hash|sign|sign-bind|sign-claim|sign-approve (see source header)".into()),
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

fn load(base: &str) -> Result<ajoq::Keypair, String> {
    let pk = fs::read(format!("{base}.pk")).map_err(|e| e.to_string())?;
    let sk = fs::read(format!("{base}.sk")).map_err(|e| e.to_string())?;
    ajoq::Keypair::from_bytes(&pk, &sk)
}

fn sign(base: &str, msg_hex: &str) -> Result<(), String> {
    let k = load(base)?;
    println!("{}", ajoq::hex(&k.sign(&ajoq::unhex(msg_hex)?)));
    Ok(())
}

fn num(s: &str) -> Result<u64, String> {
    s.parse().map_err(|_| format!("not a number: {s}"))
}

/// Minimal base58 decode for 32-byte Solana addresses.
fn b58(s: &str) -> Result<[u8; 32], String> {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out: Vec<u8> = vec![];
    for c in s.bytes() {
        let mut carry = A.iter().position(|&x| x == c).ok_or(format!("bad base58: {s}"))? as u32;
        for b in out.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push(carry as u8);
            carry >>= 8;
        }
    }
    for c in s.bytes() {
        if c == b'1' { out.push(0) } else { break }
    }
    out.reverse();
    if out.len() > 32 {
        return Err(format!("not a 32-byte address: {s}"));
    }
    let mut a = [0u8; 32];
    a[32 - out.len()..].copy_from_slice(&out);
    Ok(a)
}

#[cfg(unix)]
fn write_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())
}
