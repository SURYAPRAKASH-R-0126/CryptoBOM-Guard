use crate::cbom::FindingInput;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tar::Archive;

struct ByteSig {
    name: &'static str,
    primitive: &'static str,
    quantum_vulnerable: bool,
    base_score: u32,
    bytes: &'static [u8],
    note: &'static str,
}

// Well-known cryptographic constants and DER-encoded OIDs found in compiled ELF binaries
const SIGNATURES: &[ByteSig] = &[
    ByteSig {
        name: "aes-sbox",
        primitive: "block-cipher",
        quantum_vulnerable: false,
        base_score: 25,
        bytes: &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76],
        note: "AES S-box lookup table detected in binary",
    },
    ByteSig {
        name: "rsa",
        primitive: "pke",
        quantum_vulnerable: true,
        base_score: 70,
        bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        note: "RSA OID (1.2.840.113549.1.1.1) detected in binary",
    },
    ByteSig {
        name: "ecc",
        primitive: "unknown",
        quantum_vulnerable: true,
        base_score: 70,
        bytes: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        note: "ECC ecPublicKey OID (1.2.840.10045.2.1) detected in binary",
    },
    // OpenSSL legacy symbol names
    ByteSig { name: "md5", primitive: "hash", quantum_vulnerable: false, base_score: 60, bytes: b"MD5_Init", note: "OpenSSL MD5_Init symbol found in binary" },
    ByteSig { name: "sha1", primitive: "hash", quantum_vulnerable: false, base_score: 60, bytes: b"SHA1_Init", note: "OpenSSL SHA1_Init symbol found in binary" },
    ByteSig { name: "des", primitive: "block-cipher", quantum_vulnerable: false, base_score: 70, bytes: b"DES_ecb_encrypt", note: "OpenSSL DES_ecb_encrypt symbol found in binary" },
    ByteSig { name: "rc4", primitive: "stream-cipher", quantum_vulnerable: false, base_score: 75, bytes: b"RC4_set_key", note: "OpenSSL RC4_set_key symbol found in binary" },
    ByteSig { name: "rsa", primitive: "pke", quantum_vulnerable: true, base_score: 70, bytes: b"RSA_generate_key", note: "OpenSSL RSA_generate_key symbol found in binary" },
    ByteSig { name: "tlsv1.0", primitive: "tls", quantum_vulnerable: false, base_score: 70, bytes: b"TLSv1_method", note: "OpenSSL TLSv1_method symbol found in binary" },
    ByteSig { name: "sslv3", primitive: "tls", quantum_vulnerable: false, base_score: 85, bytes: b"SSLv3_method", note: "OpenSSL SSLv3_method symbol found in binary" },
    // Go compiled stdlib crypto package symbols (observed in real Go ELF binaries)
    ByteSig { name: "md5", primitive: "hash", quantum_vulnerable: false, base_score: 60, bytes: b"crypto/md5.", note: "Go crypto/md5 symbol found in binary" },
    ByteSig { name: "sha1", primitive: "hash", quantum_vulnerable: false, base_score: 60, bytes: b"crypto/sha1.", note: "Go crypto/sha1 symbol found in binary" },
    ByteSig { name: "des", primitive: "block-cipher", quantum_vulnerable: false, base_score: 70, bytes: b"crypto/des.", note: "Go crypto/des symbol found in binary" },
    ByteSig { name: "rc4", primitive: "stream-cipher", quantum_vulnerable: false, base_score: 75, bytes: b"crypto/rc4.", note: "Go crypto/rc4 symbol found in binary" },
    ByteSig { name: "rsa", primitive: "pke", quantum_vulnerable: true, base_score: 70, bytes: b"crypto/rsa.", note: "Go crypto/rsa symbol found in binary" },
    ByteSig { name: "ecc", primitive: "unknown", quantum_vulnerable: true, base_score: 70, bytes: b"crypto/ecdsa.", note: "Go crypto/ecdsa symbol found in binary" },
];

pub fn is_binary_candidate(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("elf" | "so" | "bin" | "exe" | "dll")
    )
}

pub fn is_tar_layer(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("tar")
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn scan_bytes(location: &str, data: &[u8], source: &str) -> Vec<FindingInput> {
    let is_elf = data.starts_with(b"\x7fELF");
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for sig in SIGNATURES {
        if let Some(offset) = contains_subslice(data, sig.bytes) {
            if seen.insert(sig.name) {
                let asset_type = if sig.primitive == "tls" { "protocol" } else { "algorithm" };
                let elf_label = if is_elf { " [ELF]" } else { "" };
                findings.push(FindingInput {
                    location: location.to_string(),
                    line: offset, // Byte offset within the binary artifact
                    name: sig.name.to_string(),
                    asset_type: asset_type.to_string(),
                    primitive: sig.primitive.to_string(),
                    quantum_vulnerable: sig.quantum_vulnerable,
                    base_score: sig.base_score,
                    key_size: None,
                    language: "binary".to_string(),
                    source: source.to_string(),
                    note: format!("{}{} (offset 0x{:x})", sig.note, elf_label, offset),
                    protocol_version: if asset_type == "protocol" { Some(sig.name.replace("tlsv", "").replace("sslv", "")) } else { None },
                });
            }
        }
    }
    findings
}

pub fn scan_binary_file(path: &Path, location: &str) -> Vec<FindingInput> {
    let Ok(mut file) = File::open(path) else { return Vec::new() };
    let mut data = Vec::new();
    if file.read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    scan_bytes(location, &data, "rust-binary")
}

pub fn scan_tar_layer(path: &Path, layer_loc: &str) -> Vec<FindingInput> {
    let Ok(file) = File::open(path) else { return Vec::new() };
    let mut archive = Archive::new(file);
    let mut findings = Vec::new();
    if let Ok(entries) = archive.entries() {
        for entry in entries.flatten() {
            let inner = entry.path().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
            if inner.is_empty() || entry.size() > 64 * 1024 * 1024 {
                continue;
            }
            let mut buf = Vec::new();
            let mut entry = entry;
            if entry.read_to_end(&mut buf).is_ok() {
                let loc = format!("{layer_loc}!/{inner}");
                findings.extend(scan_bytes(&loc, &buf, "rust-docker-layer"));
            }
        }
    }
    findings
}
