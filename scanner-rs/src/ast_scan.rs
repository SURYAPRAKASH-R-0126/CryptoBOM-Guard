use crate::cbom::FindingInput;
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Copy)]
pub enum Lang {
    Python,
    Java,
    Go,
    Cpp,
}

impl Lang {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "py" => Some(Self::Python),
            "java" => Some(Self::Java),
            "go" => Some(Self::Go),
            "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => Some(Self::Cpp),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Java => "java",
            Self::Go => "go",
            Self::Cpp => "cpp",
        }
    }
}

pub fn scan_source(location: &str, code: &str, lang: Lang) -> Vec<FindingInput> {
    let mut parser = Parser::new();
    let ts_lang = match lang {
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    };
    if parser.set_language(&ts_lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(code, None) else {
        return Vec::new();
    };

    let bytes = code.as_bytes();
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    let mut py_aliases = HashMap::new();
    let mut java_last_kpg_var: Option<usize> = None;

    if matches!(lang, Lang::Python) {
        collect_python_aliases(tree.root_node(), bytes, &mut py_aliases);
    }

    walk(
        tree.root_node(),
        bytes,
        location,
        lang,
        &py_aliases,
        &mut java_last_kpg_var,
        &mut seen,
        &mut findings,
    );
    findings
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn strip_quotes(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'')
}

fn extract_first_int(node: Node, src: &[u8]) -> Option<u32> {
    if node.kind() == "integer" || node.kind() == "int_literal" || node.kind() == "number_literal" || node.kind() == "decimal_integer_literal" {
        return node_text(node, src).replace('_', "").parse::<u32>().ok();
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(v) = extract_first_int(child, src) {
            if matches!(v, 512 | 768 | 1024 | 1536 | 2048 | 3072 | 4096) {
                return Some(v);
            }
        }
    }
    None
}

fn extract_key_size_from_args(args: Node, src: &[u8]) -> Option<u32> {
    let mut cursor = args.walk();
    for child in args.children(&mut cursor) {
        if let Some(v) = extract_first_int(child, src) {
            if matches!(v, 512 | 768 | 1024 | 1536 | 2048 | 3072 | 4096) {
                return Some(v);
            }
        }
    }
    None
}

fn collect_python_aliases(node: Node, src: &[u8], aliases: &mut HashMap<String, String>) {
    if node.kind() == "import_from_statement" {
        if let Some(module_node) = node.child_by_field_name("module_name") {
            let module = node_text(module_node, src);
            let mut cursor = node.walk();
            for child in node.children_by_field_name("name", &mut cursor) {
                if child.kind() == "aliased_import" {
                    let orig = child.child_by_field_name("name").map(|n| node_text(n, src)).unwrap_or("");
                    let local = child.child_by_field_name("alias").map(|n| node_text(n, src)).unwrap_or("");
                    if !orig.is_empty() && !local.is_empty() {
                        aliases.insert(local.to_string(), format!("{module}.{orig}"));
                    }
                } else {
                    let name = node_text(child, src);
                    if !name.is_empty() {
                        aliases.insert(name.to_string(), format!("{module}.{name}"));
                    }
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_python_aliases(child, src, aliases);
    }
}

fn push_unique(
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
    input: FindingInput,
) {
    let key = format!("{}:{}:{}", input.location, input.name, input.line);
    if seen.insert(key) {
        out.push(input);
    }
}

fn resolve_py_name(raw: &str, aliases: &HashMap<String, String>) -> String {
    let mut parts = raw.split('.');
    if let Some(first) = parts.next() {
        if let Some(mapped) = aliases.get(first) {
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                return mapped.clone();
            }
            return format!("{mapped}.{}", rest.join("."));
        }
    }
    raw.to_string()
}

#[allow(clippy::too_many_arguments)]
fn walk(
    node: Node,
    src: &[u8],
    location: &str,
    lang: Lang,
    py_aliases: &HashMap<String, String>,
    java_last_kpg_line: &mut Option<usize>,
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
) {
    let line = node.start_position().row + 1;

    match lang {
        Lang::Python => check_python(node, src, location, line, py_aliases, seen, out),
        Lang::Java => check_java(node, src, location, line, java_last_kpg_line, seen, out),
        Lang::Go => check_go(node, src, location, line, seen, out),
        Lang::Cpp => check_cpp(node, src, location, line, seen, out),
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, src, location, lang, py_aliases, java_last_kpg_line, seen, out);
    }
}

fn make_algo(
    location: &str,
    line: usize,
    name: &str,
    primitive: &str,
    q_vuln: bool,
    base: u32,
    key_size: Option<u32>,
    lang: Lang,
    note: &str,
) -> FindingInput {
    FindingInput {
        location: location.to_string(),
        line,
        name: name.to_string(),
        asset_type: "algorithm".to_string(),
        primitive: primitive.to_string(),
        quantum_vulnerable: q_vuln,
        base_score: base,
        key_size,
        language: lang.name().to_string(),
        source: "rust-treesitter".to_string(),
        note: note.to_string(),
        protocol_version: None,
    }
}

fn make_proto(
    location: &str,
    line: usize,
    name: &str,
    version: &str,
    base: u32,
    lang: Lang,
    note: &str,
) -> FindingInput {
    FindingInput {
        location: location.to_string(),
        line,
        name: name.to_string(),
        asset_type: "protocol".to_string(),
        primitive: "tls".to_string(),
        quantum_vulnerable: false,
        base_score: base,
        key_size: None,
        language: lang.name().to_string(),
        source: "rust-treesitter".to_string(),
        note: note.to_string(),
        protocol_version: Some(version.to_string()),
    }
}

fn check_python(
    node: Node,
    src: &[u8],
    loc: &str,
    line: usize,
    aliases: &HashMap<String, String>,
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
) {
    if node.kind() == "call" {
        let Some(func) = node.child_by_field_name("function") else { return };
        let args = node.child_by_field_name("arguments");
        let resolved = resolve_py_name(node_text(func, src), aliases);
        let key_size = args.and_then(|a| extract_key_size_from_args(a, src));

        let hit = match resolved.as_str() {
            "hashlib.md5" => Some(("md5", "hash", false, 60, "Broken hash algorithm")),
            "hashlib.sha1" => Some(("sha1", "hash", false, 60, "Deprecated collision-prone hash")),
            "DES.new" | "Crypto.Cipher.DES.new" => Some(("des", "block-cipher", false, 70, "56-bit key; brute-forceable")),
            "DES3.new" | "Crypto.Cipher.DES3.new" => Some(("3des", "block-cipher", false, 55, "Legacy 64-bit block cipher")),
            "Blowfish.new" | "Crypto.Cipher.Blowfish.new" => Some(("blowfish", "block-cipher", false, 55, "Legacy 64-bit block cipher")),
            "ARC4.new" | "Crypto.Cipher.ARC4.new" | "RC4.new" => Some(("rc4", "stream-cipher", false, 75, "Broken stream cipher")),
            "RSA.generate" | "Crypto.PublicKey.RSA.generate" | "rsa.generate_private_key" => Some(("rsa", "pke", true, 70, "Vulnerable to Shor's algorithm")),
            "ECC.generate" | "Crypto.PublicKey.ECC.generate" | "ec.generate_private_key" => Some(("ecc", "unknown", true, 70, "Vulnerable to Shor's algorithm")),
            "DSA.generate" | "Crypto.PublicKey.DSA.generate" => Some(("dsa", "signature", true, 75, "Deprecated & quantum-vulnerable")),
            _ => None,
        };
        if let Some((name, prim, qv, base, note)) = hit {
            push_unique(seen, out, make_algo(loc, line, name, prim, qv, base, key_size, Lang::Python, note));
        }

        if resolved == "hashlib.new" {
            if let Some(a) = args {
                let text = node_text(a, src).to_ascii_lowercase();
                if text.contains("\"md5\"") || text.contains("'md5'") {
                    push_unique(seen, out, make_algo(loc, line, "md5", "hash", false, 60, None, Lang::Python, "Dynamic hashlib.new('md5')"));
                } else if text.contains("\"sha1\"") || text.contains("'sha1'") {
                    push_unique(seen, out, make_algo(loc, line, "sha1", "hash", false, 60, None, Lang::Python, "Dynamic hashlib.new('sha1')"));
                }
            }
        }
        if (resolved == "AES.new" || resolved == "Crypto.Cipher.AES.new") && node_text(node, src).contains("MODE_ECB") {
            push_unique(seen, out, make_algo(loc, line, "aes-ecb", "block-cipher", false, 65, None, Lang::Python, "ECB mode leaks plaintext patterns"));
        }
    } else if node.kind() == "attribute" {
        match node_text(node, src) {
            "ssl.PROTOCOL_SSLv2" => push_unique(seen, out, make_proto(loc, line, "sslv2", "2.0", 85, Lang::Python, "SSLv2 is critically broken")),
            "ssl.PROTOCOL_SSLv3" => push_unique(seen, out, make_proto(loc, line, "sslv3", "3.0", 85, Lang::Python, "SSLv3 vulnerable to POODLE")),
            "ssl.PROTOCOL_TLSv1" => push_unique(seen, out, make_proto(loc, line, "tlsv1.0", "1.0", 70, Lang::Python, "TLS 1.0 deprecated (RFC 8996)")),
            "ssl.PROTOCOL_TLSv1_1" => push_unique(seen, out, make_proto(loc, line, "tlsv1.1", "1.1", 65, Lang::Python, "TLS 1.1 deprecated (RFC 8996)")),
            _ => {}
        }
    }
}

fn check_java(
    node: Node,
    src: &[u8],
    loc: &str,
    line: usize,
    last_kpg_idx: &mut Option<usize>,
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
) {
    if node.kind() != "method_invocation" {
        return;
    }
    let text = node_text(node, src);
    let args_node = node.child_by_field_name("arguments");
    let first_arg = args_node
        .and_then(|a| {
            let mut c = a.walk();
            a.named_children(&mut c).next()
        })
        .map(|n| strip_quotes(node_text(n, src)).to_ascii_uppercase())
        .unwrap_or_default();

    if text.contains("Cipher.getInstance") {
        if first_arg == "DES" || first_arg.starts_with("DES/") {
            push_unique(seen, out, make_algo(loc, line, "des", "block-cipher", false, 70, Some(56), Lang::Java, "Java Cipher.getInstance(\"DES\")"));
        } else if first_arg.starts_with("DESEDE") {
            push_unique(seen, out, make_algo(loc, line, "3des", "block-cipher", false, 55, None, Lang::Java, "Legacy 3DES cipher"));
        } else if first_arg == "RC4" || first_arg.starts_with("ARCFOUR") {
            push_unique(seen, out, make_algo(loc, line, "rc4", "stream-cipher", false, 75, None, Lang::Java, "Broken RC4 stream cipher"));
        } else if first_arg.contains("/ECB/") {
            push_unique(seen, out, make_algo(loc, line, "aes-ecb", "block-cipher", false, 65, None, Lang::Java, "ECB mode leaks plaintext patterns"));
        }
    } else if text.contains("MessageDigest.getInstance") {
        if first_arg == "MD5" {
            push_unique(seen, out, make_algo(loc, line, "md5", "hash", false, 60, None, Lang::Java, "Weak MD5 MessageDigest"));
        } else if first_arg == "SHA-1" || first_arg == "SHA1" {
            push_unique(seen, out, make_algo(loc, line, "sha1", "hash", false, 60, None, Lang::Java, "Deprecated SHA-1 MessageDigest"));
        }
    } else if text.contains("KeyPairGenerator.getInstance") {
        if first_arg == "RSA" {
            *last_kpg_idx = Some(out.len());
            push_unique(seen, out, make_algo(loc, line, "rsa", "pke", true, 70, None, Lang::Java, "Java RSA KeyPairGenerator (quantum-vulnerable)"));
        } else if first_arg == "EC" {
            *last_kpg_idx = Some(out.len());
            push_unique(seen, out, make_algo(loc, line, "ecc", "unknown", true, 70, None, Lang::Java, "Java EC KeyPairGenerator (quantum-vulnerable)"));
        } else if first_arg == "DSA" {
            *last_kpg_idx = Some(out.len());
            push_unique(seen, out, make_algo(loc, line, "dsa", "signature", true, 75, None, Lang::Java, "Java DSA KeyPairGenerator"));
        }
    } else if text.contains(".initialize(") {
        if let (Some(idx), Some(a)) = (*last_kpg_idx, args_node) {
            if let Some(bits) = extract_key_size_from_args(a, src) {
                if let Some(prev) = out.get_mut(idx) {
                    prev.key_size = Some(bits);
                    if bits < 2048 {
                        prev.note = format!("{} (weak {bits}-bit key!)", prev.note);
                    }
                }
            }
            *last_kpg_idx = None;
        }
    }
}

fn check_go(
    node: Node,
    src: &[u8],
    loc: &str,
    line: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
) {
    if node.kind() == "call_expression" {
        let Some(func) = node.child_by_field_name("function") else { return };
        let fname = node_text(func, src);
        let key_size = node.child_by_field_name("arguments").and_then(|a| extract_key_size_from_args(a, src));
        let hit = match fname {
            "md5.New" | "md5.Sum" => Some(("md5", "hash", false, 60, "Go crypto/md5")),
            "sha1.New" | "sha1.Sum" => Some(("sha1", "hash", false, 60, "Go crypto/sha1")),
            "des.NewCipher" => Some(("des", "block-cipher", false, 70, "Go crypto/des (56-bit)")),
            "des.NewTripleDESCipher" => Some(("3des", "block-cipher", false, 55, "Go 3DES cipher")),
            "rc4.NewCipher" => Some(("rc4", "stream-cipher", false, 75, "Go crypto/rc4")),
            "rsa.GenerateKey" => Some(("rsa", "pke", true, 70, "Go rsa.GenerateKey (quantum-vulnerable)")),
            "ecdsa.GenerateKey" => Some(("ecc", "unknown", true, 70, "Go ecdsa.GenerateKey (quantum-vulnerable)")),
            "dsa.GenerateParameters" => Some(("dsa", "signature", true, 75, "Go crypto/dsa")),
            _ => None,
        };
        if let Some((name, prim, qv, base, note)) = hit {
            push_unique(seen, out, make_algo(loc, line, name, prim, qv, base, key_size, Lang::Go, note));
        }
    } else if node.kind() == "selector_expression" {
        match node_text(node, src) {
            "tls.VersionSSL30" => push_unique(seen, out, make_proto(loc, line, "sslv3", "3.0", 85, Lang::Go, "SSL 3.0 critically broken")),
            "tls.VersionTLS10" => push_unique(seen, out, make_proto(loc, line, "tlsv1.0", "1.0", 70, Lang::Go, "TLS 1.0 deprecated (RFC 8996)")),
            "tls.VersionTLS11" => push_unique(seen, out, make_proto(loc, line, "tlsv1.1", "1.1", 65, Lang::Go, "TLS 1.1 deprecated (RFC 8996)")),
            _ => {}
        }
    }
}

fn check_cpp(
    node: Node,
    src: &[u8],
    loc: &str,
    line: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<FindingInput>,
) {
    if node.kind() != "call_expression" {
        return;
    }
    let Some(func) = node.child_by_field_name("function") else { return };
    let fname = node_text(func, src);
    let key_size = node.child_by_field_name("arguments").and_then(|a| extract_key_size_from_args(a, src));
    let hit = match fname {
        "MD5" | "MD5_Init" | "EVP_md5" => Some(("md5", "hash", false, 60, "OpenSSL MD5 call")),
        "SHA1" | "SHA1_Init" | "EVP_sha1" => Some(("sha1", "hash", false, 60, "OpenSSL SHA-1 call")),
        "DES_set_key" | "DES_ecb_encrypt" | "EVP_des_ecb" => Some(("des", "block-cipher", false, 70, "OpenSSL DES call")),
        "RC4" | "RC4_set_key" | "EVP_rc4" => Some(("rc4", "stream-cipher", false, 75, "OpenSSL RC4 call")),
        "EVP_aes_128_ecb" | "EVP_aes_256_ecb" => Some(("aes-ecb", "block-cipher", false, 65, "OpenSSL AES-ECB mode")),
        "RSA_generate_key" | "RSA_generate_key_ex" => Some(("rsa", "pke", true, 70, "OpenSSL RSA key generation")),
        "EC_KEY_new_by_curve_name" => Some(("ecc", "unknown", true, 70, "OpenSSL ECC key call")),
        "DSA_generate_key" => Some(("dsa", "signature", true, 75, "OpenSSL DSA key generation")),
        _ => None,
    };
    if let Some((name, prim, qv, base, note)) = hit {
        push_unique(seen, out, make_algo(loc, line, name, prim, qv, base, key_size, Lang::Cpp, note));
    }
}
