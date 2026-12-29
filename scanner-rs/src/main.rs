mod ast_scan;
mod binary;
mod cbom;

use ast_scan::{scan_source, Lang};
use binary::{is_binary_candidate, is_tar_layer, scan_binary_file, scan_tar_layer};
use cbom::{build_cbom, load_owners, FindingInput};
use clap::Parser;
use std::fs;
use std::path::PathBuf;
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(name = "cryptobom-scanner", about = "CryptoBOM-Guard Rust + Tree-sitter multi-language & binary scanner")]
struct Args {
    /// Directory or file to scan
    #[arg(short, long, default_value = "../samples")]
    target: PathBuf,

    /// Output CycloneDX 1.6 CBOM JSON path
    #[arg(short, long, default_value = "../cbom-rust.json")]
    output: PathBuf,

    /// Optional owners.json mapping services to owner emails & Tier levels
    #[arg(long)]
    owners: Option<PathBuf>,

    /// Data confidentiality lifetime in years (for Harvest-Now-Decrypt-Later scoring)
    #[arg(long, default_value_t = 10)]
    data_years: u32,
}

fn rel_posix(path: &std::path::Path, base: &std::path::Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn main() {
    let args = Args::parse();
    let owners = load_owners(args.owners.as_deref());
    let mut findings: Vec<FindingInput> = Vec::new();
    let mut scanned_files = 0usize;

    for entry in WalkDir::new(&args.target).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let loc = rel_posix(path, &args.target);

        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if let Some(lang) = Lang::from_extension(ext) {
                if let Ok(code) = fs::read_to_string(path) {
                    scanned_files += 1;
                    let hits = scan_source(&loc, &code, lang);
                    for h in &hits {
                        let key_info = h.key_size.map(|k| format!(" [{k}-bit]")).unwrap_or_default();
                        println!("[{}] {}:{}: {}{}", h.language, h.location, h.line, h.name, key_info);
                    }
                    findings.extend(hits);
                }
                continue;
            }
        }

        if is_tar_layer(path) {
            scanned_files += 1;
            let hits = scan_tar_layer(path, &loc);
            for h in &hits {
                println!("[docker-layer] {}: {} ({})", h.location, h.name, h.note);
            }
            findings.extend(hits);
        } else if is_binary_candidate(path) {
            scanned_files += 1;
            let hits = scan_binary_file(path, &loc);
            for h in &hits {
                println!("[binary] {}: {} ({})", h.location, h.name, h.note);
            }
            findings.extend(hits);
        }
    }

    let bom = build_cbom(findings, args.data_years, &owners);
    let json = serde_json::to_string_pretty(&bom).expect("serialize CBOM");
    fs::write(&args.output, json).expect("write CBOM JSON");

    let crypto_count = bom.components.iter().filter(|c| c.component_type == "cryptographic-asset").count();
    let service_count = bom.components.iter().filter(|c| c.component_type == "application").count();
    println!(
        "\nScanned {scanned_files} file(s) across {service_count} service(s). Found {crypto_count} cryptographic asset(s).\nSaved CycloneDX 1.6 CBOM to {}",
        args.output.display()
    );
}
