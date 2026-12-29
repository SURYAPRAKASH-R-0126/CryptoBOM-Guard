use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct Cbom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    pub metadata: Metadata,
    pub components: Vec<Component>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<Dependency>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Metadata {
    pub timestamp: String,
    pub tools: Tools,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tools {
    pub components: Vec<ToolComponent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolComponent {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Component {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub properties: Vec<Property>,
    #[serde(rename = "cryptoProperties", skip_serializing_if = "Option::is_none")]
    pub crypto_properties: Option<CryptoProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Property {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CryptoProperties {
    #[serde(rename = "assetType")]
    pub asset_type: String,
    #[serde(rename = "algorithmProperties", skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    #[serde(rename = "protocolProperties", skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlgorithmProperties {
    pub primitive: String,
    #[serde(rename = "nistQuantumSecurityLevel", skip_serializing_if = "Option::is_none")]
    pub nist_quantum_security_level: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolProperties {
    #[serde(rename = "type")]
    pub protocol_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub occurrences: Vec<Occurrence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Occurrence {
    pub location: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dependency {
    #[serde(rename = "ref")]
    pub bom_ref: String,
    #[serde(rename = "dependsOn")]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct OwnersFile {
    #[serde(default)]
    pub services: HashMap<String, ServiceOwner>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServiceOwner {
    pub owner: String,
    pub tier: String,
}

pub fn load_owners(path: Option<&Path>) -> OwnersFile {
    match path {
        Some(p) if p.exists() => fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        _ => OwnersFile::default(),
    }
}

pub fn resolve_service<'a>(rel_location: &'a str, owners: &OwnersFile) -> (String, String, String) {
    let parts: Vec<&str> = rel_location.split('/').collect();
    for part in &parts {
        if let Some(info) = owners.services.get(*part) {
            return ((*part).to_string(), info.owner.clone(), info.tier.clone());
        }
    }
    let service = if parts.len() >= 2 {
        parts[parts.len() - 2].to_string()
    } else {
        "default-service".to_string()
    };
    (service, "unassigned".to_string(), "Tier-2".to_string())
}

pub fn compute_risk_score(
    base_score: u32,
    quantum_vulnerable: bool,
    data_years: u32,
    key_size: Option<u32>,
    tier: &str,
) -> u32 {
    let mut score = base_score;
    if quantum_vulnerable {
        if data_years >= 5 {
            score += 20;
        } else if data_years >= 2 {
            score += 10;
        }
    }
    if let Some(bits) = key_size {
        if bits < 2048 {
            score += 15; // Critically weak RSA/DSA key size (e.g. 1024-bit)
        }
    }
    if tier == "Tier-0" {
        score += 5;
    }
    score.min(100)
}

pub fn risk_severity(score: u32) -> &'static str {
    if score >= 85 {
        "CRITICAL"
    } else if score >= 70 {
        "HIGH"
    } else if score >= 50 {
        "MEDIUM"
    } else {
        "LOW"
    }
}

#[derive(Debug, Clone)]
pub struct FindingInput {
    pub location: String,
    pub line: usize,
    pub name: String,
    pub asset_type: String,
    pub primitive: String,
    pub quantum_vulnerable: bool,
    pub base_score: u32,
    pub key_size: Option<u32>,
    pub language: String,
    pub source: String,
    pub note: String,
    pub protocol_version: Option<String>,
}

pub fn build_cbom(
    findings: Vec<FindingInput>,
    data_years: u32,
    owners: &OwnersFile,
) -> Cbom {
    let mut components: Vec<Component> = Vec::new();
    let mut service_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut service_meta: BTreeMap<String, (String, String)> = BTreeMap::new();

    for f in findings {
        let (service, owner, tier) = resolve_service(&f.location, owners);
        let score = compute_risk_score(f.base_score, f.quantum_vulnerable, data_years, f.key_size, &tier);
        let severity = risk_severity(score);
        let bom_ref = format!("{}-{}-{}", f.location, f.name, f.line);

        let mut props = vec![
            Property { name: "cryptobom:riskScore".into(), value: score.to_string() },
            Property { name: "cryptobom:severity".into(), value: severity.into() },
            Property { name: "cryptobom:quantumVulnerable".into(), value: f.quantum_vulnerable.to_string() },
            Property { name: "cryptobom:dataYears".into(), value: data_years.to_string() },
            Property { name: "cryptobom:source".into(), value: f.source },
            Property { name: "cryptobom:language".into(), value: f.language },
            Property { name: "cryptobom:service".into(), value: service.clone() },
            Property { name: "cryptobom:owner".into(), value: owner.clone() },
            Property { name: "cryptobom:tier".into(), value: tier.clone() },
            Property { name: "cryptobom:note".into(), value: f.note },
        ];
        if let Some(bits) = f.key_size {
            props.push(Property { name: "cryptobom:keySize".into(), value: bits.to_string() });
        }

        let crypto_props = if f.asset_type == "protocol" {
            CryptoProperties {
                asset_type: "protocol".into(),
                algorithm_properties: None,
                protocol_properties: Some(ProtocolProperties {
                    protocol_type: "tls".into(),
                    version: f.protocol_version,
                }),
            }
        } else {
            CryptoProperties {
                asset_type: "algorithm".into(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: f.primitive,
                    nist_quantum_security_level: if f.quantum_vulnerable { Some(0) } else { None },
                }),
                protocol_properties: None,
            }
        };

        let svc_ref = format!("service://{service}");
        service_meta.entry(service.clone()).or_insert((owner, tier));
        service_deps.entry(svc_ref).or_default().push(bom_ref.clone());

        components.push(Component {
            component_type: "cryptographic-asset".into(),
            bom_ref,
            name: f.name,
            properties: props,
            crypto_properties: Some(crypto_props),
            evidence: Some(Evidence {
                occurrences: vec![Occurrence {
                    location: f.location,
                    line: f.line,
                }],
            }),
        });
    }

    // Add application components for each discovered service so CycloneDX dependencies point to real nodes
    let mut all_components: Vec<Component> = Vec::new();
    for (service, (owner, tier)) in &service_meta {
        all_components.push(Component {
            component_type: "application".into(),
            bom_ref: format!("service://{service}"),
            name: service.clone(),
            properties: vec![
                Property { name: "cryptobom:owner".into(), value: owner.clone() },
                Property { name: "cryptobom:tier".into(), value: tier.clone() },
            ],
            crypto_properties: None,
            evidence: None,
        });
    }
    all_components.extend(components);

    let dependencies = service_deps
        .into_iter()
        .map(|(bom_ref, mut depends_on)| {
            depends_on.sort();
            depends_on.dedup();
            Dependency { bom_ref, depends_on }
        })
        .collect();

    Cbom {
        bom_format: "CycloneDX".into(),
        spec_version: "1.6".into(),
        version: 1,
        metadata: Metadata {
            timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            tools: Tools {
                components: vec![ToolComponent {
                    kind: "application".into(),
                    name: "CryptoBOM-Guard (Rust + Tree-sitter)".into(),
                    version: "0.3.0".into(),
                }],
            },
        },
        components: all_components,
        dependencies,
    }
}
