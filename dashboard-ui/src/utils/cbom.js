export function propMap(component) {
  const map = {}
  for (const p of component?.properties || []) {
    if (p.name) map[p.name] = p.value
  }
  return map
}

const FIX_MAP = {
  md5: 'Replace with SHA-256 (passwords: Argon2id or bcrypt).',
  sha1: 'Replace with SHA-256 (passwords: Argon2id or bcrypt).',
  des: 'Migrate immediately to AES-256-GCM or ChaCha20-Poly1305.',
  '3des': 'Migrate to AES-256-GCM (Sweet32 64-bit block risk).',
  blowfish: 'Migrate to AES-256-GCM (Sweet32 64-bit block risk).',
  rc4: 'Disable RC4; use AES-256-GCM or ChaCha20-Poly1305.',
  'aes-ecb': 'Switch cipher mode to AES-256-GCM with unique nonce.',
  'aes-sbox': 'Informational AES table detected; verify mode is GCM/CTR, not ECB.',
  rsa: 'Plan hybrid X25519+ML-KEM-768 for key exchange; ML-DSA for signatures & certs.',
  ecc: 'Plan hybrid X25519+ML-KEM-768 for key exchange; ML-DSA for signatures.',
  dsa: 'Migrate to ML-DSA (or Ed25519 during transition).',
  sslv2: 'Disable SSLv2 immediately; enforce TLS 1.3.',
  sslv3: 'Disable SSLv3 (POODLE); enforce TLS 1.3.',
  'tlsv1.0': 'Disable TLS 1.0 (RFC 8996); enforce TLS 1.3.',
  'tlsv1.1': 'Disable TLS 1.1 (RFC 8996); enforce TLS 1.3.',
  'tlsv1.2': 'Upgrade to TLS 1.3 and plan hybrid PQC key exchange.',
  'tlsv1.3': 'Enable hybrid X25519+ML-KEM-768 when supported; plan ML-DSA certs.',
}

export function getRemediation(asset) {
  const key = (asset.name || '').toLowerCase()
  if (FIX_MAP[key]) return FIX_MAP[key]
  if (key.includes('3des') || key.includes('rc4') || key.includes('des')) {
    return 'Restrict TLS cipher list to AEAD suites (AES-256-GCM / ChaCha20-Poly1305).'
  }
  if (key.startsWith('x509-rsa') || key.startsWith('x509-ecdsa')) {
    return 'Replace weak/legacy certificate (min RSA-2048 today; plan ML-DSA PQC certs).'
  }
  if (asset.quantumVulnerable) {
    return 'Enable hybrid X25519+ML-KEM-768 key exchange; migrate certs separately.'
  }
  return 'Review usage against NIST SP 800-131A / FIPS 203-204 PQC guidance.'
}

export function parseCBOM(bom) {
  const components = bom?.components || []
  const dependencies = bom?.dependencies || []

  const services = []
  const assets = []

  for (const c of components) {
    const props = propMap(c)
    if (c.type === 'application') {
      services.push({
        id: c['bom-ref'],
        name: c.name,
        owner: props['cryptobom:owner'] || 'unassigned',
        tier: props['cryptobom:tier'] || 'Tier-2',
        source: props['cryptobom:source'] || 'code',
      })
    } else if (c.type === 'cryptographic-asset') {
      const occ = c.evidence?.occurrences?.[0] || {}
      const score = Number(props['cryptobom:riskScore'] || 0)
      const asset = {
        id: c['bom-ref'],
        name: c.name,
        assetType: c.cryptoProperties?.assetType || 'algorithm',
        primitive:
          c.cryptoProperties?.algorithmProperties?.primitive ||
          c.cryptoProperties?.protocolProperties?.type ||
          'asset',
        nistPq: c.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? null,
        score,
        severity: props['cryptobom:severity'] || 'LOW',
        quantumVulnerable: props['cryptobom:quantumVulnerable'] === 'true',
        keySize: props['cryptobom:keySize'] ? Number(props['cryptobom:keySize']) : null,
        language: props['cryptobom:language'] || 'unknown',
        source: props['cryptobom:source'] || 'unknown',
        service: props['cryptobom:service'] || 'default-service',
        owner: props['cryptobom:owner'] || 'unassigned',
        tier: props['cryptobom:tier'] || 'Tier-2',
        note: props['cryptobom:note'] || '',
        location: occ.location || 'unknown',
        line: occ.line ?? 0,
      }
      asset.fix = getRemediation(asset)
      assets.push(asset)
    }
  }

  assets.sort((a, b) => b.score - a.score || a.service.localeCompare(b.service))

  // Compute service summaries
  const svcSummaryMap = new Map()
  for (const s of services) {
    svcSummaryMap.set(s.name, { ...s, total: 0, quantum: 0, critical: 0, riskSum: 0 })
  }
  for (const a of assets) {
    if (!svcSummaryMap.has(a.service)) {
      svcSummaryMap.set(a.service, {
        id: `service://${a.service}`,
        name: a.service,
        owner: a.owner,
        tier: a.tier,
        source: a.source,
        total: 0,
        quantum: 0,
        critical: 0,
        riskSum: 0,
      })
    }
    const entry = svcSummaryMap.get(a.service)
    entry.total += 1
    entry.riskSum += a.score
    if (a.quantumVulnerable) entry.quantum += 1
    if (a.severity === 'CRITICAL') entry.critical += 1
  }

  const serviceSummaries = Array.from(svcSummaryMap.values())
    .map((s) => ({ ...s, avgRisk: s.total ? Math.round(s.riskSum / s.total) : 0 }))
    .sort((a, b) => a.tier.localeCompare(b.tier) || b.avgRisk - a.avgRisk)

  // Build D3 force graph nodes & links
  const nodes = [
    ...services.map((s) => ({
      id: s.id,
      label: s.name,
      nodeType: 'service',
      tier: s.tier,
      owner: s.owner,
      source: s.source,
    })),
    ...assets.map((a) => ({
      id: a.id,
      label: a.keySize ? `${a.name.toUpperCase()}-${a.keySize}` : a.name.toUpperCase(),
      nodeType: 'asset',
      severity: a.severity,
      score: a.score,
      quantumVulnerable: a.quantumVulnerable,
      tier: a.tier,
      service: a.service,
      owner: a.owner,
      source: a.source,
      location: a.location,
      line: a.line,
      note: a.note,
      fix: a.fix,
      keySize: a.keySize,
      language: a.language,
      nistPq: a.nistPq,
    })),
  ]

  const nodeIds = new Set(nodes.map((n) => n.id))
  const links = []
  for (const d of dependencies) {
    if (!nodeIds.has(d.ref)) continue
    for (const target of d.dependsOn || []) {
      if (nodeIds.has(target)) {
        links.push({ source: d.ref, target })
      }
    }
  }

  return {
    meta: {
      specVersion: bom?.specVersion || '1.6',
      timestamp: bom?.metadata?.timestamp || '—',
      version: bom?.version || 1,
    },
    services: serviceSummaries,
    assets,
    graph: { nodes, links },
  }
}

export function computeReadinessScore(assets, statusMap) {
  const openAssets = assets.filter((a) => statusMap[a.id] !== 'remediated')
  if (assets.length === 0) return 100
  if (openAssets.length === 0) return 100

  // Average weighted penalty scaled to 0-100 (100 = fully quantum-ready)
  const penalty =
    openAssets.reduce((acc, a) => {
      let w = a.score
      if (a.tier === 'Tier-0') w *= 1.15
      if (a.quantumVulnerable) w *= 1.1
      return acc + Math.min(100, w)
    }, 0) / assets.length

  return Math.max(0, Math.min(100, Math.round(100 - penalty * 1.15)))
}
