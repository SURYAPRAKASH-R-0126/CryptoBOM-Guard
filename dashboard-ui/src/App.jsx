import React, { useEffect, useMemo, useState } from 'react'
import DependencyGraph from './components/DependencyGraph.jsx'
import ReadinessGauge from './components/ReadinessGauge.jsx'
import { computeReadinessScore, parseCBOM } from './utils/cbom.js'

const STORAGE_KEY = 'cryptobom_remediation_status_v1'

export default function App() {
  const [rawBom, setRawBom] = useState(null)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [selectedNode, setSelectedNode] = useState(null)
  const [statusMap, setStatusMap] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    } catch {
      return {}
    }
  })

  useEffect(() => {
    fetch('/cbom.json')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        return res.json()
      })
      .then(setRawBom)
      .catch((err) => setError(`Could not load /cbom.json: ${err.message}`))
  }, [])

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(statusMap))
    } catch {
      // Ignore storage quota errors
    }
  }, [statusMap])

  const parsed = useMemo(() => (rawBom ? parseCBOM(rawBom) : null), [rawBom])

  const readinessScore = useMemo(
    () => (parsed ? computeReadinessScore(parsed.assets, statusMap) : 0),
    [parsed, statusMap],
  )

  const handleUpload = (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      try {
        setRawBom(JSON.parse(String(reader.result)))
        setSelectedNode(null)
        setError('')
      } catch {
        setError('Selected file is not valid JSON.')
      }
    }
    reader.readAsText(file)
  }

  const updateStatus = (id, value) => {
    setStatusMap((prev) => ({ ...prev, [id]: value }))
  }

  if (error) {
    return (
      <div className="container">
        <div className="card">
          <h2>Error</h2>
          <p>{error}</p>
        </div>
      </div>
    )
  }

  if (!parsed) {
    return (
      <div className="container">
        <div className="card">Loading CycloneDX CBOM...</div>
      </div>
    )
  }

  const { meta, services, assets, graph } = parsed
  const openAssets = assets.filter((a) => statusMap[a.id] !== 'remediated')
  const quantumCount = openAssets.filter((a) => a.quantumVulnerable).length
  const tier0Count = openAssets.filter((a) => a.tier === 'Tier-0').length
  const remediatedCount = assets.length - openAssets.length

  const filteredAssets = assets.filter((a) => {
    const q = search.trim().toLowerCase()
    const matchText =
      !q ||
      a.name.toLowerCase().includes(q) ||
      a.service.toLowerCase().includes(q) ||
      a.location.toLowerCase().includes(q) ||
      a.language.toLowerCase().includes(q) ||
      a.fix.toLowerCase().includes(q)

    const matchFilter =
      filter === 'all' ||
      (filter === 'tier-0' && a.tier === 'Tier-0') ||
      (filter === 'quantum' && a.quantumVulnerable) ||
      (filter === 'ast' && a.source.includes('treesitter')) ||
      (filter === 'binary' && (a.source.includes('binary') || a.source.includes('docker'))) ||
      (filter === 'tls' && a.source.includes('libpcap'))

    return matchText && matchFilter
  })

  return (
    <>
      <header className="topbar">
        <div>
          <h1>CryptoBOM-Guard — Crypto-Agility Dashboard</h1>
          <p>
            CycloneDX {meta.specVersion} · Rust + Tree-sitter + Go/Npcap + React/D3.js · Generated {meta.timestamp}
          </p>
        </div>
        <label className="upload-btn">
          Load CBOM JSON
          <input type="file" accept=".json,application/json" hidden onChange={handleUpload} />
        </label>
      </header>

      <main className="container">
        <section className="grid-top">
          <div className="card gauge-card">
            <h2>Quantum Readiness Score</h2>
            <ReadinessGauge score={readinessScore} />
            <p className="card-sub" style={{ marginBottom: 0 }}>
              Updates live as you mark findings Remediated below.
            </p>
          </div>

          <div className="card">
            <h2>Executive Posture Summary</h2>
            <p className="card-sub">
              Combined inventory from source ASTs (Python, Java, Go, C++), ELF binaries, Docker layers, and passive TLS handshakes.
            </p>
            <div className="kpis">
              <div className="kpi-box">
                <div className="kpi-label">Total Crypto Assets</div>
                <div className="kpi-value">{assets.length}</div>
              </div>
              <div className="kpi-box">
                <div className="kpi-label">Open Quantum Risk</div>
                <div className="kpi-value danger">{quantumCount}</div>
              </div>
              <div className="kpi-box">
                <div className="kpi-label">Tier-0 Open Findings</div>
                <div className="kpi-value warn">{tier0Count}</div>
              </div>
              <div className="kpi-box">
                <div className="kpi-label">Remediated</div>
                <div className="kpi-value ok">{remediatedCount}</div>
              </div>
            </div>
          </div>
        </section>

        <section className="grid-mid">
          <div className="card">
            <h2>Cryptographic Dependency Graph (D3.js)</h2>
            <p className="card-sub">
              Drag nodes to explore, scroll to zoom, or click any service/algorithm to inspect ownership and PQC fix guidance.
            </p>
            <DependencyGraph graph={graph} statusMap={statusMap} onSelectNode={setSelectedNode} />
          </div>

          <div className="card">
            <h2>Services & Tier-0 Ownership</h2>
            <div className="svc-list">
              {services.map((s) => (
                <div key={s.id} className="svc-item">
                  <div className="svc-top">
                    <span>{s.name}</span>
                    <span className={`badge ${s.tier.toLowerCase()}`}>{s.tier}</span>
                  </div>
                  <div className="svc-meta">
                    Owner: {s.owner} · {s.total} assets ({s.quantum} quantum, avg risk {s.avgRisk})
                  </div>
                </div>
              ))}
            </div>

            {selectedNode && (
              <div className="detail-box">
                <strong>{selectedNode.label}</strong>{' '}
                <span className={`badge ${selectedNode.tier?.toLowerCase()}`}>{selectedNode.tier}</span>
                {selectedNode.nodeType === 'service' ? (
                  <div>
                    Owner: {selectedNode.owner}
                    <br />
                    Source: <code>{selectedNode.source}</code>
                  </div>
                ) : (
                  <div>
                    Location: <code>{selectedNode.location}{selectedNode.line ? `:${selectedNode.line}` : ''}</code>
                    <br />
                    Risk: <strong>{selectedNode.score}/100 ({selectedNode.severity})</strong>
                    {selectedNode.keySize ? <> · Key: <strong>{selectedNode.keySize}-bit</strong></> : null}
                    <br />
                    Fix: {selectedNode.fix}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>

        <section className="card">
          <h2>Findings & Remediation Progress Tracker</h2>
          <div className="toolbar">
            <input
              type="search"
              placeholder="Search algorithm, service, file, language, or remediation..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {[
              ['all', `All (${assets.length})`],
              ['tier-0', 'Tier-0'],
              ['quantum', 'Quantum Risk'],
              ['ast', 'Rust AST'],
              ['binary', 'Binary / Docker'],
              ['tls', 'Go TLS'],
            ].map(([key, label]) => (
              <button
                key={key}
                className={`pill ${filter === key ? 'active' : ''}`}
                onClick={() => setFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th style={{ width: '13%' }}>Service / Tier</th>
                  <th style={{ width: '13%' }}>Algorithm</th>
                  <th style={{ width: '10%' }}>Source</th>
                  <th style={{ width: '21%' }}>Location</th>
                  <th style={{ width: '6%' }}>Risk</th>
                  <th style={{ width: '26%' }}>Recommended PQC Fix</th>
                  <th style={{ width: '11%' }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredAssets.map((a) => {
                  const status = statusMap[a.id] || 'open'
                  return (
                    <tr key={a.id} className={status === 'remediated' ? 'row-done' : ''}>
                      <td>
                        <strong>{a.service}</strong>
                        <div><span className={`badge ${a.tier.toLowerCase()}`}>{a.tier}</span></div>
                      </td>
                      <td>
                        <strong>{a.name.toUpperCase()}</strong>
                        {a.keySize ? <span> ({a.keySize}-bit)</span> : null}
                        {a.quantumVulnerable && (
                          <div><span className="badge quantum">QUANTUM L{a.nistPq ?? 0}</span></div>
                        )}
                      </td>
                      <td>
                        <code>{a.language}</code>
                        <div className="svc-meta">{a.source}</div>
                      </td>
                      <td>
                        <code>{a.location}{a.line ? `:${a.line}` : ''}</code>
                      </td>
                      <td>
                        <span className={`score-pill sev-${a.severity.toLowerCase()}`}>{a.score}</span>
                      </td>
                      <td>
                        {a.fix}
                        {a.note && <div className="svc-meta">{a.note}</div>}
                      </td>
                      <td>
                        <select
                          className="status-select"
                          value={status}
                          onChange={(e) => updateStatus(a.id, e.target.value)}
                        >
                          <option value="open">Open</option>
                          <option value="in_progress">In Progress</option>
                          <option value="remediated">Remediated</option>
                        </select>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </>
  )
}
