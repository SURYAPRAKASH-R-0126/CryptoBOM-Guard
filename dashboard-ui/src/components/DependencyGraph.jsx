import React, { useEffect, useRef } from 'react'
import * as d3 from 'd3'

const SEV_COLOR = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#d97706',
  LOW: '#2563eb',
}

export default function DependencyGraph({ graph, statusMap, onSelectNode }) {
  const svgRef = useRef(null)

  useEffect(() => {
    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const width = 920
    const height = 470
    svg.attr('viewBox', `0 0 ${width} ${height}`)

    // Shallow clone so D3 simulation can mutate x/y safely across re-renders
    const nodes = graph.nodes.map((d) => ({ ...d }))
    const links = graph.links.map((d) => ({ ...d }))

    const container = svg.append('g')

    const zoomBehavior = d3
      .zoom()
      .scaleExtent([0.35, 3])
      .on('zoom', (event) => {
        container.attr('transform', event.transform)
      })
    svg.call(zoomBehavior)

    const fitToView = () => {
      const bounds = container.node()?.getBBox()
      if (!bounds || bounds.width === 0 || bounds.height === 0) return
      const pad = 42
      const scale = Math.min(
        (width - pad * 2) / bounds.width,
        (height - pad * 2) / bounds.height,
        1.05,
      )
      const tx = width / 2 - (bounds.x + bounds.width / 2) * scale
      const ty = height / 2 - (bounds.y + bounds.height / 2) * scale
      svg.call(zoomBehavior.transform, d3.zoomIdentity.translate(tx, ty).scale(scale))
    }

    const link = container
      .append('g')
      .attr('stroke', '#94a3b8')
      .attr('stroke-opacity', 0.55)
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke-width', 1.4)

    const node = container
      .append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .style('cursor', 'pointer')
      .on('click', (_event, d) => {
        onSelectNode(d)
      })
      .call(
        d3
          .drag()
          .on('start', (event, d) => {
            if (!event.active) simulation.alphaTarget(0.3).restart()
            d.fx = d.x
            d.fy = d.y
          })
          .on('drag', (event, d) => {
            d.fx = event.x
            d.fy = event.y
          })
          .on('end', (event, d) => {
            if (!event.active) simulation.alphaTarget(0)
            d.fx = null
            d.fy = null
          }),
      )

    // Circles for services & crypto assets
    node
      .append('circle')
      .attr('r', (d) => (d.nodeType === 'service' ? 22 : d.quantumVulnerable ? 12 : 9))
      .attr('fill', (d) => {
        if (d.nodeType === 'service') return '#14213d'
        if (statusMap[d.id] === 'remediated') return '#16a34a'
        return SEV_COLOR[d.severity] || '#64748b'
      })
      .attr('stroke', (d) => {
        if (d.nodeType === 'service' && d.tier === 'Tier-0') return '#ef4444'
        if (d.nodeType === 'asset' && d.quantumVulnerable && statusMap[d.id] !== 'remediated') return '#7f1d1d'
        return '#ffffff'
      })
      .attr('stroke-width', (d) => (d.nodeType === 'service' ? 3.5 : 2))
      .attr('stroke-dasharray', (d) => (d.nodeType === 'asset' && d.quantumVulnerable ? '3,2' : null))

    node
      .append('text')
      .text((d) => d.label)
      .attr('x', 0)
      .attr('y', (d) => (d.nodeType === 'service' ? 35 : 22))
      .attr('text-anchor', 'middle')
      .attr('font-size', (d) => (d.nodeType === 'service' ? '12px' : '9px'))
      .attr('font-weight', (d) => (d.nodeType === 'service' ? '700' : '600'))
      .attr('fill', (d) => (d.nodeType === 'service' ? '#0f172a' : '#475569'))

    node.append('title').text((d) =>
      d.nodeType === 'service'
        ? `${d.label} (${d.tier}) — Owner: ${d.owner}`
        : `${d.label} | Risk ${d.score} (${d.severity}) | ${d.location}:${d.line}`,
    )

    const simulation = d3
      .forceSimulation(nodes)
      .force(
        'link',
        d3
          .forceLink(links)
          .id((d) => d.id)
          .distance(55),
      )
      .force('charge', d3.forceManyBody().strength(-135))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('x', d3.forceX(width / 2).strength(0.08))
      .force('y', d3.forceY(height / 2).strength(0.08))
      .force(
        'collide',
        d3.forceCollide().radius((d) => (d.nodeType === 'service' ? 36 : 20)),
      )
      .on('tick', () => {
        link
          .attr('x1', (d) => d.source.x)
          .attr('y1', (d) => d.source.y)
          .attr('x2', (d) => d.target.x)
          .attr('y2', (d) => d.target.y)

        node.attr('transform', (d) => `translate(${d.x}, ${d.y})`)
      })

    // Pre-settle slightly so initial load is immediately framed with all 5 clusters visible
    simulation.tick(180)
    link
      .attr('x1', (d) => d.source.x)
      .attr('y1', (d) => d.source.y)
      .attr('x2', (d) => d.target.x)
      .attr('y2', (d) => d.target.y)
    node.attr('transform', (d) => `translate(${d.x}, ${d.y})`)
    fitToView()
    simulation.on('end', fitToView)

    return () => simulation.stop()
  }, [graph, statusMap, onSelectNode])

  return (
    <div className="graph-wrap">
      <svg ref={svgRef} className="graph-svg" />
      <div className="legend">
        <span><i className="dot svc" /> Service (red ring = Tier-0)</span>
        <span><i className="dot crit" /> Critical</span>
        <span><i className="dot high" /> High</span>
        <span><i className="dot med" /> Medium</span>
        <span><i className="dot low" /> Low</span>
        <span><i className="dot ok" /> Remediated</span>
        <span>Dashed border = Quantum-Vulnerable</span>
      </div>
    </div>
  )
}
