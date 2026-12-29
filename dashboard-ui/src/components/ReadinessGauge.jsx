import React, { useEffect, useRef } from 'react'
import * as d3 from 'd3'

export default function ReadinessGauge({ score }) {
  const svgRef = useRef(null)

  useEffect(() => {
    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const width = 210
    const height = 128
    const radius = 84
    const thickness = 16

    const g = svg
      .attr('viewBox', `0 0 ${width} ${height}`)
      .append('g')
      .attr('transform', `translate(${width / 2}, ${height - 16})`)

    const startAngle = -Math.PI / 2
    const endAngle = Math.PI / 2
    const pct = Math.max(0, Math.min(100, score)) / 100

    const trackArc = d3
      .arc()
      .innerRadius(radius - thickness)
      .outerRadius(radius)
      .startAngle(startAngle)
      .endAngle(endAngle)
      .cornerRadius(8)

    g.append('path').attr('d', trackArc).attr('fill', '#e2e8f0')

    const color = score >= 75 ? '#16a34a' : score >= 45 ? '#d97706' : '#dc2626'
    const valArc = d3
      .arc()
      .innerRadius(radius - thickness)
      .outerRadius(radius)
      .startAngle(startAngle)
      .endAngle(startAngle + pct * (endAngle - startAngle))
      .cornerRadius(8)

    g.append('path').attr('d', valArc).attr('fill', color)

    g.append('text')
      .attr('y', -22)
      .attr('text-anchor', 'middle')
      .attr('font-size', '34px')
      .attr('font-weight', '800')
      .attr('fill', color)
      .text(score)

    g.append('text')
      .attr('y', -2)
      .attr('text-anchor', 'middle')
      .attr('font-size', '11px')
      .attr('font-weight', '600')
      .attr('fill', '#64748b')
      .text('OUT OF 100')
  }, [score])

  return <svg ref={svgRef} style={{ width: '100%', maxWidth: 210, display: 'block' }} />
}
