"use client";

import { useMemo, useState } from "react";

type GraphNode = { id: string; label: string; node_type: string; severity: string | null };
type GraphEdge = { source: string; target: string; relationship: string };
type Graph = { nodes: GraphNode[]; edges: GraphEdge[]; node_count: number; edge_count: number };
const severityWeight: Record<string, number> = { critical: 10, high: 7, medium: 4, low: 2, informational: 1 };

export default function MissionControl({ graph }: { graph: Graph }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [selected, setSelected] = useState<string | null>(null);
  const [showPaths, setShowPaths] = useState(true);
  const findings = useMemo(() => graph.nodes.filter(n => n.node_type === "vulnerability")
    .map(n => ({...n, score: severityWeight[(n.severity || "informational").toLowerCase()] || 1,
      related: graph.edges.filter(e => e.source === n.id || e.target === n.id) }))
    .sort((a,b) => b.score - a.score || a.label.localeCompare(b.label)), [graph]);
  const filtered = findings.filter(n => (severity === "all" || n.severity?.toLowerCase() === severity) &&
    (n.label + n.id).toLowerCase().includes(query.toLowerCase()));
  const active = findings.find(n => n.id === selected) || filtered[0];
  const related = active ? graph.edges.filter(e => e.source === active.id || e.target === active.id)
    .map(e => ({ edge: e, neighbor: graph.nodes.find(n => n.id === (e.source === active.id ? e.target : e.source)) })) : [];
  const count = (s:string) => findings.filter(n => n.severity?.toLowerCase() === s).length;
  const maxScore = findings.reduce((max,n)=>Math.max(max,n.score),0);
  return <section id="mission-control" className="rf-shell" aria-label="Attack path mission control">
    <div className="rf-eyebrow"><span className="rf-signal"/> REDFORGE X / INTELLIGENCE WORKSPACE <span className="rf-demo">MODELED SCENARIO</span></div>
    <div className="rf-hero"><div><h1>See the exposure.<br/><em>Understand the path.</em></h1><p>Explore modeled attack relationships, inspect supporting findings, and prioritize investigation. Scores are illustrative, not validated exploit probabilities.</p></div><div className="rf-orbit" aria-hidden="true"><div className="rf-orbit-core">RF<span>X</span></div><i/><i/><i/></div></div>
    <div className="rf-metrics" aria-label="Scenario metrics"><div><small>GRAPH NODES</small><strong>{graph.node_count}</strong></div><div><small>RELATIONSHIPS</small><strong>{graph.edge_count}</strong></div><div><small>CRITICAL / HIGH</small><strong>{count("critical") + count("high")}</strong></div><div><small>MAX SEVERITY WEIGHT</small><strong>{maxScore}<span> / 10</span></strong></div></div>
    <div className="rf-toolbar"><div><h2>Finding explorer</h2><p>Search and select a modeled vulnerability to inspect its graph connections.</p></div><div className="rf-filters"><label className="rf-sr" htmlFor="rf-search">Search findings</label><input id="rf-search" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search findings"/><label className="rf-sr" htmlFor="rf-severity">Severity</label><select id="rf-severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="all">All severities</option>{["critical","high","medium","low","informational"].map(s=><option key={s} value={s}>{s[0].toUpperCase()+s.slice(1)}</option>)}</select></div></div>
    <div className="rf-workspace"><div className="rf-findings" role="list" aria-label="Ranked findings">{filtered.length ? filtered.map(n=><button type="button" role="listitem" key={n.id} className={'rf-finding '+(active?.id === n.id ? 'rf-selected' : '')} onClick={()=>setSelected(n.id)}><span className={'rf-severity rf-'+(n.severity || 'informational').toLowerCase()}>{n.severity || 'Unknown'}</span><strong>{n.label}</strong><small>Illustrative weight {n.score}/10 · {n.related.length} links</small></button>) : <p className="rf-empty">No findings match these filters.</p>}</div><div className="rf-detail" aria-live="polite">{active ? <><div className="rf-detail-top"><span>SELECTED FINDING</span><span>{active.id}</span></div><h3>{active.label}</h3><p>Severity: <strong>{active.severity || 'Unknown'}</strong>. The weight is a demonstration heuristic based only on the severity label.</p><button type="button" className="rf-toggle" aria-expanded={showPaths} onClick={()=>setShowPaths(!showPaths)}>{showPaths ? 'Hide' : 'Show'} graph connections ({related.length})</button>{showPaths && <div className="rf-links">{related.length ? related.map(({edge,neighbor},i)=><div className="rf-link" key={i}><span>{edge.relationship.replaceAll('_',' ')}</span><strong>{neighbor?.label || 'Unknown node'}</strong><small>{neighbor?.node_type || 'unresolved'}</small></div>) : <p>No direct relationships in this scenario.</p>}</div>}<div className="rf-guidance"><strong>Suggested next step</strong><p>Validate the finding and asset context, assess reachability and compensating controls, then use the existing remediation workbench to compare modeled fixes.</p></div></> : <p>Select a finding to inspect graph relationships.</p>}</div></div>
    <p className="rf-disclaimer">Demonstration data only. Graph edges represent modeled relationships, not proof of exploitation. No live scanning is performed by this view.</p>
  </section>;
}
