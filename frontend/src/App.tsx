import { useState, type CSSProperties, type FormEvent } from 'react';
import { demoInvestigation, loadInvestigationData, type InvestigationData, type ProcessNode } from './api/client';
import './styles.css';

type View = 'overview' | 'events';

function formatTime(timestamp: string) { return new Intl.DateTimeFormat('en', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false, timeZone: 'UTC' }).format(new Date(timestamp)); }

function Tree({ node, depth = 0 }: { node: ProcessNode; depth?: number }) {
  return <li className="process-node" style={{ '--depth': depth } as CSSProperties}><span className={node.name.toLowerCase().includes('powershell') ? 'suspicious' : ''}>{node.name}</span><small> PID {node.pid} · {node.commandLine}</small>{node.children.length > 0 && <ul>{node.children.map(child => <Tree key={child.entityId} node={child} depth={depth + 1} />)}</ul>}</li>;
}

export function App() {
  const [view, setView] = useState<View>('overview');
  const [data, setData] = useState<InvestigationData>(demoInvestigation);
  const [analystToken, setAnalystToken] = useState('');
  const [connecting, setConnecting] = useState(false);
  const host = data.hosts[0];
  async function connect(event: FormEvent) {
    event.preventDefault();
    setConnecting(true);
    setData(await loadInvestigationData(fetch, analystToken));
    setConnecting(false);
  }

  return <main className="shell">
    <header className="topbar"><div><p className="eyebrow">SENTINEL / DEFENSIVE EDR</p><h1>Investigation Console</h1></div><form className="analyst-login" onSubmit={connect}><label htmlFor="analyst-token">Analyst token</label><input id="analyst-token" type="password" autoComplete="current-password" value={analystToken} onChange={(event) => setAnalystToken(event.target.value)} required /><button type="submit" disabled={connecting}>{connecting ? 'Connecting…' : 'Connect'}</button></form><div className={`source ${data.dataSource}`}>{data.dataSource === 'api' ? 'LIVE API' : 'DEMO FIXTURE · API UNAVAILABLE'}</div></header>
    <div className="host-strip" aria-label="Host selection"><button className="host-card" aria-pressed="true"><span className="status-dot" />{host.hostname}<small>{host.os} · {host.user} · last seen {formatTime(host.lastSeen)} UTC</small></button><div className="chain">Phase 1 / Process telemetry <strong>{data.alerts.length} open {data.alerts.length === 1 ? 'alert' : 'alerts'}</strong></div></div>
    <nav aria-label="Investigation views"><button className={view === 'overview' ? 'active' : ''} onClick={() => setView('overview')}>Investigation overview</button><button className={view === 'events' ? 'active' : ''} onClick={() => setView('events')}>Raw event viewer</button></nav>
    {view === 'events' ? <section className="panel event-view"><div className="section-heading"><div><p className="eyebrow">HOST / {host.hostname}</p><h2>Raw event viewer</h2></div><span>{data.events.length} preserved records</span></div>{data.events.map(event => <article key={event.id} className="event-record"><div><time>{formatTime(event.timestamp)} UTC</time><strong>{event.type}</strong><p><b>{event.process.name}</b> · PID {event.process.pid}</p></div><pre>{JSON.stringify(event.raw, null, 2)}</pre><footer>Source: {event.source} · Schema version: {event.schemaVersion}</footer></article>)}</section> : <div className="grid">
      <section className="panel alert-panel"><div className="section-heading"><div><p className="eyebrow">ACTIVE DETECTIONS</p><h2>Alert queue</h2></div><span className="count">{data.alerts.length}</span></div>{data.alerts.map(alert => <article className="alert" key={alert.id}><span className={`severity ${alert.severity}`}>{alert.severity}</span><div><h3>{alert.title}</h3><p>{alert.ruleId} · {host.hostname} · {alert.user}</p><details><summary>Detection evidence</summary><ul>{alert.matchedConditions.map(condition => <li key={condition}>{condition}</li>)}<li>Evidence: {alert.evidenceEventIds.join(', ')}</li></ul></details></div></article>)}</section>
      <section className="panel timeline"><div className="section-heading"><div><p className="eyebrow">INV-00192</p><h2>Investigation timeline</h2></div><span>UTC</span></div>{data.events.map(event => <article key={event.id}><time>{formatTime(event.timestamp)}</time><span className="timeline-type">PROCESS</span><p><b>{event.process.name}</b> {event.parent ? `spawned by ${event.parent.name}` : 'started'}</p></article>)}<article><time>09:41:13</time><span className="timeline-type alert-type">ALERT</span><p><b>SENT-EXEC-001</b> triggered</p></article></section>
      <section className="panel process-panel"><div className="section-heading"><div><p className="eyebrow">LINEAGE</p><h2>Process tree</h2></div><span>{data.events.length} entities</span></div><ul className="tree">{data.processTree.map(node => <Tree key={node.entityId} node={node} />)}</ul></section>
    </div>}
  </main>;
}
