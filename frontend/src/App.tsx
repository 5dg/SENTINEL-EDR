import { useRef, useState, type CSSProperties, type FormEvent } from 'react';
import { ApiError, loadInvestigationData, type Alert, type Host, type InvestigationData, type InvestigationDetail, type ProcessNode, type Selection, type TelemetryEvent } from './api/client';
import { demoInvestigation } from './demo';
import './styles.css';

type View = 'overview' | 'events';
type Session = { mode: 'disconnected' } | { mode: 'demo' } | { mode: 'live'; token: string };

const failureTitles = { unauthorized: 'Not authorized', unreachable: 'API unreachable', unexpected: 'Unexpected API response', failed: 'API request failed' };

function formatTime(timestamp: string) {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? 'unknown time' : date.toISOString().slice(0, 19).replace('T', ' ');
}

function countProcesses(nodes: ProcessNode[]): number {
  return nodes.reduce((total, node) => total + 1 + countProcesses(node.children), 0);
}

function toApiError(error: unknown) {
  return error instanceof ApiError ? error : new ApiError('unexpected', 'The Sentinel API returned data this console cannot read.');
}

function Tree({ node, depth = 0 }: { node: ProcessNode; depth?: number }) {
  return <li className="process-node" style={{ '--depth': depth } as CSSProperties}>
    <span className={node.role === 'evidence' ? 'suspicious' : ''}>{node.name}</span> <span className={`role ${node.role}`}>{node.role}</span>
    <small>PID {node.pid}{node.commandLine && ` · ${node.commandLine}`}{!node.observed && ' · known only as a parent, start not collected'}</small>
    {node.children.length > 0 && <ul>{node.children.map((child) => <Tree key={child.entityId} node={child} depth={depth + 1} />)}</ul>}
  </li>;
}

function HostPicker({ hosts, selectedId, onSelect }: { hosts: Host[]; selectedId?: string; onSelect: (id: string) => void }) {
  return <div className="host-strip" role="group" aria-label="Host selection">{hosts.map((host) =>
    <button key={host.id} className="host-card" aria-pressed={host.id === selectedId} onClick={() => onSelect(host.id)}>
      {host.hostname}
      <small>{host.os} · agent {host.agentVersion} · last seen {formatTime(host.lastSeen)} UTC</small>
      <small>{host.alertCount} {host.alertCount === 1 ? 'alert' : 'alerts'}</small>
    </button>)}</div>;
}

function RawEvents({ hostname, events }: { hostname: string; events: TelemetryEvent[] }) {
  return <section className="panel event-view">
    <div className="section-heading"><div><p className="eyebrow">HOST / {hostname}</p><h2>Raw event viewer</h2></div><span>{events.length} preserved {events.length === 1 ? 'record' : 'records'}</span></div>
    {events.length === 0 && <p className="empty">No events received from this host yet.</p>}
    {events.map((event) => <article key={event.id} className="event-record">
      <div><time>{formatTime(event.timestamp)} UTC</time><strong>{event.type}</strong><p><b>{event.process.name}</b> · PID {event.process.pid}{event.user && ` · ${event.user}`}{event.parent && ` · parent ${event.parent.name} (PID ${event.parent.pid})`}</p>{event.process.commandLine && <code>{event.process.commandLine}</code>}</div>
      <pre>{JSON.stringify(event.raw, null, 2)}</pre>
      <footer>Source: {event.source} · Schema version: {event.schemaVersion} · {event.id}</footer>
    </article>)}
  </section>;
}

function AlertQueue({ alerts, investigationId, onInvestigate }: { alerts: Alert[]; investigationId?: string; onInvestigate: (id: string) => void }) {
  return <section className="panel alert-panel" aria-label="Alert queue">
    <div className="section-heading"><div><p className="eyebrow">DETECTIONS</p><h2>Alert queue</h2></div><span className="count">{alerts.length}</span></div>
    {alerts.length === 0 && <p className="empty">No alerts for this host. No collected event has matched a detection rule.</p>}
    {alerts.map((alert) => <article className="alert" key={alert.id}>
      <span className={`severity ${alert.severity}`}>{alert.severity}</span>
      <div>
        <h3>{alert.title}</h3>
        <p>{alert.ruleId} · {alert.user} · {formatTime(alert.createdAt)} UTC</p>
        <details><summary>Detection evidence</summary><ul>{alert.matchedConditions.map((condition) => <li key={condition}>{condition}</li>)}<li>Evidence: {alert.evidenceEventIds.join(', ')}</li></ul></details>
      </div>
      {alert.investigationId && <button className="investigate" aria-label={`Investigate ${alert.id}`} aria-pressed={alert.investigationId === investigationId} onClick={() => onInvestigate(alert.investigationId!)}>Investigate</button>}
    </article>)}
  </section>;
}

function Timeline({ investigation, alerts }: { investigation: InvestigationDetail; alerts: Alert[] }) {
  const rows = [
    ...investigation.timeline.map((event) => ({ key: event.id, at: event.timestamp, event, alert: undefined })),
    ...alerts.filter((alert) => alert.investigationId === investigation.id).map((alert) => ({ key: alert.id, at: alert.createdAt, event: undefined, alert })),
  ].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  return <>{rows.map(({ key, at, event, alert }) => <article key={key}>
    <time>{formatTime(at)}</time>
    {event && <><span className="timeline-type">PROCESS</span><p><b>{event.process.name}</b> {event.parent ? `spawned by ${event.parent.name}` : 'started'} <span className={`role ${event.role}`}>{event.role}</span></p></>}
    {alert && <><span className="timeline-type alert-type">ALERT</span><p><b>{alert.ruleId}</b> alert raised by the collector</p></>}
  </article>)}</>;
}

function Overview({ data, onInvestigate }: { data: InvestigationData; onInvestigate: (id: string) => void }) {
  const { investigation } = data;
  const context = investigation?.context;
  return <div className="grid">
    <AlertQueue alerts={data.alerts} investigationId={investigation?.id} onInvestigate={onInvestigate} />
    <section className="panel timeline" aria-label="Investigation timeline">
      <div className="section-heading"><div>{investigation && <p className="eyebrow">{investigation.id} / {investigation.status}</p>}<h2>Investigation timeline</h2></div><span>UTC</span></div>
      {data.investigations.length > 1 && <label className="investigation-picker">Investigation <select value={investigation?.id} onChange={(event) => onInvestigate(event.target.value)}>{data.investigations.map((item) => <option key={item.id} value={item.id}>{formatTime(item.createdAt)} · {item.severity} · {item.id}</option>)}</select></label>}
      {investigation ? <Timeline investigation={investigation} alerts={data.alerts} /> : <p className="empty">No investigations for this host.</p>}
      {context?.truncated && <p className="empty">Some related processes are not shown. Context stops at {context.maxAncestors} ancestors, {context.maxDescendantDepth} levels of descendants and {context.maxDescendants} descendants.</p>}
    </section>
    <section className="panel process-panel" aria-label="Process tree">
      <div className="section-heading"><div><p className="eyebrow">LINEAGE</p><h2>Process tree</h2></div><span>{countProcesses(data.processTree)} processes</span></div>
      {investigation ? <ul className="tree">{data.processTree.map((node) => <Tree key={node.entityId} node={node} />)}</ul> : <p className="empty">A process tree appears when an investigation is open.</p>}
    </section>
  </div>;
}

export function App() {
  const [view, setView] = useState<View>('overview');
  const [session, setSession] = useState<Session>({ mode: 'disconnected' });
  const [tokenInput, setTokenInput] = useState('');
  const [hosts, setHosts] = useState<Host[]>([]);
  const [selectedHostId, setSelectedHostId] = useState<string>();
  const [data, setData] = useState<InvestigationData>();
  const [loadedAt, setLoadedAt] = useState('');
  const [failure, setFailure] = useState<ApiError>();
  const [loading, setLoading] = useState(false);
  const latestRequest = useRef(0);

  function show(next?: InvestigationData) {
    setHosts(next?.hosts ?? []);
    setSelectedHostId(next?.selectedHostId);
    setData(next);
  }

  function reset(next: Session, nextData?: InvestigationData) {
    latestRequest.current += 1;
    setLoading(false);
    setFailure(undefined);
    setSession(next);
    show(nextData);
  }

  async function load(token: string, selection: Selection) {
    const request = ++latestRequest.current;
    setLoading(true);
    setFailure(undefined);
    try {
      const next = await loadInvestigationData(fetch, token, selection);
      if (request !== latestRequest.current) return;
      setSession({ mode: 'live', token });
      show(next);
      setLoadedAt(new Date().toISOString());
    } catch (error) {
      if (request !== latestRequest.current) return;
      const failed = toApiError(error);
      if (failed.kind === 'unauthorized') reset({ mode: 'disconnected' });
      setFailure(failed);
    }
    setLoading(false);
  }

  function connect(event: FormEvent) {
    event.preventDefault();
    reset({ mode: 'disconnected' });
    void load(tokenInput.trim(), {});
  }

  function selectHost(hostId: string) {
    if (session.mode !== 'live' || hostId === selectedHostId) return;
    setSelectedHostId(hostId);
    setData(undefined);
    void load(session.token, { hostId });
  }

  function selectInvestigation(investigationId: string) {
    if (session.mode === 'live') void load(session.token, { hostId: selectedHostId, investigationId });
  }

  const hostname = hosts.find((host) => host.id === selectedHostId)?.hostname ?? '';
  const badge = { disconnected: 'NOT CONNECTED', demo: 'DEMO DATA', live: failure ? 'LAST REQUEST FAILED' : 'LIVE API' }[session.mode];

  return <main className="shell">
    {session.mode === 'demo' && <div className="demo-banner" role="note"><strong>DEMO DATA</strong> This is a fixed sample built into the console. None of it came from your endpoints or your API.</div>}
    <header className="topbar">
      <div><p className="eyebrow">SENTINEL / DEFENSIVE EDR</p><h1>Investigation Console</h1></div>
      <form className="analyst-login" onSubmit={connect}>
        <label htmlFor="analyst-token">Analyst token</label>
        <input id="analyst-token" type="password" autoComplete="off" value={tokenInput} onChange={(event) => setTokenInput(event.target.value)} required />
        <button type="submit" disabled={loading}>{loading ? 'Loading…' : 'Connect'}</button>
        {session.mode === 'live' && <button type="button" disabled={loading} onClick={() => void load(session.token, { hostId: selectedHostId, investigationId: data?.investigation?.id })}>Refresh</button>}
        {session.mode === 'disconnected' && <button type="button" className="secondary" disabled={loading} onClick={() => reset({ mode: 'demo' }, demoInvestigation)}>View demo data</button>}
        {session.mode !== 'disconnected' && <button type="button" className="secondary" onClick={() => { setTokenInput(''); reset({ mode: 'disconnected' }); }}>{session.mode === 'demo' ? 'Exit demo' : 'Disconnect'}</button>}
      </form>
      <div className={`source ${session.mode === 'live' && !failure ? 'api' : session.mode}`}>{badge}</div>
    </header>
    {failure && <div className="failure" role="alert"><strong>{failureTitles[failure.kind]}</strong> {failure.message}{data && session.mode === 'live' && ` Showing data loaded at ${formatTime(loadedAt)} UTC.`}</div>}
    {session.mode === 'disconnected' && !loading && !failure && <section className="panel empty-state"><h2>Not connected</h2><p>Enter the analyst token to read hosts, events, alerts and investigations from the Sentinel API.</p></section>}
    {data && hosts.length === 0 && <section className="panel empty-state"><h2>No hosts registered yet</h2><p>Register an endpoint with the bootstrap token, start its agent, then refresh.</p></section>}
    {hosts.length > 0 && <>
      <HostPicker hosts={hosts} selectedId={selectedHostId} onSelect={selectHost} />
      <nav aria-label="Investigation views"><button className={view === 'overview' ? 'active' : ''} onClick={() => setView('overview')}>Investigation overview</button><button className={view === 'events' ? 'active' : ''} onClick={() => setView('events')}>Raw event viewer</button></nav>
    </>}
    {loading && !data && <p className="empty" role="status">Loading from the Sentinel API…</p>}
    {data && hosts.length > 0 && (view === 'events' ? <RawEvents hostname={hostname} events={data.events} /> : <Overview data={data} onInvestigate={selectInvestigation} />)}
  </main>;
}
