export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Role = 'evidence' | 'ancestor' | 'descendant';

export interface Host { id: string; hostname: string; os: string; agentVersion: string; lastSeen: string; alertCount: number; }
export interface TelemetryEvent { id: string; hostId: string; timestamp: string; type: string; source: string; schemaVersion: string; user?: string; process: { entityId: string; pid: number; name: string; path: string; commandLine: string }; parent?: { entityId: string; pid: number; name: string }; raw: Record<string, unknown>; }
export interface TimelineEvent extends TelemetryEvent { role: Role; }
export interface Alert { id: string; ruleId: string; title: string; severity: Severity; hostId: string; user: string; createdAt: string; investigationId?: string; evidenceEventIds: string[]; matchedConditions: string[]; }
export interface InvestigationSummary { id: string; severity: Severity; status: string; createdAt: string; }
export interface InvestigationDetail extends InvestigationSummary { timeline: TimelineEvent[]; context?: { maxAncestors: number; maxDescendantDepth: number; maxDescendants: number; truncated: boolean }; }
export interface ProcessNode { entityId: string; pid: number; name: string; commandLine: string; role: Role; observed: boolean; children: ProcessNode[]; }
export interface InvestigationData {
  dataSource: 'api' | 'demo-fixture';
  hosts: Host[];
  selectedHostId?: string;
  events: TelemetryEvent[];
  alerts: Alert[];
  investigations: InvestigationSummary[];
  investigation?: InvestigationDetail;
  processTree: ProcessNode[];
}
export interface Selection { hostId?: string; investigationId?: string; }

export type FailureKind = 'unauthorized' | 'unreachable' | 'unexpected' | 'failed';
export class ApiError extends Error {
  constructor(readonly kind: FailureKind, message: string) { super(message); }
}

type Fetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
type APIProcess = { entity_id: string; pid: number; name: string; path?: string; command_line?: string };
type APIHost = { id: string; hostname: string; os: string; agent_version: string; last_seen: string };
type APIEvent = { id: string; host_id: string; event_type: string; timestamp: string; source: string; schema_version: string; process: APIProcess; parent?: APIProcess; user?: { name: string }; raw: Record<string, unknown> };
type APIAlert = { id: string; host_id: string; rule_id: string; rule_name?: string; severity: Severity; created_at: string; matched_conditions: string[]; evidence_event_ids: string[]; investigation_id?: string };
type APIInvestigation = { id: string; host_id: string; severity: Severity; status: string; created_at: string; evidence_event_ids: string[] };
type APIProcessNode = { process: APIProcess; role: Role; observed: boolean; children: APIProcessNode[] };
type APIInvestigationDetail = APIInvestigation & {
  timeline: Array<APIEvent & { role: Role }>;
  process_tree: APIProcessNode[];
  context?: { max_ancestors: number; max_descendant_depth: number; max_descendants: number; truncated: boolean };
};

const api = '/api/v1';
const requestTimeoutMs = 15_000;
const gatewayFailures = [502, 503, 504];

async function getJson<T>(fetcher: Fetcher, path: string, analystToken: string): Promise<T> {
  let response: Response;
  try {
    response = await fetcher(`${api}${path}`, { headers: { Authorization: `Bearer ${analystToken}` }, signal: AbortSignal.timeout(requestTimeoutMs) });
  } catch {
    throw new ApiError('unreachable', 'The Sentinel API did not respond. Check that it is running and reachable from this console.');
  }
  if (response.status === 401 || response.status === 403) throw new ApiError('unauthorized', 'The Sentinel API rejected this analyst token.');
  if (gatewayFailures.includes(response.status)) throw new ApiError('unreachable', `The console's proxy could not reach the Sentinel API (HTTP ${response.status}).`);
  if (!response.ok) throw new ApiError('failed', `GET ${api}${path} failed with HTTP ${response.status}.`);
  try {
    return await response.json() as T;
  } catch {
    throw new ApiError('unexpected', `GET ${api}${path} did not return JSON. Check that /api is routed to the Sentinel API.`);
  }
}

async function getList<T>(fetcher: Fetcher, path: string, analystToken: string): Promise<T[]> {
  const body = await getJson<T[]>(fetcher, path, analystToken);
  if (!Array.isArray(body)) throw new ApiError('unexpected', `GET ${api}${path} did not return a list.`);
  return body;
}

function mapEvent(event: APIEvent): TelemetryEvent {
  return {
    id: event.id,
    hostId: event.host_id,
    timestamp: event.timestamp,
    type: event.event_type,
    source: event.source,
    schemaVersion: event.schema_version,
    user: event.user?.name,
    process: {
      entityId: event.process.entity_id,
      pid: event.process.pid,
      name: event.process.name,
      path: event.process.path ?? '',
      commandLine: event.process.command_line ?? '',
    },
    parent: event.parent ? { entityId: event.parent.entity_id, pid: event.parent.pid, name: event.parent.name } : undefined,
    raw: event.raw,
  };
}

function mapProcessNode(node: APIProcessNode): ProcessNode {
  return {
    entityId: node.process.entity_id,
    pid: node.process.pid,
    name: node.process.name,
    commandLine: node.process.command_line ?? '',
    role: node.role,
    observed: node.observed,
    children: node.children.map(mapProcessNode),
  };
}

function mapInvestigation(item: APIInvestigation): InvestigationSummary {
  return { id: item.id, severity: item.severity, status: item.status, createdAt: item.created_at };
}

function newestFirst(a: { id: string; createdAt: string }, b: { id: string; createdAt: string }): number {
  return Date.parse(b.createdAt) - Date.parse(a.createdAt) || a.id.localeCompare(b.id);
}

export async function loadInvestigationData(fetcher: Fetcher, analystToken: string, selection: Selection = {}): Promise<InvestigationData> {
  if (!/^[\x21-\x7e]+$/.test(analystToken)) throw new ApiError('unauthorized', 'Enter the analyst token. It cannot be empty or contain spaces or non-ASCII characters.');

  const apiHosts = await getList<APIHost>(fetcher, '/hosts', analystToken);
  const selected = apiHosts.find((host) => host.id === selection.hostId) ?? apiHosts[0];
  if (!selected) return { dataSource: 'api', hosts: [], events: [], alerts: [], investigations: [], processTree: [] };

  const [apiEvents, apiAlerts, apiInvestigations] = await Promise.all([
    getList<APIEvent>(fetcher, `/hosts/${encodeURIComponent(selected.id)}/events`, analystToken),
    getList<APIAlert>(fetcher, '/alerts', analystToken),
    getList<APIInvestigation>(fetcher, '/investigations', analystToken),
  ]);
  const events = apiEvents.filter((event) => event.host_id === selected.id).map(mapEvent);
  const userByEvent = new Map(events.map((event) => [event.id, event.user]));
  const alerts = apiAlerts.filter((alert) => alert.host_id === selected.id).map((alert): Alert => ({
    id: alert.id,
    ruleId: alert.rule_id,
    title: alert.rule_name || alert.rule_id,
    severity: alert.severity,
    hostId: alert.host_id,
    user: userByEvent.get(alert.evidence_event_ids[0]) ?? 'unknown user',
    createdAt: alert.created_at,
    investigationId: alert.investigation_id,
    evidenceEventIds: alert.evidence_event_ids,
    matchedConditions: alert.matched_conditions,
  })).sort(newestFirst);
  const investigations = apiInvestigations.filter((item) => item.host_id === selected.id).map(mapInvestigation).sort(newestFirst);

  const chosen = investigations.find((item) => item.id === selection.investigationId) ?? investigations[0];
  const detail = chosen && await getJson<APIInvestigationDetail>(fetcher, `/investigations/${encodeURIComponent(chosen.id)}`, analystToken);
  if (detail && detail.host_id !== selected.id) throw new ApiError('unexpected', `Investigation ${chosen.id} belongs to a different host.`);

  return {
    dataSource: 'api',
    hosts: apiHosts.map((host) => ({
      id: host.id,
      hostname: host.hostname,
      os: host.os,
      agentVersion: host.agent_version,
      lastSeen: host.last_seen,
      alertCount: apiAlerts.filter((alert) => alert.host_id === host.id).length,
    })),
    selectedHostId: selected.id,
    events,
    alerts,
    investigations,
    investigation: detail && {
      ...mapInvestigation(detail),
      timeline: detail.timeline.map((event) => ({ ...mapEvent(event), role: event.role })),
      context: detail.context && {
        maxAncestors: detail.context.max_ancestors,
        maxDescendantDepth: detail.context.max_descendant_depth,
        maxDescendants: detail.context.max_descendants,
        truncated: detail.context.truncated,
      },
    },
    processTree: detail?.process_tree.map(mapProcessNode) ?? [],
  };
}
