export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Host { id: string; hostname: string; os: string; user: string; lastSeen: string; status: 'online' | 'offline'; }
export interface TelemetryEvent { id: string; hostId: string; timestamp: string; type: 'process_start' | 'alert'; source: string; schemaVersion: string; process: { entityId: string; pid: number; name: string; path: string; commandLine: string }; parent?: { entityId: string; pid: number; name: string }; raw: Record<string, unknown>; }
export interface Alert { id: string; ruleId: string; title: string; severity: Severity; hostId: string; user: string; firstSeen: string; status: 'open'; evidenceEventIds: string[]; matchedConditions: string[]; }
export interface ProcessNode { entityId: string; pid: number; name: string; commandLine: string; children: ProcessNode[]; }
export interface InvestigationData { hosts: Host[]; events: TelemetryEvent[]; alerts: Alert[]; processTree: ProcessNode[]; dataSource: 'api' | 'demo-fixture'; }

type Fetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
type APIProcess = { entity_id: string; pid: number; name: string; path?: string; command_line?: string };
type APIHost = { id: string; hostname: string; os: string; last_seen: string };
type APIEvent = { id: string; host_id: string; event_type: 'process_start'; timestamp: string; source: string; schema_version: string; process: APIProcess; parent?: APIProcess; user?: { name: string }; raw: Record<string, unknown> };
type APIAlert = { id: string; host_id: string; rule_id: string; severity: Severity; matched_conditions: string[]; evidence_event_ids: string[]; investigation_id?: string };
type APIInvestigation = { id: string; host_id: string; status: string; evidence_event_ids: string[] };
type APIProcessNode = { process: APIProcess; children: APIProcessNode[] };
type APIInvestigationDetail = APIInvestigation & { timeline: APIEvent[]; process_tree: APIProcessNode[] };

const api = '/api/v1';
const ruleTitles: Record<string, string> = { 'SENT-EXEC-001': 'Office Spawns Suspicious PowerShell' };

async function getJson<T>(fetcher: Fetcher, path: string, analystToken: string): Promise<T> {
  const response = await fetcher(`${api}${path}`, { headers: { Authorization: `Bearer ${analystToken}` } });
  if (!response.ok) throw new Error(`GET ${path} failed: ${response.status}`);
  return response.json() as Promise<T>;
}

function mapProcessNode(node: APIProcessNode): ProcessNode {
  return {
    entityId: node.process.entity_id,
    pid: node.process.pid,
    name: node.process.name,
    commandLine: node.process.command_line ?? '',
    children: node.children.map(mapProcessNode),
  };
}

export async function loadInvestigationData(
  fetcher: Fetcher = fetch,
  analystToken = '',
): Promise<InvestigationData> {
  try {
    if (!analystToken) throw new Error('analyst token is required');
    const apiHosts = await getJson<APIHost[]>(fetcher, '/hosts', analystToken);
    const selected = apiHosts[0];
    if (!selected) throw new Error('no registered Sentinel hosts');

    const [apiEvents, apiAlerts, investigations] = await Promise.all([
      getJson<APIEvent[]>(fetcher, `/hosts/${selected.id}/events`, analystToken),
      getJson<APIAlert[]>(fetcher, '/alerts', analystToken),
      getJson<APIInvestigation[]>(fetcher, '/investigations', analystToken),
    ]);
    const selectedInvestigation = investigations.find((item) => item.host_id === selected.id);
    const detail = selectedInvestigation
      ? await getJson<APIInvestigationDetail>(fetcher, `/investigations/${selectedInvestigation.id}`, analystToken)
      : undefined;

    const events: TelemetryEvent[] = apiEvents.map((event) => ({
      id: event.id,
      hostId: event.host_id,
      timestamp: event.timestamp,
      type: event.event_type,
      source: event.source,
      schemaVersion: event.schema_version,
      process: {
        entityId: event.process.entity_id,
        pid: event.process.pid,
        name: event.process.name,
        path: event.process.path ?? '',
        commandLine: event.process.command_line ?? '',
      },
      parent: event.parent ? { entityId: event.parent.entity_id, pid: event.parent.pid, name: event.parent.name } : undefined,
      raw: event.raw,
    }));
    const firstSeenByEvent = new Map(events.map((event) => [event.id, event.timestamp]));
    const userByEvent = new Map(apiEvents.map((event) => [event.id, event.user?.name]));
    const hostUser = apiEvents.find((event) => event.user?.name)?.user?.name ?? 'unknown';

    return {
      hosts: [{ id: selected.id, hostname: selected.hostname, os: selected.os, user: hostUser, lastSeen: selected.last_seen, status: 'online' }],
      events,
      alerts: apiAlerts.filter((alert) => alert.host_id === selected.id).map((alert) => ({
        id: alert.id,
        ruleId: alert.rule_id,
        title: ruleTitles[alert.rule_id] ?? alert.rule_id,
        severity: alert.severity,
        hostId: alert.host_id,
        user: userByEvent.get(alert.evidence_event_ids[0]) ?? 'unknown',
        firstSeen: firstSeenByEvent.get(alert.evidence_event_ids[0]) ?? selected.last_seen,
        status: 'open',
        evidenceEventIds: alert.evidence_event_ids,
        matchedConditions: alert.matched_conditions,
      })),
      processTree: detail?.process_tree.map(mapProcessNode) ?? [],
      dataSource: 'api',
    };
  } catch {
    return demoInvestigation;
  }
}

export const demoInvestigation: InvestigationData = {
  dataSource: 'demo-fixture',
  hosts: [{ id: 'host_lab_win11_01', hostname: 'LAB-WIN11-01', os: 'Windows 11 Pro', user: 'lab-user', lastSeen: '2026-08-09T09:41:16.000Z', status: 'online' }],
  events: [
    { id: 'evt_winword_start', hostId: 'host_lab_win11_01', timestamp: '2026-08-09T09:41:12.000Z', type: 'process_start', source: 'sentinel-agent/process', schemaVersion: '1.0.0', process: { entityId: 'proc_winword', pid: 3012, name: 'WINWORD.EXE', path: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE', commandLine: 'WINWORD.EXE invoice.docm' }, raw: { event_id: 'evt_winword_start', event_type: 'process_start', source: 'sentinel-agent/process', schema_version: '1.0.0' } },
    { id: 'evt_powershell_start', hostId: 'host_lab_win11_01', timestamp: '2026-08-09T09:41:13.291Z', type: 'process_start', source: 'sentinel-agent/process', schemaVersion: '1.0.0', process: { entityId: 'proc_powershell', pid: 4821, name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', commandLine: 'powershell.exe -EncodedCommand LAB_DEMO' }, parent: { entityId: 'proc_winword', pid: 3012, name: 'WINWORD.EXE' }, raw: { event_id: 'evt_powershell_start', event_type: 'process_start', source: 'sentinel-agent/process', schema_version: '1.0.0', host_id: 'host_lab_win11_01' } },
  ],
  alerts: [{ id: 'alert_office_ps', ruleId: 'SENT-EXEC-001', title: 'Office Spawns Suspicious PowerShell', severity: 'high', hostId: 'host_lab_win11_01', user: 'lab-user', firstSeen: '2026-08-09T09:41:13.291Z', status: 'open', evidenceEventIds: ['evt_powershell_start'], matchedConditions: ['parent.name = WINWORD.EXE', 'process.name = powershell.exe', 'process.command_line contains -EncodedCommand'] }],
  processTree: [{ entityId: 'proc_winword', pid: 3012, name: 'WINWORD.EXE', commandLine: 'WINWORD.EXE invoice.docm', children: [{ entityId: 'proc_powershell', pid: 4821, name: 'powershell.exe', commandLine: 'powershell.exe -EncodedCommand LAB_DEMO', children: [] }] }],
};
