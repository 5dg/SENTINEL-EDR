import type { InvestigationData, TimelineEvent } from './api/client';

const hostId = 'host_demo';
const createdAt = '2026-08-09T09:41:13.400Z';

const timeline: TimelineEvent[] = [
  { role: 'ancestor', id: 'evt_winword_start', hostId, timestamp: '2026-08-09T09:41:12.000Z', type: 'process_start', source: 'sentinel-agent/process', schemaVersion: '1.0.0', user: 'lab-user', process: { entityId: 'proc_3012_1786268472000', pid: 3012, name: 'WINWORD.EXE', path: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE', commandLine: 'WINWORD.EXE invoice.docm' }, raw: { sample: true, pid: 3012 } },
  { role: 'evidence', id: 'evt_powershell_start', hostId, timestamp: '2026-08-09T09:41:13.291Z', type: 'process_start', source: 'sentinel-agent/process', schemaVersion: '1.0.0', user: 'lab-user', process: { entityId: 'proc_4821_1786268473291', pid: 4821, name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', commandLine: 'powershell.exe -EncodedCommand LAB_DEMO' }, parent: { entityId: 'proc_3012_1786268472000', pid: 3012, name: 'WINWORD.EXE' }, raw: { sample: true, pid: 4821 } },
];

export const demoInvestigation: InvestigationData = {
  dataSource: 'demo-fixture',
  hosts: [{ id: hostId, hostname: 'LAB-WIN11-01', os: 'windows', agentVersion: '0.1.0', lastSeen: '2026-08-09T09:41:16.000Z', alertCount: 1 }],
  selectedHostId: hostId,
  events: timeline,
  alerts: [{ id: 'alert_demo', ruleId: 'SENT-EXEC-001', title: 'Office Spawns Suspicious PowerShell', severity: 'high', hostId, user: 'lab-user', createdAt, investigationId: 'inv_demo', evidenceEventIds: ['evt_powershell_start'], matchedConditions: ['event_type=process_start', 'parent.name=WINWORD.EXE', 'process.name=powershell.exe', 'process.command_line|contains_word=-encodedcommand', 'process.command_line|powershell_parameter=EncodedCommand (written as "-EncodedCommand")'] }],
  investigations: [{ id: 'inv_demo', severity: 'high', status: 'open', createdAt }],
  investigation: { id: 'inv_demo', severity: 'high', status: 'open', createdAt, timeline },
  processTree: [{ entityId: 'proc_3012_1786268472000', pid: 3012, name: 'WINWORD.EXE', commandLine: 'WINWORD.EXE invoice.docm', role: 'ancestor', observed: true, children: [{ entityId: 'proc_4821_1786268473291', pid: 4821, name: 'powershell.exe', commandLine: 'powershell.exe -EncodedCommand LAB_DEMO', role: 'evidence', observed: true, children: [] }] }],
};
