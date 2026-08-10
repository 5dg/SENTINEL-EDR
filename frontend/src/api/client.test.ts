import { describe, expect, it, vi } from 'vitest';
import { loadInvestigationData } from './client';

describe('loadInvestigationData', () => {
  it('maps the real tenant-scoped Go API contract into investigation console data', async () => {
    const calls: Array<{ url: string; authorization: string | null; tenant: string | null }> = [];
    const responses: Record<string, unknown> = {
      '/api/v1/hosts': [{ id: 'host-a', tenant_id: 'tenant-a', hostname: 'LAB-WIN11-01', os: 'windows', agent_version: '0.1.0', last_seen: '2026-08-09T09:41:16.000Z' }],
      '/api/v1/hosts/host-a/events': [{ id: 'evt-1', tenant_id: 'tenant-a', host_id: 'host-a', event_type: 'process_start', timestamp: '2026-08-09T09:41:13.291Z', source: 'sentinel-agent/process', schema_version: '1.0.0', process: { entity_id: 'proc-ps', pid: 4821, name: 'powershell.exe', path: 'C:\\powershell.exe', command_line: 'powershell.exe -EncodedCommand AAA=' }, parent: { entity_id: 'proc-word', pid: 3012, name: 'WINWORD.EXE' }, user: { name: 'lab-user' }, raw: { provider: 'test' } }],
      '/api/v1/alerts': [{ id: 'alert-1', tenant_id: 'tenant-a', host_id: 'host-a', rule_id: 'SENT-EXEC-001', severity: 'high', matched_conditions: ['parent.name=WINWORD.EXE'], evidence_event_ids: ['evt-1'], investigation_id: 'inv-1' }],
      '/api/v1/investigations': [{ id: 'inv-1', tenant_id: 'tenant-a', host_id: 'host-a', severity: 'high', status: 'open', evidence_event_ids: ['evt-1'] }],
      '/api/v1/investigations/inv-1': { id: 'inv-1', tenant_id: 'tenant-a', host_id: 'host-a', severity: 'high', status: 'open', evidence_event_ids: ['evt-1'], timeline: [], process_tree: [{ process: { entity_id: 'proc-word', pid: 3012, name: 'WINWORD.EXE', command_line: 'WINWORD.EXE invoice.docm' }, children: [{ process: { entity_id: 'proc-ps', pid: 4821, name: 'powershell.exe', command_line: 'powershell.exe -EncodedCommand AAA=' }, children: [] }] }] },
    };
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      calls.push({ url, authorization: headers.get('Authorization'), tenant: headers.get('X-Tenant-ID') });
      const body = responses[url];
      return new Response(JSON.stringify(body), { status: body ? 200 : 404, headers: { 'Content-Type': 'application/json' } });
    });

    const result = await loadInvestigationData(fetcher, 'analyst-secret');

    expect(calls).toEqual([
      { url: '/api/v1/hosts', authorization: 'Bearer analyst-secret', tenant: null },
      { url: '/api/v1/hosts/host-a/events', authorization: 'Bearer analyst-secret', tenant: null },
      { url: '/api/v1/alerts', authorization: 'Bearer analyst-secret', tenant: null },
      { url: '/api/v1/investigations', authorization: 'Bearer analyst-secret', tenant: null },
      { url: '/api/v1/investigations/inv-1', authorization: 'Bearer analyst-secret', tenant: null },
    ]);
    expect(result.dataSource).toBe('api');
    expect(result.events[0]).toMatchObject({ id: 'evt-1', hostId: 'host-a', schemaVersion: '1.0.0' });
    expect(result.alerts[0]).toMatchObject({ ruleId: 'SENT-EXEC-001', hostId: 'host-a' });
    expect(result.alerts[0].user).toBe('lab-user');
    expect(result.processTree[0].children[0].name).toBe('powershell.exe');
  });
});
