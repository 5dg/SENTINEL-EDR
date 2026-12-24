import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { analystToken, hostNamed, json, recordedBodies, serveApi } from './test/recordedApi';

const hostA = hostNamed('LAB-WIN11-01');

function emptyApi() {
  return { '/api/v1/hosts': [], '/api/v1/alerts': [], '/api/v1/investigations': [] };
}

async function connect(token = analystToken) {
  const user = userEvent.setup();
  render(<App />);
  await user.type(screen.getByLabelText(/analyst token/i), token);
  await user.click(screen.getByRole('button', { name: 'Connect' }));
  return user;
}

const hostButton = (name: RegExp) => screen.findByRole('button', { name });
const timeline = () => screen.getByRole('region', { name: 'Investigation timeline' });
const tree = () => screen.getByRole('region', { name: 'Process tree' });
const queue = () => screen.getByRole('region', { name: 'Alert queue' });

function expectNoDemoData() {
  expect(document.body).not.toHaveTextContent('INV-00192');
  expect(document.body).not.toHaveTextContent('invoice.docm');
  expect(document.body).not.toHaveTextContent('LAB_DEMO');
}

afterEach(() => vi.unstubAllGlobals());

describe('Sentinel investigation console', () => {
  it('renders the sample Office to PowerShell investigation across analyst views', async () => {
    const { fetcher } = serveApi();
    const user = userEvent.setup();
    render(<App />);
    expect(screen.queryByText('powershell.exe')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /view demo data/i }));

    expect(screen.getByRole('note')).toHaveTextContent(/demo data.*fixed sample/i);
    expect(screen.getByRole('heading', { name: /investigation console/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/analyst token/i)).toHaveAttribute('type', 'password');
    expect(screen.getByRole('button', { name: /lab-win11-01/i })).toBeInTheDocument();
    expect(screen.getAllByText('WINWORD.EXE').length).toBeGreaterThan(0);
    expect(screen.getAllByText('powershell.exe').length).toBeGreaterThan(0);
    expect(screen.getByText(/Office Spawns Suspicious PowerShell/i)).toBeInTheDocument();
    expect(screen.getByText('SENT-EXEC-001')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /raw event viewer/i }));
    expect(screen.getByRole('heading', { name: /raw event viewer/i })).toBeInTheDocument();
    expect(screen.getAllByText(/source: sentinel-agent\/process/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/schema version: 1.0.0/i).length).toBeGreaterThan(0);
    expect(screen.getByRole('note')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /exit demo/i }));
    expect(screen.queryByRole('note')).not.toBeInTheDocument();
    expect(screen.queryByText('powershell.exe')).not.toBeInTheDocument();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('shows recorded API data with evidence separated from context', async () => {
    serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-WIN11-01/));
    await user.click((await within(await screen.findByRole('region', { name: 'Alert queue' })).findAllByRole('button', { name: /investigate/i }))[1]);

    await waitFor(() => expect(tree()).toHaveTextContent('whoami.exe'));
    expect(screen.getByText('LIVE API')).toBeInTheDocument();
    expect(within(timeline()).getByText('powershell.exe').closest('article')).toHaveTextContent('evidence');
    expect(within(timeline()).getByText('WINWORD.EXE').closest('article')).toHaveTextContent('ancestor');
    expect(within(timeline()).getByText('whoami.exe').closest('article')).toHaveTextContent('descendant');
    expect(timeline()).not.toHaveTextContent('notepad.exe');
    expect(within(tree()).getByText('explorer.exe').closest('li')).toHaveTextContent('start not collected');
    expect(within(tree()).getByText('4 processes')).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('INV-00192');
    expect(document.body).not.toHaveTextContent('09:41:13');
  });

  it('takes the alert title and alert time from the API', async () => {
    const { bodies } = serveApi();
    for (const alert of bodies['/api/v1/alerts'] as Array<Record<string, string>>) {
      alert.rule_name = 'Renamed on the server';
      alert.created_at = '2027-01-02T03:04:05.123456789Z';
    }
    await connect();
    expect((await screen.findAllByText('Renamed on the server')).length).toBeGreaterThan(0);
    expect(within(timeline()).getByText('2027-01-02 03:04:05').closest('article')).toHaveTextContent('alert raised');
  });

  it('switches between alerts and investigations of one host', async () => {
    serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-WIN11-01/));
    const [newest, older] = await within(queue()).findAllByRole('button', { name: /investigate/i });
    expect(newest).toHaveAttribute('aria-pressed', 'true');
    expect(tree()).toHaveTextContent('pwsh.exe');

    await user.click(older);
    await waitFor(() => expect(tree()).toHaveTextContent('powershell.exe'));
    expect(tree()).not.toHaveTextContent('pwsh.exe');
    expect(timeline()).toHaveTextContent('SENT-EXEC-001');
    expect(timeline()).not.toHaveTextContent('SENT-EXEC-002 alert');

    const picker = screen.getByRole('combobox', { name: /investigation/i });
    await user.selectOptions(picker, within(picker).getAllByRole('option')[0]);
    await waitFor(() => expect(tree()).toHaveTextContent('pwsh.exe'));
  });

  it('never shows one host\'s data under another host', async () => {
    const { intercept } = serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-WIN11-01/));
    await waitFor(() => expect(tree()).toHaveTextContent('EXCEL.EXE'));

    let release = () => {};
    const gate = new Promise<void>((resolve) => { release = resolve; });
    intercept((path) => path === '/api/v1/hosts' ? gate.then(() => json(recordedBodies()[path])) : undefined);
    await user.click(await hostButton(/LAB-WIN11-02/));
    expect(await hostButton(/LAB-WIN11-02/)).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
    expect(document.body).not.toHaveTextContent('EXCEL.EXE');

    release();
    await waitFor(() => expect(tree()).toHaveTextContent('OUTLOOK.EXE'));
    expect(document.body).not.toHaveTextContent('EXCEL.EXE');

    await user.click(await hostButton(/LAB-IDLE-03/));
    expect(await screen.findByText(/no alerts for this host/i)).toBeInTheDocument();
    expect(screen.getByText(/no investigations for this host/i)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('OUTLOOK.EXE');
    await user.click(screen.getByRole('button', { name: /raw event viewer/i }));
    expect(screen.getByText(/no events received from this host yet/i)).toBeInTheDocument();
  });

  it('ignores a slow response for a host that is no longer selected', async () => {
    const { intercept } = serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-IDLE-03/));
    await screen.findByText(/no alerts for this host/i);

    let release = () => {};
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const slow = `/api/v1/hosts/${hostA.id}/events`;
    intercept((path) => path === slow ? gate.then(() => json(recordedBodies()[slow])) : undefined);
    await user.click(await hostButton(/LAB-WIN11-01/));
    await user.click(await hostButton(/LAB-WIN11-02/));
    await waitFor(() => expect(tree()).toHaveTextContent('OUTLOOK.EXE'));
    release();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(await hostButton(/LAB-WIN11-02/)).toHaveAttribute('aria-pressed', 'true');
    expect(tree()).toHaveTextContent('OUTLOOK.EXE');
    expect(document.body).not.toHaveTextContent('EXCEL.EXE');
  });

  it('refreshes in place and keeps the selected host and investigation', async () => {
    const { bodies } = serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-WIN11-01/));
    await user.click((await within(await screen.findByRole('region', { name: 'Alert queue' })).findAllByRole('button', { name: /investigate/i }))[1]);
    await waitFor(() => expect(tree()).toHaveTextContent('whoami.exe'));

    const eventsPath = `/api/v1/hosts/${hostA.id}/events`;
    const events = bodies[eventsPath] as Array<{ id: string }>;
    bodies[eventsPath] = [...events, { ...events[0], id: 'evt-arrived-later' }];
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled());
    expect(tree()).toHaveTextContent('whoami.exe');
    await user.click(screen.getByRole('button', { name: /raw event viewer/i }));
    expect(screen.getByText(/evt-arrived-later/)).toBeInTheDocument();
  });

  it('shows an empty state when no host is registered', async () => {
    serveApi(emptyApi());
    await connect();
    expect(await screen.findByRole('heading', { name: /no hosts registered yet/i })).toBeInTheDocument();
    expect(screen.getByText('LIVE API')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expectNoDemoData();
  });

  it('reports a wrong token without inventing data', async () => {
    serveApi();
    await connect('wrong-token');
    expect(await screen.findByRole('alert')).toHaveTextContent(/not authorized/i);
    expect(screen.getByText('NOT CONNECTED')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /LAB-/ })).not.toBeInTheDocument();
    expectNoDemoData();
  });

  it.each([
    ['a refused connection', () => Promise.reject(new TypeError('Failed to fetch')), /api unreachable/i],
    ['a gateway error', () => new Response('', { status: 502 }), /api unreachable.*502/i],
    ['a server error', () => json({ error: 'internal server error' }, 500), /request failed.*500/i],
    ['an HTML page', () => new Response('<!doctype html>', { headers: { 'Content-Type': 'text/html' } }), /unexpected api response.*did not return json/i],
    ['a non-list body', () => json({ hosts: [] }), /unexpected api response.*did not return a list/i],
    ['records with missing fields', () => json([{ id: 'x' }]), /unexpected api response|request failed/i],
  ])('reports %s', async (_name, respond, message) => {
    serveApi(emptyApi()).intercept((path) => path === '/api/v1/hosts' ? respond() : undefined);
    await connect();
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(screen.getByText('NOT CONNECTED')).toBeInTheDocument();
    expectNoDemoData();
  });

  it('marks data as old when a refresh fails and drops it when the token is revoked', async () => {
    const { intercept } = serveApi();
    const user = await connect();
    await user.click(await hostButton(/LAB-WIN11-01/));
    await waitFor(() => expect(tree()).toHaveTextContent('EXCEL.EXE'));

    intercept(() => Promise.reject(new TypeError('Failed to fetch')));
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/unreachable.*showing data loaded at/i);
    expect(screen.getByText('LAST REQUEST FAILED')).toBeInTheDocument();
    expect(tree()).toHaveTextContent('EXCEL.EXE');

    intercept(() => json({ error: 'unauthorized' }, 401));
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/not authorized/i);
    expect(document.body).not.toHaveTextContent('EXCEL.EXE');
  });

  it('rejects a token that cannot be sent as a header', async () => {
    const { fetcher } = serveApi();
    await connect('tökén');
    expect(await screen.findByRole('alert')).toHaveTextContent(/non-ascii/i);
    expect(fetcher).not.toHaveBeenCalled();
  });
});
