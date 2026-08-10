import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';

describe('Sentinel investigation console', () => {
  it('renders the sample Office to PowerShell investigation across analyst views', async () => {
    const user = userEvent.setup();
    render(<App />);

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
  });
});
