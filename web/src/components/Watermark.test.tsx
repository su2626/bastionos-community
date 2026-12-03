// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { render, screen } from '@testing-library/react';
import { Watermark } from './Watermark';
import { SessionContext, type SessionContextValue } from '../lib/session';
import { ORG, sessionInfo } from '../test/server';

function withSession(watermark: boolean, ui: React.ReactNode) {
  const org = { ...ORG, session_watermark: watermark };
  const value: SessionContextValue = {
    session: sessionInfo(),
    orgs: [org],
    org,
    setOrg: () => undefined,
    permissions: new Set(),
    permissionsLoading: false,
  };
  return render(<SessionContext.Provider value={value}>{ui}</SessionContext.Provider>);
}

describe('Watermark', () => {
  it('draws the viewer, the target and the time when the organization asks for it', () => {
    withSession(true, <Watermark org={ORG.id} detail="root@web-01" />);
    const mark = screen.getByTestId('watermark');
    expect(mark).toHaveAttribute('aria-hidden', 'true');
    expect(mark.textContent).toContain(sessionInfo().user.username);
    expect(mark.textContent).toContain('root@web-01');
  });
  it('gives each identifier its own line, in a tile wide enough for the longest', () => {
    const label = 'Replay of a session of deploy@a-rather-long-asset-name.example.internal';
    const { container } = withSession(true, <Watermark org={ORG.id} detail={label} />);
    const lines = [...container.querySelectorAll('tspan')].map((t) => t.textContent);
    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe(sessionInfo().user.username);
    const [, target = ''] = lines;
    expect(target).toMatch(/^Replay of a session of deploy@.*…$/);
    expect(target.length).toBeLessThanOrEqual(48);
    const width = Number(container.querySelector('pattern')?.getAttribute('width'));
    for (const l of lines) expect(l.length * 8).toBeLessThan(width);
  });
  it('draws nothing when the organization turned it off', () => {
    withSession(false, <Watermark detail="root@web-01" />);
    expect(screen.queryByTestId('watermark')).not.toBeInTheDocument();
  });
});
