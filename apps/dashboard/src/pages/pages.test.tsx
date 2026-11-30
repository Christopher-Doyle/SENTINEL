import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { EventRecord, TimelineEntry } from '../api/types';
import { AuthProvider } from '../lib/auth';
import { MemoryRouter } from 'react-router-dom';
import EventsPage, { summarise } from './Events';
import { groupTimeline } from './IncidentDetail';
import { LoginPage } from './Login';

const base: EventRecord = {
  id: 'e',
  source_id: 's',
  source_label: 'x',
  is_demo: false,
  event_time: '2026-11-30T12:00:00Z',
  received_at: '2026-11-30T12:00:00Z',
  kind: 'process.start',
  actor: null,
  asset: null,
  ip: null,
  data: {},
  schema_version: '1.0',
  fingerprint: 'f',
  raw_hash: 'h',
};

describe('event summaries', () => {
  it('describes nested process data in words', () => {
    expect(summarise({ ...base, data: { process: { name: 'cmd.exe', parent: 'explorer.exe' } } })).toBe(
      'cmd.exe (parent explorer.exe)',
    );
  });

  it('summarises auth and network payloads', () => {
    expect(summarise({ ...base, kind: 'auth.failure', data: { service: 'vpn', reason: 'bad_password' } })).toBe(
      'vpn, bad password',
    );
    expect(
      summarise({ ...base, kind: 'auth.success', data: { service: 'vpn', geo: { label: 'Frankfurt (simulated)' } } }),
    ).toBe('vpn, Frankfurt (simulated)');
    expect(summarise({ ...base, kind: 'network.connection', data: { destination: 'srv-01', port: 445 } })).toBe(
      'srv-01:445',
    );
  });

  it('ignores nested objects it does not understand', () => {
    expect(summarise({ ...base, data: { blob: { deep: { x: 1 } } } })).toBe('');
  });
});

describe('timeline grouping', () => {
  const entry = (type: TimelineEntry['type'], title: string, at: string): TimelineEntry => ({
    at,
    type,
    title,
    detail: null,
    ref_id: at,
    severity: null,
    is_evidence: true,
  });

  it('collapses consecutive identical evidence events but keeps detections and actions', () => {
    const groups = groupTimeline([
      entry('event', 'auth.failure - liam', '1'),
      entry('event', 'auth.failure - liam', '2'),
      entry('event', 'auth.failure - liam', '3'),
      entry('detection', 'Password guessing', '4'),
      entry('event', 'auth.success - liam', '5'),
      entry('action', 'Status open -> acknowledged', '6'),
    ]);
    expect(groups.map((g) => (g.kind === 'run' ? `run:${g.entries.length}` : g.entry.type))).toEqual([
      'run:3',
      'detection',
      'event',
      'action',
    ]);
  });
});

describe('LoginPage', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('requires a token and shows the server message on failure', async () => {
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        return new Response(JSON.stringify({ error: { message: 'Invalid access token.' } }), { status: 401 });
      }
      return new Response(JSON.stringify({ error: { message: 'Sign in required.' } }), { status: 401 });
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the access token.');
    await user.type(screen.getByLabelText('Access token'), 'wrong-token');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Invalid access token.')).toBeInTheDocument();
    expect(screen.getByLabelText('Access token')).toHaveAttribute('aria-invalid', 'true');
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(post?.[1]?.body).toBe(JSON.stringify({ token: 'wrong-token' }));
  });
});

describe('Events filters', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('sends the time range, source and IP filters from the URL to the API', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.startsWith('/api/v1/sources')) {
        return new Response(JSON.stringify([{ id: 'src-1', label: 'sample-auth.jsonl', kind: 'file_import' }]));
      }
      return new Response(JSON.stringify({ items: [], next_cursor: null }));
    });
    vi.stubGlobal('fetch', fetchMock);
    const before = Date.now();
    render(
      <MemoryRouter initialEntries={['/events?range=1h&source=src-1&ip=203.0.113.66']}>
        <EventsPage />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('option', { name: 'sample-auth.jsonl' })).toBeInTheDocument();
    expect(screen.getByLabelText('Time range')).toHaveValue('1h');
    expect(screen.getByLabelText('Source IP')).toHaveValue('203.0.113.66');
    const call = fetchMock.mock.calls.map(([u]) => u).find((u) => u.startsWith('/api/v1/events'));
    const query = new URL(call!, 'http://x').searchParams;
    expect(query.get('source_id')).toBe('src-1');
    expect(query.get('ip')).toBe('203.0.113.66');
    const since = Date.parse(query.get('since')!);
    expect(before - since).toBeGreaterThanOrEqual(60 * 60_000 - 1000);
    expect(before - since).toBeLessThanOrEqual(60 * 60_000 + 5000);
  });
});
