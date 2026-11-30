import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import type { DetectionDetail } from '../api/types';
import { ChartFrame } from './charts';
import { DetectionCard } from './DetectionCard';
import { Modal } from './Overlay';
import { DemoTag, ErrorState, SeverityBadge, StatusBadge } from './ui';

describe('badges', () => {
  it('labels severity and status as text', () => {
    render(
      <>
        <SeverityBadge severity="critical" />
        <StatusBadge status="investigating" />
        <DemoTag />
      </>,
    );
    expect(screen.getByText('critical')).toHaveAttribute('data-sev', 'critical');
    expect(screen.getByText('Investigating')).toBeInTheDocument();
    expect(screen.getByText('Synthetic')).toHaveAttribute('title', expect.stringContaining('Not a real attack'));
  });
});

describe('ErrorState', () => {
  it('shows the message, a short reference and a retry action', async () => {
    const retry = vi.fn();
    render(<ErrorState error={new ApiError(500, 'Server error.', [], 'abcdef1234567890')} onRetry={retry} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Server error.');
    expect(screen.getByRole('alert')).toHaveTextContent('Reference abcdef12.');
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(retry).toHaveBeenCalledOnce();
  });

  it('renders nothing without an error', () => {
    const { container } = render(<ErrorState error={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});

function ModalHarness() {
  const [open, setOpen] = useState(false);
  const [inner, setInner] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Open dialog</button>
      {open && (
        <Modal title="Outer" onClose={() => setOpen(false)}>
          <input aria-label="first field" data-autofocus />
          <button onClick={() => setInner(true)}>Open inner</button>
          {inner && (
            <Modal title="Inner" onClose={() => setInner(false)}>
              <button>Inner action</button>
            </Modal>
          )}
        </Modal>
      )}
    </>
  );
}

describe('Modal', () => {
  it('focuses the first field, closes one layer per Escape and restores focus', async () => {
    const user = userEvent.setup();
    render(<ModalHarness />);
    const opener = screen.getByRole('button', { name: 'Open dialog' });
    await user.click(opener);
    expect(screen.getByRole('dialog', { name: 'Outer' })).toBeInTheDocument();
    expect(screen.getByLabelText('first field')).toHaveFocus();

    await user.click(screen.getByRole('button', { name: 'Open inner' }));
    expect(screen.getByRole('dialog', { name: 'Inner' })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Inner' })).not.toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Outer' })).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });
});

describe('ChartFrame', () => {
  it('offers the plotted values as a table', async () => {
    render(
      <ChartFrame summary="Two events" table={<table aria-label="values" />}>
        <svg data-testid="chart" />
      </ChartFrame>,
    );
    expect(screen.getByText('Two events')).toHaveClass('sr-only');
    expect(screen.getByTestId('chart')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Show data table' }));
    expect(screen.getByRole('table', { name: 'values' })).toBeInTheDocument();
    expect(screen.queryByTestId('chart')).not.toBeInTheDocument();
  });
});

const detection: DetectionDetail = {
  id: 'd1',
  rule_id: 'ST-R001',
  rule_version: 2,
  rule_name: 'Repeated failed authentication',
  severity: 'high',
  score: 80,
  confidence: 0.8,
  title: 'Password guessing against <img src=x onerror=alert(1)>',
  description: '8 failed attempts within 43s (threshold: 8 in 300s).',
  explanation: {
    observed: { failures: 8, span_seconds: 42.6 },
    thresholds: { threshold: 8, window_seconds: 300 },
    summary: 'Threshold reached.',
  },
  score_breakdown: {
    total: 80,
    components: [
      { label: 'Rule base severity: high', points: 70, reason: 'Configured severity.' },
      { label: 'Automated cadence', points: 10, reason: 'Scripted timing.' },
    ],
  },
  actor: 'liam.chen',
  asset: null,
  ip: '203.0.113.66',
  window_start: '2026-11-30T20:29:19Z',
  window_end: '2026-11-30T20:30:01Z',
  detected_at: '2026-11-30T20:30:02Z',
  is_demo: true,
  evidence_count: 1,
  incident_id: 'i1',
  evidence: [
    {
      id: 'e1',
      source_id: 's1',
      source_label: 'demo',
      is_demo: true,
      event_time: '2026-11-30T20:29:19Z',
      received_at: '2026-11-30T20:29:19Z',
      kind: 'auth.failure',
      actor: 'liam.chen',
      asset: null,
      ip: '203.0.113.66',
      data: {},
      schema_version: '1.0',
      fingerprint: 'f',
      raw_hash: 'h',
    },
  ],
};

describe('DetectionCard', () => {
  it('explains observed values against the rule version thresholds', () => {
    render(<DetectionCard detection={detection} />);
    expect(screen.getByText('Rule thresholds (v2)')).toBeInTheDocument();
    expect(screen.getByText('Failures')).toBeInTheDocument();
    expect(screen.getByText('Window seconds')).toBeInTheDocument();
    expect(screen.getByText('+10')).toBeInTheDocument();
    expect(screen.getByText(/not a probability of compromise/)).toBeInTheDocument();
    expect(screen.getByText('Evidence: 1 event')).toBeInTheDocument();
  });

  it('renders hostile titles as text, never as markup', () => {
    const { container } = render(<DetectionCard detection={detection} />);
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('<img src=x onerror=alert(1)>');
  });

  it('opens evidence events through the callback', async () => {
    const open = vi.fn();
    render(<DetectionCard detection={detection} onOpenEvent={open} defaultOpen />);
    await userEvent.click(screen.getByRole('button', { name: '20:29:19' }));
    expect(open).toHaveBeenCalledWith('e1');
  });
});
