import { describe, expect, it } from 'vitest';
import {
  displayValue,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatRelative,
  humanise,
  pluralise,
} from './format';

describe('format helpers', () => {
  it('formats timestamps in UTC regardless of the browser zone', () => {
    expect(formatDateTime('2026-11-28T08:18:00Z')).toBe('28 Nov, 08:18:00 UTC');
    expect(formatDateTime(null)).toBe('—');
    expect(formatDateTime('not a date')).toBe('—');
  });

  it('describes relative time and tolerates small clock skew', () => {
    const now = Date.parse('2026-11-30T12:00:00Z');
    expect(formatRelative('2026-11-30T11:59:50Z', now)).toBe('just now');
    expect(formatRelative('2026-11-30T12:00:20Z', now)).toBe('just now');
    expect(formatRelative('2026-11-30T11:30:00Z', now)).toBe('30 min ago');
    expect(formatRelative('2026-11-30T09:00:00Z', now)).toBe('3 h ago');
    expect(formatRelative('2026-11-27T12:00:00Z', now)).toBe('3 d ago');
    expect(formatRelative('2026-11-30T13:00:00Z', now)).toBe('1 h from now');
  });

  it('formats durations, sizes and counts', () => {
    expect(formatDuration('2026-11-30T12:00:00Z', '2026-11-30T12:00:43Z')).toBe('43s');
    expect(formatDuration('2026-11-30T12:00:00Z', '2026-11-30T12:19:32Z')).toBe('19m 32s');
    expect(formatDuration('2026-11-30T12:00:00Z', '2026-11-30T14:05:00Z')).toBe('2h 5m');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(31_948)).toBe('31.2 KB');
    expect(formatBytes(3 * 1024 * 1024)).toBe('3.0 MB');
    expect(formatNumber(12345)).toBe('12,345');
    expect(pluralise(1, 'event')).toBe('1 event');
    expect(pluralise(2, 'event')).toBe('2 events');
  });

  it('renders arbitrary JSON values as plain display text', () => {
    expect(displayValue(null)).toBe('—');
    expect(displayValue(true)).toBe('yes');
    expect(displayValue(42.6)).toBe('42.6');
    expect(displayValue({ a: 1 })).toBe('{"a":1}');
    expect(displayValue('<b>x</b>')).toBe('<b>x</b>');
    expect(humanise('window_seconds')).toBe('Window seconds');
  });
});
