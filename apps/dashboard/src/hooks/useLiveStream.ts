import { createContext, useContext, useEffect, useRef, useState } from 'react';
import { UNAUTHORIZED_EVENT } from '../api/client';
import type { StreamMessage } from '../api/types';

export type LiveState = 'connecting' | 'live' | 'offline';

type Listener = (msg: StreamMessage) => void;

export interface LiveStream {
  state: LiveState;
  lastMessageAt: number | null;
  subscribe: (listener: Listener) => () => void;
}

export const LiveStreamContext = createContext<LiveStream>({
  state: 'offline',
  lastMessageAt: null,
  subscribe: () => () => undefined,
});

/**
 * One EventSource for the whole app. The browser reconnects automatically and
 * replays from Last-Event-ID; the server sends `stream.resync` when history
 * has expired, which listeners treat as "reload your snapshot".
 */
export function useLiveStreamSource(enabled: boolean): LiveStream {
  const [state, setState] = useState<LiveState>('connecting');
  const [lastMessageAt, setLast] = useState<number | null>(null);
  const [listeners] = useState(() => new Set<Listener>());
  const [subscribe] = useState(() => (listener: Listener) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  });

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setState('offline');
      return;
    }
    let source: EventSource | null = null;
    let retryTimer: number | undefined;
    let closed = false;

    const connect = () => {
      setState('connecting');
      source = new EventSource('/api/v1/stream', { withCredentials: true });
      source.onopen = () => setState('live');
      source.onmessage = (ev: MessageEvent<string>) => {
        let msg: StreamMessage;
        try {
          msg = JSON.parse(ev.data) as StreamMessage;
        } catch {
          return;
        }
        if (msg.type === 'stream.busy') {
          // Connection limit reached; the server closes and the browser retries in 10s.
          setState('offline');
          return;
        }
        setState('live');
        setLast(Date.now());
        if (msg.type === 'stream.unauthorized') {
          closed = true;
          source?.close();
          window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
          return;
        }
        listeners.forEach((l) => l(msg));
      };
      source.onerror = () => {
        if (closed) return;
        // CLOSED means the browser gave up (e.g. 401/503); retry ourselves after a delay.
        if (source?.readyState === EventSource.CLOSED) {
          setState('offline');
          retryTimer = window.setTimeout(connect, 5000);
        } else {
          setState('connecting');
        }
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(retryTimer);
      source?.close();
    };
  }, [enabled, listeners]);

  return { state, lastMessageAt, subscribe };
}

export function useLiveStream(): LiveStream {
  return useContext(LiveStreamContext);
}

/**
 * Call `onChange` (throttled) when a stream message matches one of `types`.
 * Pages refresh their snapshot from the API rather than trusting pushed payloads.
 */
export function useLiveRefresh(types: string[], onChange: () => void, throttleMs = 1500): void {
  const { subscribe } = useLiveStream();
  const cb = useRef(onChange);
  useEffect(() => {
    cb.current = onChange;
  });
  const key = types.join('|');
  useEffect(() => {
    const wanted = new Set(key.split('|'));
    let timer: number | undefined;
    let pending = false;
    let last = 0;
    const fire = () => {
      last = Date.now();
      pending = false;
      cb.current();
    };
    const unsubscribe = subscribe((msg) => {
      if (!wanted.has(msg.type) && msg.type !== 'stream.resync') return;
      const wait = throttleMs - (Date.now() - last);
      if (wait <= 0) fire();
      else if (!pending) {
        pending = true;
        timer = window.setTimeout(fire, wait);
      }
    });
    return () => {
      unsubscribe();
      window.clearTimeout(timer);
    };
  }, [key, subscribe, throttleMs]);
}
