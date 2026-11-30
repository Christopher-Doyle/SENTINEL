import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, UNAUTHORIZED_EVENT, api, buildQuery, readCsrfToken, request, setCsrfToken } from './client';

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('buildQuery', () => {
  it('skips empty values and repeats arrays', () => {
    expect(buildQuery({ a: 1, b: '', c: undefined, d: null, s: ['open', 'reopened'] })).toBe(
      '?a=1&s=open&s=reopened',
    );
    expect(buildQuery({})).toBe('');
  });

  it('encodes hostile values instead of splicing them into the URL', () => {
    expect(buildQuery({ q: 'a&b=c#x' })).toBe('?q=a%26b%3Dc%23x');
  });
});

describe('request', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    document.cookie = 'sentinel_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
    setCsrfToken(null);
  });
  afterEach(() => {
    fetchMock.mockReset();
    vi.unstubAllGlobals();
  });

  it('sends the CSRF token from the cookie on mutations only', async () => {
    document.cookie = 'sentinel_csrf=tok-123';
    fetchMock.mockImplementation(async () => jsonResponse(200, { ok: true }));
    await request('/api/v1/x');
    await request('/api/v1/x', { method: 'POST', body: { a: 1 } });
    const getHeaders = fetchMock.mock.calls[0]![1]!.headers as Record<string, string>;
    const postInit = fetchMock.mock.calls[1]![1]!;
    const postHeaders = postInit.headers as Record<string, string>;
    expect(getHeaders['X-CSRF-Token']).toBeUndefined();
    expect(postHeaders['X-CSRF-Token']).toBe('tok-123');
    expect(postHeaders['Content-Type']).toBe('application/json');
    expect(postInit.credentials).toBe('same-origin');
    expect(postInit.body).toBe('{"a":1}');
  });

  it('falls back to the token returned at sign-in', () => {
    expect(readCsrfToken()).toBeNull();
    setCsrfToken('from-login');
    expect(readCsrfToken()).toBe('from-login');
  });

  it('turns the error envelope into an ApiError with fields and correlation id', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(400, {
        error: {
          status: 400,
          message: 'Invalid request.',
          correlation_id: 'abc123',
          fields: [{ field: 'note', message: 'required' }],
        },
      }),
    );
    const err = await request('/api/v1/x').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({
      status: 400,
      message: 'Invalid request.',
      correlationId: 'abc123',
      fields: [{ field: 'note', message: 'required' }],
    });
  });

  it('adds Retry-After guidance to rate-limit errors', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(429, { error: { message: 'Too many requests.' } }, { 'retry-after': '12' }),
    );
    await expect(request('/api/v1/x')).rejects.toThrow('Too many requests. Retry in 12s.');
  });

  it('broadcasts an unauthorised event on 401, except for the sign-in call itself', async () => {
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    fetchMock.mockImplementation(async () => jsonResponse(401, { error: { message: 'Sign in required.' } }));
    await expect(request('/api/v1/incidents')).rejects.toBeInstanceOf(ApiError);
    await expect(api.login('bad')).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
  });

  it('reports network failures without leaking internals', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    await expect(request('/api/v1/x')).rejects.toMatchObject({
      status: 0,
      message: 'Cannot reach the SENTINEL API. Check that the server is running.',
    });
  });

  it('encodes path parameters', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, {}));
    await api.incident('../../admin');
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/incidents/..%2F..%2Fadmin');
  });
});
