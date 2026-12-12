import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const auth = { endpoint: 'http://zipline.test', token: 'secret-token' };

type Call = {
  url: string;
  method: string;
  body?: unknown;
  headers: Record<string, string>;
};

function mockFetch(responses: Record<string, unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init: RequestInit = {}) => {
      const method = init.method ?? 'GET';
      calls.push({
        url,
        method,
        headers: (init.headers ?? {}) as Record<string, string>,
        ...(init.body !== undefined && {
          body: JSON.parse(init.body as string),
        }),
      });
      const reply = responses[`${method} ${url.replace(auth.endpoint, '')}`];
      if (reply === undefined)
        return Promise.resolve(new Response('missing', { status: 500 }));
      return Promise.resolve(new Response(JSON.stringify(reply)));
    })
  );
  return calls;
}

// Fresh module per test: getPublicBase caches its lookup.
const load = async () => {
  vi.resetModules();
  return import('./ziplineApi.js');
};

beforeEach(() => {
  delete process.env.ZIPLINE_PUBLIC_URL;
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('public links', () => {
  it('rewrites relative and endpoint URLs to the public base', async () => {
    const { toPublicUrl, toEndpointUrl } = await load();
    const base = 'https://files.example';
    expect(toPublicUrl('/u/a.png', auth.endpoint, base)).toBe(
      'https://files.example/u/a.png'
    );
    expect(
      toPublicUrl('http://zipline.test/u/a.png', auth.endpoint, base)
    ).toBe('https://files.example/u/a.png');
    expect(toPublicUrl('https://other.example/x', auth.endpoint, base)).toBe(
      'https://other.example/x'
    );
    expect(
      toEndpointUrl('https://files.example/u/a.png', auth.endpoint, base)
    ).toBe('http://zipline.test/u/a.png');
  });

  it('reads the domain from Zipline and falls back to the endpoint', async () => {
    let mod = await load();
    mockFetch({
      'GET /api/server/public': {
        domains: ['files.example'],
        returnHttps: true,
      },
    });
    expect(await mod.getPublicBase(auth.endpoint)).toBe(
      'https://files.example'
    );

    mod = await load();
    mockFetch({});
    expect(await mod.getPublicBase(auth.endpoint)).toBe('http://zipline.test');

    process.env.ZIPLINE_PUBLIC_URL = 'https://env.example/';
    expect(await mod.getPublicBase(auth.endpoint)).toBe('https://env.example');
  });
});

describe('customFileName', () => {
  it('accepts URL-safe names and drops the file extension', async () => {
    const { customFileName } = await load();
    expect(customFileName('team-logo', '.png')).toBe('team-logo');
    expect(customFileName('team-logo.PNG', '.png')).toBe('team-logo');
    expect(customFileName('v1.2_notes')).toBe('v1.2_notes');
  });

  it('rejects names that are unsafe in URLs or shells', async () => {
    const { customFileName } = await load();
    for (const bad of [
      '',
      '-x',
      'a b',
      'a/b',
      '../x',
      'a"b',
      '$(x)',
      'x'.repeat(129),
    ]) {
      expect(() => customFileName(bad)).toThrow('name may use');
    }
  });
});

describe('resolveFolderId', () => {
  const folders = [
    { id: 'abc123', name: 'Screenshots' },
    { id: 'dup1', name: 'Dup' },
    { id: 'dup2', name: 'dup' },
  ];

  it('matches an ID or a case-insensitive name without creating', async () => {
    const { resolveFolderId } = await load();
    const calls = mockFetch({ 'GET /api/user/folders?noincl=true': folders });
    expect(await resolveFolderId(auth, 'abc123')).toBe('abc123');
    expect(await resolveFolderId(auth, ' screenshots ')).toBe('abc123');
    expect(calls.every((c) => c.method === 'GET')).toBe(true);
  });

  it('refuses an ambiguous name', async () => {
    const { resolveFolderId } = await load();
    mockFetch({ 'GET /api/user/folders?noincl=true': folders });
    await expect(resolveFolderId(auth, 'DUP')).rejects.toThrow('dup1, dup2');
  });

  it('creates a missing folder, unless told not to', async () => {
    const { resolveFolderId } = await load();
    const calls = mockFetch({
      'GET /api/user/folders?noincl=true': folders,
      'POST /api/user/folders': { id: 'new1', name: 'Logos' },
    });
    expect(await resolveFolderId(auth, 'Logos')).toBe('new1');
    expect(calls.at(-1)?.body).toEqual({ name: 'Logos', isPublic: false });
    await expect(resolveFolderId(auth, 'Other', false)).rejects.toThrow(
      'No folder named'
    );
  });
});

describe('shortenUrl', () => {
  it('sends destination, vanity and limits', async () => {
    const { shortenUrl } = await load();
    const calls = mockFetch({
      'POST /api/user/urls': { id: 'u1', url: 'https://files.example/go/docs' },
    });
    const short = await shortenUrl(auth, 'https://example.com/a', {
      vanity: 'docs',
      maxViews: 3,
    });
    expect(short.url).toBe('https://files.example/go/docs');
    expect(calls[0]?.body).toEqual({
      destination: 'https://example.com/a',
      vanity: 'docs',
    });
    expect(calls[0]?.headers['x-zipline-max-views']).toBe('3');
  });

  it('rejects bad destinations and vanities before calling Zipline', async () => {
    const { shortenUrl } = await load();
    const calls = mockFetch({});
    await expect(shortenUrl(auth, 'javascript:alert(1)')).rejects.toThrow(
      'http(s)'
    );
    await expect(shortenUrl(auth, 'not a url')).rejects.toThrow('http(s)');
    await expect(
      shortenUrl(auth, 'https://example.com', { vanity: 'a/b' })
    ).rejects.toThrow('vanity');
    expect(calls).toHaveLength(0);
  });
});
