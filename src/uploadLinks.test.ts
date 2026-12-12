import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  closeUploadLink,
  createUploadLink,
  linkFolderName,
  parseLinkFolderName,
  sweepExpiredUploadLinks,
  uploadCommands,
  watchUploadLink,
} from './uploadLinks.js';

const auth = { endpoint: 'http://zipline.test', token: 'secret-token' };

type Call = { url: string; method: string; body?: unknown };

function mockApi(responses: Record<string, unknown>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn((url: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET';
    calls.push({
      url,
      method,
      ...(init.body !== undefined && { body: JSON.parse(init.body as string) }),
    });
    const path = url.replace(auth.endpoint, '');
    const reply = responses[`${method} ${path}`];
    if (reply instanceof Function)
      return Promise.resolve((reply as () => Response)());
    if (reply === undefined)
      return Promise.resolve(new Response('not found', { status: 404 }));
    return Promise.resolve(
      new Response(JSON.stringify(reply), { status: 200 })
    );
  });
  vi.stubGlobal('fetch', fetchMock);
  return calls;
}

beforeEach(() => {
  vi.useFakeTimers({
    toFake: [
      'setTimeout',
      'clearTimeout',
      'setInterval',
      'clearInterval',
      'Date',
    ],
  });
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('link folder names', () => {
  it('round-trips expiry and target folder', () => {
    const expires = new Date(1797110000000);
    expect(parseLinkFolderName(linkFolderName(expires, 'abc_1-2'))).toEqual({
      expiresAt: expires,
      targetFolder: 'abc_1-2',
    });
    expect(parseLinkFolderName(linkFolderName(expires))).toEqual({
      expiresAt: expires,
      targetFolder: null,
    });
  });

  it('ignores folders it did not create', () => {
    expect(parseLinkFolderName('Holiday photos')).toBeNull();
    expect(parseLinkFolderName('mcp-upload-123')).toBeNull();
    expect(parseLinkFolderName('xmcp-upload-1797110000000')).toBeNull();
  });
});

describe('createUploadLink', () => {
  it('creates a folder, opens uploads and returns token-free commands', async () => {
    const calls = mockApi({
      'POST /api/user/folders': { id: 'f1', name: 'x' },
      'PATCH /api/user/folders/f1': { id: 'f1' },
    });

    const link = await createUploadLink(auth, {
      minutes: 5,
      targetFolder: 'target1',
      deletesAt: '1d',
      publicEndpoint: 'https://files.example/',
    });

    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      'POST http://zipline.test/api/user/folders',
      'PATCH http://zipline.test/api/user/folders/f1',
    ]);
    const name = (calls[0]?.body as { name: string }).name;
    expect(parseLinkFolderName(name)?.targetFolder).toBe('target1');
    expect(calls[1]?.body).toEqual({ allowUploads: true });
    expect(link.uploadUrl).toBe('https://files.example/api/upload');

    const { posix, windows } = uploadCommands(link);
    expect(posix).toContain('-H "x-zipline-folder: f1"');
    expect(posix).toContain('-H "x-zipline-deletes-at: 1d"');
    expect(windows.startsWith('curl.exe ')).toBe(true);
    expect(posix + windows).not.toContain('secret-token');
  });

  it('removes the folder again when opening uploads fails', async () => {
    const calls = mockApi({
      'POST /api/user/folders': { id: 'f2', name: 'x' },
      'PATCH /api/user/folders/f2': () => new Response('no', { status: 500 }),
      'DELETE /api/user/folders/f2': { success: true },
    });

    await expect(createUploadLink(auth)).rejects.toThrow();
    expect(calls.at(-1)).toMatchObject({
      method: 'DELETE',
      body: { delete: 'folder', childrenAction: 'root' },
    });
  });

  it('rejects out-of-range minutes before calling Zipline', async () => {
    const calls = mockApi({});
    await expect(createUploadLink(auth, { minutes: 0 })).rejects.toThrow(
      'minutes'
    );
    await expect(createUploadLink(auth, { minutes: 121 })).rejects.toThrow(
      'minutes'
    );
    expect(calls).toHaveLength(0);
  });
});

describe('custom names and auto-close', () => {
  it('sends a custom file name header and rejects unsafe names', async () => {
    mockApi({
      'POST /api/user/folders': { id: 'f3', name: 'x' },
      'PATCH /api/user/folders/f3': { id: 'f3' },
    });
    const link = await createUploadLink(auth, {
      name: 'team-logo',
      autoClose: false,
    });
    expect(uploadCommands(link).posix).toContain(
      '-H "x-zipline-filename: team-logo"'
    );
    await expect(
      createUploadLink(auth, { name: 'a"; rm -rf /' })
    ).rejects.toThrow('name may use');
  });

  it('closes once files arrived and nothing new came for the quiet time', async () => {
    const name = linkFolderName(new Date(Date.now() + 600_000));
    let polls = 0;
    const calls = mockApi({
      'GET /api/user/folders/f4': () => {
        polls++;
        const files =
          polls >= 2 ? [{ id: 'a', name: 'a.png', url: '/u/a.png' }] : [];
        return new Response(JSON.stringify({ id: 'f4', name, files }));
      },
      'GET /api/user/folders/f4?noincl=true': { id: 'f4', name },
      'PATCH /api/user/folders/f4': { id: 'f4' },
      'PATCH /api/user/files/a': { id: 'a' },
      'DELETE /api/user/folders/f4': { success: true },
    });

    watchUploadLink(auth, 'f4', 30_000, 5_000);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(calls.at(-1)).toMatchObject({ method: 'DELETE' });

    // Stopped: no polling after the close.
    const count = calls.length;
    await vi.advanceTimersByTimeAsync(20_000);
    expect(calls.length).toBe(count);
  });

  it('never closes an empty link and stops when the folder is gone', async () => {
    let gone = false;
    const calls = mockApi({
      'GET /api/user/folders/f5': () =>
        gone
          ? new Response('gone', { status: 404 })
          : new Response(JSON.stringify({ id: 'f5', files: [] })),
    });
    watchUploadLink(auth, 'f5', 30_000, 5_000);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(calls.every((c) => c.method === 'GET')).toBe(true);
    gone = true;
    await vi.advanceTimersByTimeAsync(10_000);
    const count = calls.length;
    await vi.advanceTimersByTimeAsync(20_000);
    expect(calls.length).toBe(count);
  });
});

describe('closeUploadLink', () => {
  it('stops uploads, lists files and moves them to the target folder', async () => {
    const name = linkFolderName(new Date(1797110000000), 'target1');
    const calls = mockApi({
      'GET /api/user/folders/f1?noincl=true': { id: 'f1', name },
      'PATCH /api/user/folders/f1': { id: 'f1' },
      'GET /api/user/folders/f1': {
        id: 'f1',
        name,
        files: [{ id: 'a', name: 'a.png', url: '/u/a.png', size: 3, views: 0 }],
      },
      'PATCH /api/user/files/a': { id: 'a' },
      'DELETE /api/user/folders/f1': { success: true },
    });

    const closed = await closeUploadLink(auth, 'f1');

    expect(calls.map((c) => c.method)).toEqual([
      'GET',
      'PATCH',
      'GET',
      'PATCH',
      'DELETE',
    ]);
    expect(calls[1]?.body).toEqual({ allowUploads: false });
    expect(calls[3]).toMatchObject({
      url: 'http://zipline.test/api/user/files/a',
      body: { anonymous: false },
    });
    expect(calls[4]?.body).toEqual({
      delete: 'folder',
      childrenAction: 'folder',
      targetFolderId: 'target1',
    });
    expect(closed).toEqual({
      folderId: 'f1',
      movedTo: 'target1',
      files: [
        {
          id: 'a',
          name: 'a.png',
          url: 'http://zipline.test/u/a.png',
          size: 3,
        },
      ],
    });
  });

  it('refuses a folder that is not an upload link', async () => {
    const calls = mockApi({
      'GET /api/user/folders/f9?noincl=true': { id: 'f9', name: 'Holiday' },
    });
    await expect(closeUploadLink(auth, 'f9')).rejects.toThrow(
      'not an upload link'
    );
    expect(calls).toHaveLength(1);
  });
});

describe('sweepExpiredUploadLinks', () => {
  it('closes only expired link folders', async () => {
    const now = new Date(1797110000000);
    const expired = linkFolderName(new Date(now.getTime() - 1000));
    const open = linkFolderName(new Date(now.getTime() + 60_000));
    const calls = mockApi({
      'GET /api/user/folders?noincl=true': [
        { id: 'old', name: expired },
        { id: 'new', name: open },
        { id: 'mine', name: 'Holiday' },
      ],
      'GET /api/user/folders/old?noincl=true': { id: 'old', name: expired },
      'PATCH /api/user/folders/old': { id: 'old' },
      'GET /api/user/folders/old': { id: 'old', name: expired, files: [] },
      'DELETE /api/user/folders/old': { success: true },
    });

    const closed = await sweepExpiredUploadLinks(auth, now);

    expect(closed.map((c) => c.folderId)).toEqual(['old']);
    expect(calls.some((c) => c.url.includes('/new'))).toBe(false);
    expect(calls.some((c) => c.url.includes('/mine'))).toBe(false);
  });
});
