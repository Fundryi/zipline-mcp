/**
 * Upload links: let a caller on another machine upload files straight to
 * Zipline without the API token, without base64 and without a path the MCP
 * server can see.
 *
 * Zipline accepts token-less uploads into a folder whose "allow uploads"
 * switch is on. A link is a fresh folder with that switch on. Its name
 * carries the expiry time and the target folder, so no state lives in this
 * process: any instance can close it, and a restart only needs one sweep.
 * Closing turns the switch off, moves the files to the target folder (or the
 * root) and deletes the temporary folder.
 */
import { mapHttpStatusToMcpError } from './utils/errorMapper.js';
import { validateId } from './utils/security.js';
import { validateDeleteAt, validateFormat } from './httpClient.js';

export const UPLOAD_LINK_PREFIX = 'mcp-upload-';
export const DEFAULT_LINK_MINUTES = 15;
export const MAX_LINK_MINUTES = 120;

export interface ZiplineAuth {
  endpoint: string;
  token: string;
}

export interface CreateUploadLinkOptions {
  minutes?: number;
  /** Folder the files move to on close; default: no folder (root). */
  targetFolder?: string;
  /** Zipline name format for the uploaded files, sent as a header. */
  format?: string;
  /** Expiry of the uploaded files, sent as a header. */
  deletesAt?: string;
  /** Base URL callers use; defaults to auth.endpoint. */
  publicEndpoint?: string;
}

export interface UploadLink {
  folderId: string;
  expiresAt: Date;
  uploadUrl: string;
  headers: Record<string, string>;
}

export interface LinkFile {
  id: string;
  name: string;
  url?: string | undefined;
  size?: number | undefined;
}

export interface ClosedLink {
  folderId: string;
  files: LinkFile[];
  movedTo: string | null;
}

async function api(
  auth: ZiplineAuth,
  path: string,
  method = 'GET',
  body?: unknown
): Promise<unknown> {
  const response = await fetch(`${auth.endpoint}${path}`, {
    method,
    headers: {
      authorization: auth.token,
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
    },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
  if (!response.ok) {
    throw mapHttpStatusToMcpError(response.status, await response.text());
  }
  return response.json();
}

export function linkFolderName(expiresAt: Date, targetFolder?: string): string {
  return `${UPLOAD_LINK_PREFIX}${expiresAt.getTime()}${targetFolder ? `-${targetFolder}` : ''}`;
}

/** Returns null for any folder this module did not create. */
export function parseLinkFolderName(
  name: string
): { expiresAt: Date; targetFolder: string | null } | null {
  const match = new RegExp(
    `^${UPLOAD_LINK_PREFIX}(\\d{13})(?:-([A-Za-z0-9_-]+))?$`
  ).exec(name);
  if (!match) return null;
  return {
    expiresAt: new Date(Number(match[1])),
    targetFolder: match[2] ?? null,
  };
}

export async function createUploadLink(
  auth: ZiplineAuth,
  options: CreateUploadLinkOptions = {}
): Promise<UploadLink> {
  const minutes = options.minutes ?? DEFAULT_LINK_MINUTES;
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_LINK_MINUTES) {
    throw new Error(
      `minutes must be a whole number from 1 to ${MAX_LINK_MINUTES}`
    );
  }
  if (options.targetFolder !== undefined)
    validateId(options.targetFolder, 'targetFolder');
  if (options.format !== undefined) validateFormat(options.format);
  if (options.deletesAt !== undefined) validateDeleteAt(options.deletesAt);

  const expiresAt = new Date(Date.now() + minutes * 60_000);
  const folder = (await api(auth, '/api/user/folders', 'POST', {
    name: linkFolderName(expiresAt, options.targetFolder),
    isPublic: false,
  })) as { id: string };

  try {
    await api(
      auth,
      `/api/user/folders/${encodeURIComponent(folder.id)}`,
      'PATCH',
      {
        allowUploads: true,
      }
    );
  } catch (error) {
    // Never leave a half-made link behind.
    await api(
      auth,
      `/api/user/folders/${encodeURIComponent(folder.id)}`,
      'DELETE',
      {
        delete: 'folder',
        childrenAction: 'root',
      }
    ).catch(() => undefined);
    throw error;
  }

  // Close on time while this process lives; a restart is covered by the
  // startup sweep. unref() so the timer never keeps the process alive.
  setTimeout(
    () => void sweepExpiredUploadLinks(auth).catch(() => undefined),
    minutes * 60_000 + 5_000
  ).unref();

  const headers: Record<string, string> = { 'x-zipline-folder': folder.id };
  if (options.format) headers['x-zipline-format'] = options.format;
  if (options.deletesAt) headers['x-zipline-deletes-at'] = options.deletesAt;

  return {
    folderId: folder.id,
    expiresAt,
    uploadUrl: `${(options.publicEndpoint || auth.endpoint).replace(/\/+$/, '')}/api/upload`,
    headers,
  };
}

/**
 * Ready-to-run commands. Header values are validated ids, formats and
 * expiry strings, so plain double quotes are safe in sh, cmd and PowerShell.
 */
export function uploadCommands(link: UploadLink): {
  posix: string;
  windows: string;
} {
  const headerArgs = Object.entries(link.headers)
    .map(([key, value]) => `-H "${key}: ${value}"`)
    .join(' ');
  const tail = `${headerArgs} "${link.uploadUrl}"`;
  return {
    posix: `curl -sS -F "file=@/path/to/file" ${tail}`,
    // PowerShell 5 aliases curl to Invoke-WebRequest; curl.exe ships with Windows 10+.
    windows: `curl.exe -sS -F "file=@C:\\path\\to\\file" ${tail}`,
  };
}

export async function closeUploadLink(
  auth: ZiplineAuth,
  folderId: string
): Promise<ClosedLink> {
  validateId(folderId, 'folderId');
  const path = `/api/user/folders/${encodeURIComponent(folderId)}`;

  const before = (await api(auth, `${path}?noincl=true`)) as { name: string };
  const parsed = parseLinkFolderName(before.name);
  if (!parsed) {
    throw new Error(
      `Folder ${folderId} is not an upload link; refusing to close it.`
    );
  }

  // Stop new uploads first, then read what arrived.
  await api(auth, path, 'PATCH', { allowUploads: false });
  const folder = (await api(auth, path)) as { files?: LinkFile[] };
  const files = (folder.files ?? []).map(({ id, name, url, size }) => ({
    id,
    name,
    // Folder listings return relative URLs.
    url: url?.startsWith('/') ? `${auth.endpoint}${url}` : url,
    size,
  }));

  // Token-less uploads are stored as anonymous; they belong to the owner now.
  for (const file of files) {
    await api(auth, `/api/user/files/${encodeURIComponent(file.id)}`, 'PATCH', {
      anonymous: false,
    });
  }

  await api(auth, path, 'DELETE', {
    delete: 'folder',
    ...(parsed.targetFolder
      ? { childrenAction: 'folder', targetFolderId: parsed.targetFolder }
      : { childrenAction: 'root' }),
  });

  return { folderId, files, movedTo: parsed.targetFolder };
}

/** Close every upload link whose time is up. Returns the closed links. */
export async function sweepExpiredUploadLinks(
  auth: ZiplineAuth,
  now = new Date()
): Promise<ClosedLink[]> {
  const folders = (await api(auth, '/api/user/folders?noincl=true')) as {
    id: string;
    name: string;
  }[];
  const closed: ClosedLink[] = [];
  for (const folder of folders) {
    const parsed = parseLinkFolderName(folder.name);
    if (!parsed || parsed.expiresAt > now) continue;
    try {
      closed.push(await closeUploadLink(auth, folder.id));
    } catch (error) {
      // One bad folder must not keep the others open; the next sweep retries.
      console.error(
        `⚠️ Could not close upload link ${folder.id}:`,
        error instanceof Error ? error.message : 'Unknown error'
      );
    }
  }
  return closed;
}
