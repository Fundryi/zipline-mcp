/**
 * Small Zipline API helpers shared by the newer tools: authenticated JSON
 * calls, the public link base, folder lookup by name, custom file names and
 * the URL shortener.
 */
import { mapHttpStatusToMcpError } from './utils/errorMapper.js';

export interface ZiplineAuth {
  endpoint: string;
  token: string;
}

export async function ziplineApi(
  auth: ZiplineAuth,
  path: string,
  method = 'GET',
  body?: unknown,
  extraHeaders: Record<string, string> = {}
): Promise<unknown> {
  const response = await fetch(`${auth.endpoint}${path}`, {
    method,
    headers: {
      authorization: auth.token,
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
      ...extraHeaders,
    },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
  if (!response.ok) {
    throw mapHttpStatusToMcpError(response.status, await response.text());
  }
  return response.json();
}

const trimSlash = (url: string) => url.replace(/\/+$/, '');

let publicBase: Promise<string> | undefined;

/**
 * Base URL of the links Zipline hands out: ZIPLINE_PUBLIC_URL, else the
 * first domain from Zipline's public server info, else the API endpoint.
 * Only a successful lookup is cached.
 */
export function getPublicBase(endpoint: string): Promise<string> {
  const fromEnv = process.env.ZIPLINE_PUBLIC_URL;
  if (fromEnv) return Promise.resolve(trimSlash(fromEnv));
  publicBase ??= (async () => {
    const response = await fetch(`${endpoint}/api/server/public`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const info = (await response.json()) as {
      domains?: string[];
      returnHttps?: boolean;
    };
    const domain = info.domains?.[0];
    if (!domain) throw new Error('no domain configured');
    return `${info.returnHttps ? 'https' : 'http'}://${domain}`;
  })().catch(() => {
    publicBase = undefined;
    return trimSlash(endpoint);
  });
  return publicBase;
}

/** Turn a relative or endpoint-based Zipline URL into a public link. */
export function toPublicUrl(
  url: string,
  endpoint: string,
  base: string
): string {
  const ep = trimSlash(endpoint);
  if (url.startsWith('/')) return `${base}${url}`;
  if (url.startsWith(`${ep}/`)) return `${base}${url.slice(ep.length)}`;
  return url;
}

/** Turn a public or relative Zipline URL into one on the API endpoint. */
export function toEndpointUrl(
  url: string,
  endpoint: string,
  base: string
): string {
  const ep = trimSlash(endpoint);
  if (url.startsWith('/')) return `${ep}${url}`;
  if (url.startsWith(`${base}/`)) return `${ep}${url.slice(base.length)}`;
  return url;
}

/**
 * Accept a folder ID or a folder name (case-insensitive). With create, a
 * name that does not exist yet becomes a new private folder.
 */
export async function resolveFolderId(
  auth: ZiplineAuth,
  folder: string,
  create = true
): Promise<string> {
  const wanted = folder.trim();
  if (!wanted) throw new Error('folder must not be empty');
  const folders = (await ziplineApi(auth, '/api/user/folders?noincl=true')) as {
    id: string;
    name: string;
  }[];

  const byId = folders.find((f) => f.id === wanted);
  if (byId) return byId.id;

  const byName = folders.filter(
    (f) => f.name.toLowerCase() === wanted.toLowerCase()
  );
  if (byName.length === 1 && byName[0]) return byName[0].id;
  if (byName.length > 1) {
    throw new Error(
      `Several folders are named "${wanted}" (${byName.map((f) => f.id).join(', ')}). Pass the folder ID.`
    );
  }
  if (!create) throw new Error(`No folder named "${wanted}".`);

  const created = (await ziplineApi(auth, '/api/user/folders', 'POST', {
    name: wanted,
    isPublic: false,
  })) as { id: string };
  return created.id;
}

/** Letters, digits, dot, dash, underscore: safe in URLs and shell quotes. */
const CUSTOM_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/**
 * Validate a custom file name (the part of the URL after /u/) and drop the
 * file's own extension if the caller included it; Zipline appends it.
 */
export function customFileName(name: string, extension?: string): string {
  if (!CUSTOM_NAME.test(name)) {
    throw new Error(
      'name may use letters, digits, ".", "-" and "_", must start with a letter or digit, max 128 characters.'
    );
  }
  if (extension && name.toLowerCase().endsWith(extension.toLowerCase())) {
    const stem = name.slice(0, -extension.length);
    if (stem) return stem;
  }
  return name;
}

export interface ShortenOptions {
  vanity?: string;
  maxViews?: number;
  password?: string;
}

export async function shortenUrl(
  auth: ZiplineAuth,
  destination: string,
  options: ShortenOptions = {}
): Promise<{ id: string; url: string }> {
  let parsed: URL;
  try {
    parsed = new URL(destination);
  } catch {
    throw new Error('destination must be a full http(s) URL');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('destination must be a full http(s) URL');
  }
  if (options.vanity !== undefined && !CUSTOM_NAME.test(options.vanity)) {
    throw new Error(
      'vanity may use letters, digits, ".", "-" and "_", must start with a letter or digit, max 128 characters.'
    );
  }
  const headers: Record<string, string> = {};
  if (options.maxViews !== undefined)
    headers['x-zipline-max-views'] = String(options.maxViews);
  if (options.password !== undefined)
    headers['x-zipline-password'] = options.password;

  return (await ziplineApi(
    auth,
    '/api/user/urls',
    'POST',
    {
      destination,
      ...(options.vanity !== undefined && { vanity: options.vanity }),
    },
    headers
  )) as { id: string; url: string };
}
