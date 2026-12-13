#!/usr/bin/env node

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import path from 'path';
import fs from 'fs/promises';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  uploadFile,
  downloadExternalUrl,
  UploadOptions,
  DownloadOptions,
} from './httpClient.js';
import {
  secureLog,
  maskSensitiveData,
  resolveAllowedReadPath,
  validateId,
} from './utils/security.js';
import {
  listUserFiles,
  getUserFile,
  updateUserFile,
  UpdateUserFileOptions,
  deleteUserFile,
} from './userFiles.js';
import {
  listFolders,
  createFolder,
  editFolder,
  getFolder,
  deleteFolder,
  EditFolderOptions,
  FullFolder,
} from './remoteFolders.js';
import {
  getUserSandbox,
  validateFilename,
  ensureUserSandbox,
  resolveInUserSandbox,
  resolveSandboxPath,
  logSandboxOperation,
  TMP_MAX_READ_SIZE,
  cleanupOldSandboxes,
  initializeCleanup,
  cleanupStaleLocks,
  isSandboxLocked,
  acquireSandboxLock,
  releaseSandboxLock,
  validateFileForSecrets,
  stageFile,
  clearStagedContent,
  MEMORY_STAGING_THRESHOLD,
  SecretDetectionError,
} from './sandboxUtils.js';
import { McpErrorCode, mapHttpStatusToMcpError } from './utils/errorMapper.js';
import { isMainModule } from './utils/isMain.js';
import { attachSkills, loadSkills } from './skills.js';
import {
  customFileName,
  getPublicBase,
  resolveFolderId,
  shortenUrl,
  toEndpointUrl,
  toPublicUrl,
} from './ziplineApi.js';
import {
  createUploadLink,
  closeUploadLink,
  sweepExpiredUploadLinks,
  uploadCommands,
  DEFAULT_LINK_MINUTES,
  MAX_LINK_MINUTES,
} from './uploadLinks.js';
import {
  fileListCache,
  folderListCache,
  folderInfoCache,
} from './utils/cache.js';
import * as mime from 'mime-types';
import { fileTypeFromBuffer, fileTypeFromFile } from 'file-type';

// Re-export sandbox functions for backward compatibility
export {
  getUserSandbox,
  validateFilename,
  ensureUserSandbox,
  resolveInUserSandbox,
  resolveSandboxPath,
  logSandboxOperation,
  TMP_MAX_READ_SIZE,
  cleanupOldSandboxes,
  initializeCleanup,
  cleanupStaleLocks,
  isSandboxLocked,
  acquireSandboxLock,
  releaseSandboxLock,
  validateFileForSecrets,
  clearStagedContent,
  SecretDetectionError,
};

const ZIPLINE_TOKEN = process.env.ZIPLINE_TOKEN;
const ZIPLINE_ENDPOINT =
  process.env.ZIPLINE_ENDPOINT || 'http://localhost:3000';

const ziplineAuth = () => ({
  endpoint: ZIPLINE_ENDPOINT,
  token: ZIPLINE_TOKEN ?? '',
});

/** Public link for a Zipline URL (relative or on the API endpoint). */
const publicUrl = async (url: string) =>
  toPublicUrl(url, ZIPLINE_ENDPOINT, await getPublicBase(ZIPLINE_ENDPOINT));

/**
 * Maximum allowed file size for upload (in bytes).
 * Configurable via ZIPLINE_MAX_FILE_SIZE environment variable.
 * Default: 100MB
 */
const parsedMaxSize = parseInt(process.env.ZIPLINE_MAX_FILE_SIZE || '', 10);
const MAX_FILE_SIZE_BYTES =
  Number.isFinite(parsedMaxSize) && parsedMaxSize > 0
    ? parsedMaxSize
    : 100 * 1024 * 1024;

/**
 * Ratio of size to threshold to trigger a warning (0.9 = 90%)
 */
const SIZE_WARNING_THRESHOLD_RATIO = 0.9;

if (!ZIPLINE_TOKEN) {
  throw new Error('Environment variable ZIPLINE_TOKEN is required.');
}

export const RELEASE_VERSION = '1.7.0';
const server = new McpServer(
  {
    name: 'zipline-upload-server',
    version: RELEASE_VERSION,
  },
  {
    instructions:
      'Zipline file host. Share a file that is on YOUR machine (not this server): call create_upload_link, run the returned curl command on your machine with all files in one command, and use the URLs curl prints; the link closes by itself. ' +
      'Small text or notes: upload_file_to_zipline with text + filename. Small binary without a shell: content (base64) + filename. ' +
      'Readable permanent URLs: name on upload_file_to_zipline or create_upload_link, rename later with update_user_file name, short redirect links with shorten_url (vanity). ' +
      'Folders can be given by name. Edit and delete only when the user asks for that change. ' +
      'Full guide: the Agent Skill skill://zipline-mcp/SKILL.md (skills/get, or resources/read).',
  }
);

// Helper function to validate URLs (HTTP/HTTPS only)
function isValidUrl(string: string): boolean {
  try {
    const url = new URL(string);
    return ['http:', 'https:'].includes(url.protocol);
  } catch {
    return false;
  }
}

// Helper function to format file size
function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024)
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

// Format validation and normalization
export const ALLOWED_FORMATS = [
  'random',
  'uuid',
  'date',
  'name',
  'gfycat',
  'random-words',
] as const;
export type FormatType = (typeof ALLOWED_FORMATS)[number];

export const DEFAULT_ALLOWED_EXTENSIONS = [
  '.txt',
  '.md',
  '.gpx',
  '.html',
  '.htm',
  '.json',
  '.xml',
  '.csv',
  '.js',
  '.ts',
  '.css',
  '.py',
  '.sh',
  '.yaml',
  '.yml',
  '.toml',
  '.pdf',
  '.zip',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.odt',
  '.ods',
  '.odp',
  '.odg',
  '.mp4',
  '.mkv',
  '.webm',
  '.avi',
  '.flv',
  '.mov',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.svg',
];

// Formats with no magic number. Accepted only when the bytes contain no NUL.
// Any other extension is rejected when file-type cannot name the content.
const TEXT_EXTENSIONS = new Set([
  '.txt',
  '.md',
  '.gpx',
  '.html',
  '.htm',
  '.json',
  '.xml',
  '.csv',
  '.js',
  '.ts',
  '.css',
  '.py',
  '.sh',
  '.yaml',
  '.yml',
  '.toml',
  '.svg',
]);

const EBML_MAGIC = Buffer.from([0x1a, 0x45, 0xdf, 0xa3]);

// file-type v21 names these containers differently from mime-types.
// The extension MIME must be one of the listed aliases. This does not
// accept a file whose type was not detected.
const CONTAINER_MIME_ALIASES: Record<string, readonly string[]> = {
  'application/x-cfb': [
    'application/msword',
    'application/vnd.ms-excel',
    'application/vnd.ms-powerpoint',
  ],
  'video/vnd.avi': ['video/x-msvideo'],
  'video/matroska': ['video/x-matroska'],
};

export const ALLOWED_EXTENSIONS = process.env.ALLOWED_EXTENSIONS
  ? process.env.ALLOWED_EXTENSIONS.split(',').map((ext) =>
      ext.trim().startsWith('.') ? ext.trim() : `.${ext.trim()}`
    )
  : DEFAULT_ALLOWED_EXTENSIONS;

function normalizeFormat(format: string): FormatType | null {
  const lower = format.toLowerCase();
  if (lower === 'gfycat') return 'random-words';
  if (ALLOWED_FORMATS.includes(lower as FormatType)) return lower as FormatType;
  return null;
}

// --- Tool Input Schemas ---

export const uploadFileInputSchema = {
  filePath: z
    .string()
    .optional()
    .describe(
      'Path to the file on the machine this MCP server runs on. For a file on another machine use create_upload_link, or content + filename.'
    ),
  content: z
    .string()
    .optional()
    .describe(
      'Optional: the file bytes as standard base64, for a file on a disk this server cannot see. Requires filename. Prefer create_upload_link for large files.'
    ),
  text: z
    .string()
    .optional()
    .describe(
      'Optional: plain text to upload as a file (notes, code, logs, markdown), no base64 needed. Requires filename, e.g. notes.md.'
    ),
  filename: z
    .string()
    .optional()
    .describe(
      'Required with content or text: the file name with extension, e.g. photo.png.'
    ),
  name: z
    .string()
    .optional()
    .describe(
      'Optional: custom permanent URL name instead of a random one, e.g. "team-logo" gives /u/team-logo.png. Letters, digits, ".", "-", "_". Fails if the name is taken.'
    ),
  format: z
    .enum(ALLOWED_FORMATS)
    .optional()
    .describe(
      'Optional: Filename format (default: random). "name" keeps the original file name.'
    ),
  deletesAt: z
    .string()
    .optional()
    .describe(
      'Optional: File expiration time (default: no expiration, e.g., "1d", "2h", "date=2025-12-31T23:59:59Z")'
    ),
  password: z
    .string()
    .optional()
    .describe(
      'Optional: Password protection for the uploaded file (default: no password)'
    ),
  maxViews: z
    .number()
    .int()
    .nonnegative()
    .optional()
    .describe(
      'Optional: Maximum number of views before file removal (default: unlimited, ≥ 0)'
    ),
  folder: z
    .string()
    .optional()
    .describe(
      'Optional: Target folder, by name or ID. A name that does not exist yet is created (default: no folder).'
    ),
  originalName: z
    .string()
    .optional()
    .describe(
      'Optional: Original filename to preserve during download (default: auto-generated)'
    ),
};

export const validateFileInputSchema = {
  filePath: z.string().describe('Absolute path to the file to validate.'),
};

export const tmpFileManagerInputSchema = {
  command: z
    .string()
    .describe(
      'Command to execute. Supported commands: PATH <filename>, LIST, CREATE <filename>, OPEN <filename>, READ <filename>, DELETE <filename>. Only bare filenames are allowed.'
    ),
  content: z
    .string()
    .optional()
    .describe('Optional: Content for the CREATE command (default: empty).'),
};

export const downloadExternalUrlInputSchema = {
  url: z.string().describe('The HTTP or HTTPS URL of the file to download.'),
  timeoutMs: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      'Optional: Timeout in milliseconds for the download operation (default: 30000).'
    ),
  maxFileSizeBytes: z
    .number()
    .int()
    .positive()
    .optional()
    .describe('Optional: Maximum allowed file size in bytes (default: 100MB).'),
};

export const listUserFilesInputSchema = {
  page: z
    .number()
    .int()
    .positive()
    .describe('The page number to retrieve (1-based).'),
  perpage: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      'Optional: The number of files to display per page (default: 15).'
    ),
  filter: z
    .enum(['dashboard', 'all', 'none'])
    .optional()
    .describe(
      'Optional: Filter files by type: dashboard (media/text), all, or none (default: all).'
    ),
  favorite: z
    .boolean()
    .optional()
    .describe(
      'Optional: If true, only return files marked as favorite (default: false, returns all files).'
    ),
  sortBy: z
    .enum([
      'id',
      'createdAt',
      'updatedAt',
      'deletesAt',
      'name',
      'originalName',
      'size',
      'type',
      'views',
      'favorite',
    ])
    .optional()
    .describe('Optional: The field to sort files by (default: createdAt).'),
  order: z
    .enum(['asc', 'desc'])
    .optional()
    .describe(
      'Optional: Sort order: ascending (asc) or descending (desc) (default: desc).'
    ),
  searchField: z
    .enum(['name', 'originalName', 'type', 'tags', 'id'])
    .optional()
    .describe('Optional: The field to search within (default: name).'),
  searchQuery: z
    .string()
    .optional()
    .describe(
      'Optional: Search string to query files (default: no search, returns all files on page).'
    ),
};

export const getUserFileInputSchema = {
  id: z
    .string()
    .describe(
      'Obtain the unique ID of the file from either the user or the list_user_files tool.'
    ),
};

export const updateUserFileInputSchema = {
  id: z
    .string()
    .describe(
      'The unique ID of the file to update. Only use the ID, the filename does not work.'
    ),
  favorite: z
    .boolean()
    .optional()
    .describe(
      'Optional: Mark or unmark the file as a favorite (default: no change).'
    ),
  maxViews: z
    .number()
    .int()
    .nonnegative()
    .optional()
    .describe(
      'Optional: Set the maximum number of views allowed for the file (>= 0, default: no change).'
    ),
  password: z
    .string()
    .nullable()
    .optional()
    .describe(
      'Optional: Set a password for the file or remove it by setting to null (default: no change).'
    ),
  originalName: z
    .string()
    .optional()
    .describe(
      'Optional: Update the original filename of the file (default: no change).'
    ),
  type: z
    .string()
    .optional()
    .describe(
      'Optional: Update the MIME type of the file (default: no change).'
    ),
  tags: z
    .array(z.string())
    .optional()
    .describe(
      'Optional: Set or update tags associated with the file (default: no change, replaces existing tags if provided).'
    ),
  name: z
    .string()
    .optional()
    .describe('Optional: Rename the file (default: no change).'),
  folderId: z
    .string()
    .nullable()
    .optional()
    .describe(
      'Optional: Move the file to a different folder by providing the folder ID, or set to null to move to root (default: no change).'
    ),
};

export const deleteUserFileInputSchema = {
  id: z
    .string()
    .describe(
      'The unique ID of the file to delete. Only use the ID, the filename does not work.'
    ),
};

export const remoteFolderManagerInputSchema = {
  command: z
    .string()
    .describe(
      'Command to execute. Supported: LIST, ADD <name>, EDIT <id>, INFO <id>, DELETE <id>'
    ),
  name: z
    .string()
    .optional()
    .describe(
      'Optional: Folder name (required for ADD command, optional for EDIT command) (default: empty).'
    ),
  isPublic: z
    .boolean()
    .optional()
    .describe(
      'Optional: Whether the folder is public (default: false, for ADD and EDIT commands).'
    ),
  files: z
    .array(z.string())
    .optional()
    .describe(
      'Optional: Array of file IDs to include in the folder (for ADD command, default: empty folder).'
    ),
  id: z
    .string()
    .optional()
    .describe(
      'Optional: Folder ID (required for EDIT command, not used for other commands). Retrieve the ID first (default: no file added).'
    ),
  allowUploads: z
    .boolean()
    .optional()
    .describe(
      'Optional: Whether to allow uploads to the folder (for EDIT command, default: no change).'
    ),
  fileId: z
    .string()
    .optional()
    .describe(
      'Optional: File ID to add to the folder (for EDIT command). Retrieve the file ID first (default: no file added).'
    ),
  page: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      'Optional: Page number for pagination (for LIST command, default: none; 1-based, must be ≥ 1).'
    ),
  noincl: z
    .boolean()
    .optional()
    .describe(
      'Optional: Whether to exclude files from the response (for LIST command, default: false).'
    ),
};

export const batchFileOperationInputSchema = {
  command: z.enum(['DELETE', 'MOVE']).describe('The operation to perform.'),
  ids: z
    .array(z.string())
    .min(1, 'At least one file ID is required')
    .max(100, 'Maximum of 100 file IDs allowed per batch operation')
    .describe('The unique IDs of the files to operate on.'),
  folder: z
    .string()
    .optional()
    .describe(
      'Optional: The target folder ID (required for MOVE operation, default: none).'
    ),
};

server.registerTool(
  'upload_file_to_zipline',
  {
    title: 'Upload File to Zipline',
    description:
      'Upload a file to Zipline server with advanced options and retrieve the download URL. ' +
      'Prerequisites: Depends on validate_file (recommended for pre-validation). Requires Zipline authentication. ' +
      'Size Limits: Maximum file size is ' +
      formatFileSize(MAX_FILE_SIZE_BYTES) +
      ' (configurable via ZIPLINE_MAX_FILE_SIZE). Files < ' +
      formatFileSize(MEMORY_STAGING_THRESHOLD) +
      ' use memory staging for optimal performance. ' +
      'Error Handling: Common failures: File validation errors, upload failures, authentication issues, file size exceeded.',
    inputSchema: uploadFileInputSchema,
  },
  async (args) => {
    const {
      content,
      text,
      filename,
      name,
      format = 'random',
      deletesAt,
      password,
      maxViews,
      folder,
      originalName,
    } = args;
    const filePath = args.filePath ?? filename ?? '';
    let tempDir: string | undefined;
    try {
      let realPath: string;
      if (content !== undefined || text !== undefined) {
        if (content !== undefined && text !== undefined)
          throw new Error('Pass either content or text, not both.');
        if (args.filePath)
          throw new Error('Pass either filePath or content/text, not both.');
        if (!filename || validateFilename(filename))
          throw new Error(
            'content needs filename: a plain file name with extension, e.g. photo.png'
          );
        let bytes: Buffer;
        if (content !== undefined) {
          const base64 = content.replace(/\s+/g, '');
          if (base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(base64))
            throw new Error(
              'content must be standard base64 (A-Z a-z 0-9 + /).'
            );
          bytes = Buffer.from(base64, 'base64');
        } else {
          bytes = Buffer.from(text ?? '', 'utf8');
        }
        // The server wrote this file itself, so it skips the allowed-roots check;
        // every content check below still runs on it.
        tempDir = await fs.mkdtemp(
          path.join(await ensureUserSandbox(), 'upload-')
        );
        realPath = path.join(tempDir, filename);
        await fs.writeFile(realPath, bytes);
      } else if (args.filePath) {
        realPath = await resolveAllowedReadPath(args.filePath);
      } else {
        throw new Error('Pass filePath, or content + filename.');
      }
      const normalizedFormat = normalizeFormat(format);
      if (!normalizedFormat) throw new Error(`Invalid format: ${format}`);

      const fileExt = path.extname(realPath).toLowerCase();
      if (!ALLOWED_EXTENSIONS.includes(fileExt)) {
        throw new Error(`File type ${fileExt} not supported.`);
      }

      // 1. Critical Security Check: Validate MIME type matches extension
      // We read only the header to prevent OOM on large files
      const { mimeMatch, detectedMimeType, extensionMimeType } =
        await validateFileContent(realPath, fileExt);
      if (!mimeMatch) {
        throw new Error(
          `Security Violation: File content (MIME: [${detectedMimeType}] len:${detectedMimeType.length}) does not match extension (${fileExt}) which expects ([${extensionMimeType}] len:${extensionMimeType.length}). Upload rejected.`
        );
      }

      // 2. Early Size Validation: Check file size before staging
      const stats = await fs.stat(realPath);
      if (stats.size > MAX_FILE_SIZE_BYTES) {
        const formattedActualSize = formatFileSize(stats.size);
        const formattedMaxSize = formatFileSize(MAX_FILE_SIZE_BYTES);
        throw new Error(
          `File too large: ${formattedActualSize} exceeds maximum allowed size of ${formattedMaxSize}. Reduce file size or configure ZIPLINE_MAX_FILE_SIZE (value in bytes, e.g. 209715200 for 200MB).`
        );
      }

      // Memory-First Staging via sandboxUtils
      // This validates secrets and loads content into memory if < 5MB
      const stagedFile = await stageFile(realPath);

      try {
        const fileSize =
          stagedFile.type === 'memory' ? stagedFile.content.length : stats.size;

        const opts: UploadOptions = {
          endpoint: ZIPLINE_ENDPOINT,
          token: ZIPLINE_TOKEN,
          filePath: realPath,
          format: normalizedFormat,
        };

        if (stagedFile.type === 'memory') {
          opts.fileContent = stagedFile.content;
        }

        if (password !== undefined) opts.password = password;
        if (maxViews !== undefined) opts.maxViews = maxViews;
        if (folder !== undefined)
          opts.folder = await resolveFolderId(ziplineAuth(), folder);
        if (deletesAt !== undefined) opts.deletesAt = deletesAt;
        if (originalName !== undefined) opts.originalName = originalName;
        if (name !== undefined) opts.customName = customFileName(name, fileExt);

        const url = await uploadFile(opts);
        if (!isValidUrl(url)) throw new Error(`Invalid URL returned: ${url}`);
        fileListCache.invalidate();
        const formattedSize = formatFileSize(fileSize);
        const fileName = path.basename(filePath);
        let message = `✅ FILE UPLOADED SUCCESSFULLY!\n\n📁 File: ${fileName}\n📊 Size: ${formattedSize}\n🏷️  Format: ${name !== undefined ? 'custom name' : format}\n🔗 DOWNLOAD URL: ${url}`;
        if (fileExt === '.md')
          message += `\n🔗 VIEW URL: ${url.replace('/u/', '/view/')}`;
        return { content: [{ type: 'text', text: message }] };
      } finally {
        clearStagedContent(stagedFile);
      }
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : 'Unknown error';
      secureLog(`Upload failed: ${errorMessage}`);

      let errorDetails = errorMessage;
      let errorCode = McpErrorCode.INTERNAL_ZIPLINE_ERROR;

      if (
        error &&
        typeof error === 'object' &&
        'code' in error &&
        error.code === 'ENOENT'
      ) {
        errorCode = McpErrorCode.RESOURCE_NOT_FOUND;
        errorDetails = `File not found: ${filePath}`;
      } else if (errorMessage.includes('Security Violation')) {
        errorCode = McpErrorCode.FORBIDDEN_OPERATION;
      } else if (errorMessage.includes('File too large')) {
        errorCode = McpErrorCode.PAYLOAD_TOO_LARGE;
      }

      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ UPLOAD FAILED!\n\nError Code: ${errorCode}\nError: ${errorDetails}\n\nPossible solutions:\n• Verify the file path is correct\n• Check if the file exists and is accessible\n• Ensure you have permission to read the file\n• Confirm that the file type is supported\n• File on another machine? This server only sees its own disk: use create_upload_link, or content + filename`
            ),
          },
        ],
        isError: true,
      };
    } finally {
      if (tempDir) await fs.rm(tempDir, { recursive: true, force: true });
    }
  }
);

/**
 * Validates file content by checking MIME type against extension.
 * Reads only the first 4100 bytes for efficiency.
 */
export async function validateFileContent(
  filePath: string,
  fileExt: string
): Promise<{
  detectedMimeType: string;
  mimeMatch: boolean;
  isSupported: boolean;
  extensionMimeType: string;
}> {
  // Read only start of file for magic number detection
  // 4100 bytes is sufficient for file-type to detect most formats
  const handle = await fs.open(filePath, 'r');
  const buffer = Buffer.alloc(4100);
  try {
    const { bytesRead } = await handle.read(buffer, 0, 4100, 0);
    // If file is smaller than buffer, slice it
    const params = bytesRead < 4100 ? buffer.subarray(0, bytesRead) : buffer;

    let detected: { mime: string } | undefined;
    try {
      detected = await fileTypeFromBuffer(params);
    } catch {
      detected = undefined;
    }

    // Matroska/WebM keep the EBML magic at byte 0, but the DocType string can
    // sit past this probe. Re-read from the file only for those extensions,
    // and only when the magic is present. A miss still fails closed.
    if (
      !detected &&
      (fileExt === '.mkv' || fileExt === '.webm') &&
      params.length >= EBML_MAGIC.length &&
      params.subarray(0, EBML_MAGIC.length).equals(EBML_MAGIC)
    ) {
      try {
        detected = await fileTypeFromFile(filePath);
      } catch {
        detected = undefined;
      }
    }

    const extensionMimeType = mime.lookup(fileExt) || 'unknown';
    let detectedMimeType: string;
    let mimeMatch: boolean;

    if (detected?.mime) {
      detectedMimeType = detected.mime;
      mimeMatch =
        detectedMimeType === extensionMimeType ||
        (CONTAINER_MIME_ALIASES[detectedMimeType]?.includes(
          extensionMimeType
        ) ??
          false);
      // text/plain is what magic detection returns for several code formats
      if (
        !mimeMatch &&
        detectedMimeType === 'text/plain' &&
        [
          '.ts',
          '.js',
          '.json',
          '.md',
          '.yml',
          '.yaml',
          '.csv',
          '.xml',
          '.svg',
        ].includes(fileExt)
      ) {
        mimeMatch = true;
      }
      if (
        !mimeMatch &&
        detectedMimeType === 'application/xml' &&
        fileExt === '.svg'
      ) {
        mimeMatch = true;
      }
    } else if (TEXT_EXTENSIONS.has(fileExt) && !params.includes(0)) {
      // No magic number. Treat as text only when the sample has no NUL.
      detectedMimeType =
        extensionMimeType === 'unknown' ? 'text/plain' : extensionMimeType;
      mimeMatch = true;
    } else {
      detectedMimeType = 'unknown';
      mimeMatch = false;
    }

    const isSupported = ALLOWED_EXTENSIONS.includes(fileExt);

    return { detectedMimeType, mimeMatch, isSupported, extensionMimeType };
  } finally {
    if (handle) await handle.close();
  }
}

// 2. validate_file
server.registerTool(
  'validate_file',
  {
    title: 'Validate File',
    description:
      'Validate if a file exists, detect its MIME type, and verify it is suitable for upload to Zipline. Performs content-based MIME detection, extension validation, and MIME/extension consistency checks.',
    inputSchema: validateFileInputSchema,
  },
  async ({ filePath }) => {
    try {
      const realPath = await resolveAllowedReadPath(filePath);
      const fileExt = path.extname(realPath).toLowerCase();

      // 1. Secret Validation (Full scan still required for security)
      let secretDetails = '';
      try {
        await validateFileForSecrets(realPath);
      } catch (error) {
        if (error instanceof SecretDetectionError) {
          secretDetails = `\n⚠️ Secret Type: ${error.secretType}\n⚠️ Pattern: ${error.pattern}`;
        } else throw error;
      }

      // 2. Efficient MIME Detection
      const { detectedMimeType, mimeMatch, isSupported } =
        await validateFileContent(realPath, fileExt);

      const stats = await fs.stat(realPath);
      const formattedSize = formatFileSize(stats.size);

      // 3. Staging Strategy and Size Analysis
      let stagingStrategy = '';
      let sizeWarning = '';
      let sizeLimitWarning = '';

      if (stats.size > MAX_FILE_SIZE_BYTES) {
        sizeLimitWarning = `\n⚠️ SIZE LIMIT EXCEEDED: ${formattedSize} exceeds maximum ${formatFileSize(MAX_FILE_SIZE_BYTES)}. This file would be rejected during upload.`;
      } else if (
        stats.size >= MEMORY_STAGING_THRESHOLD * SIZE_WARNING_THRESHOLD_RATIO &&
        stats.size < MEMORY_STAGING_THRESHOLD
      ) {
        sizeWarning = `\n⚠️ SIZE WARNING: File is close to ${formatFileSize(MEMORY_STAGING_THRESHOLD)} memory threshold. Will use memory staging but consider optimizing file size.`;
      }

      if (stats.size < MEMORY_STAGING_THRESHOLD) {
        stagingStrategy = '🧠 Memory staging (fast, no disk I/O)';
      } else {
        stagingStrategy =
          '💾 Disk fallback staging (for files ≥' +
          formatFileSize(MEMORY_STAGING_THRESHOLD) +
          ')';
      }

      return {
        content: [
          {
            type: 'text',
            text: `📋 FILE VALIDATION REPORT\n\n📁 File: ${path.basename(realPath)}\n📍 Path: ${realPath}\n📊 Size: ${formattedSize}\n🏷️ Extension: ${fileExt || 'none'}\n🎯 MIME: ${detectedMimeType}\n✅ MIME/Extension Match: ${mimeMatch ? 'Yes' : 'No'}\n✅ Supported: ${isSupported ? 'Yes' : 'No'}\n🚀 Staging Strategy: ${stagingStrategy}${sizeWarning}${sizeLimitWarning}${secretDetails}\n\nStatus: ${sizeLimitWarning ? '🔴 Too large for upload' : secretDetails ? '🔴 Contains secrets (not allowed for upload)' : !isSupported ? '🔴 File type not supported' : !mimeMatch ? '🔴 MIME type matches extension violation' : '🟢 Ready for upload'}\n\nSupported formats: ${ALLOWED_EXTENSIONS.join(', ')}`,
          },
        ],
      };
    } catch (error) {
      let errorMessage = error instanceof Error ? error.message : String(error);

      if (
        error &&
        typeof error === 'object' &&
        'code' in error &&
        error.code === 'ENOENT'
      ) {
        errorMessage = `File not found: ${filePath}`;
      }

      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ FILE VALIDATION FAILED!\n\nError: ${errorMessage}\n\nPlease check:\n• Verify the file path is correct\n• Check if the file exists and is accessible\n• Ensure you have permission to read the file`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 3. tmp_file_manager
server.registerTool(
  'tmp_file_manager',
  {
    title: 'Minimal Temporary File Manager',
    description:
      'Perform basic file management operations in a secure, per-user sandbox environment for temporary files.',
    inputSchema: tmpFileManagerInputSchema,
  },
  async (args) => {
    const userSandbox = await ensureUserSandbox();
    const { command, content } = args;
    const [cmd, ...argsArr] = command.trim().split(/\s+/);
    if (!cmd)
      return {
        content: [{ type: 'text', text: '❌ Command is required.' }],
        isError: true,
      };
    const upperCmd = cmd.toUpperCase();

    if (upperCmd === 'LIST') {
      try {
        const files = (await fs.readdir(userSandbox, { withFileTypes: true }))
          .filter((f) => f.isFile())
          .map((f) => f.name);
        return {
          content: [
            {
              type: 'text',
              text:
                files.length > 0
                  ? `Files in your sandbox:\n${files.map((f) => `${resolveSandboxPath(f)}`).join('\n')}`
                  : 'No files found in your sandbox.',
            },
          ],
        };
      } catch (e) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ LIST failed: ${(e as Error).message}`
              ),
            },
          ],
          isError: true,
        };
      }
    }

    const filename = argsArr[0];
    if (!filename)
      return {
        content: [
          {
            type: 'text',
            text: `❌ ${upperCmd} refused: Filename is required.`,
          },
        ],
        isError: true,
      };
    const err = validateFilename(filename);
    if (err)
      return {
        content: [{ type: 'text', text: `❌ ${upperCmd} refused: ${err}` }],
        isError: true,
      };
    let filePath: string;
    try {
      filePath = resolveSandboxPath(filename);
    } catch (e) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ ${upperCmd} refused: ${(e as Error).message}`
            ),
          },
        ],
        isError: true,
      };
    }

    if (upperCmd === 'CREATE') {
      try {
        await fs.writeFile(filePath, content ?? '', { encoding: 'utf8' });
        await validateFileForSecrets(filePath).catch(async (e) => {
          await fs.unlink(filePath);
          throw e;
        });
        const stat = await fs.stat(filePath);
        return {
          content: [
            {
              type: 'text',
              text: `✅ Created/Overwritten: ${filename}\nPath: ${filePath}\nSize: ${formatFileSize(stat.size)}`,
            },
          ],
        };
      } catch (e) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ CREATE failed: ${(e as Error).message}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'OPEN' || upperCmd === 'READ') {
      try {
        const stat = await fs.stat(filePath);
        if (stat.size > TMP_MAX_READ_SIZE)
          throw new Error(`File too large (${formatFileSize(stat.size)})`);
        const data = await fs.readFile(filePath, { encoding: 'utf8' });
        return {
          content: [
            {
              type: 'text',
              text: `✅ ${upperCmd}: ${filename}\nPath: ${filePath}\nSize: ${formatFileSize(stat.size)}\n\n${data}`,
            },
          ],
        };
      } catch (e) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ ${upperCmd} failed: ${(e as Error).message}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'PATH') {
      return {
        content: [
          {
            type: 'text',
            text: `✅ PATH: ${filename}\nAbsolute path: ${filePath}`,
          },
        ],
      };
    }
    if (upperCmd === 'DELETE') {
      try {
        await fs.unlink(filePath);
        return {
          content: [
            {
              type: 'text',
              text: `✅ DELETE: ${filename}\nPath: ${filePath}\nFile deleted successfully`,
            },
          ],
        };
      } catch (e) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ DELETE failed: ${filename}\nError: ${(e as Error).message}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    return {
      content: [
        {
          type: 'text',
          text: '❌ Invalid command.\n\nUsage:\n  LIST\n  CREATE <filename>\n  OPEN <filename>\n  READ <filename>\n  PATH <filename>\n  DELETE <filename>',
        },
      ],
      isError: true,
    };
  }
);

// 4. download_external_url
server.registerTool(
  'download_external_url',
  {
    title: 'Download External URL',
    description:
      "Download a file from an external HTTP(S) URL into the user's sandbox, validate content, and return the local path.",
    inputSchema: downloadExternalUrlInputSchema,
  },
  async (args) => {
    const { url, timeoutMs = 30000, maxFileSizeBytes } = args;
    let downloadedPath: string | null;

    try {
      if (!isValidUrl(url)) throw new Error('Invalid URL');
      const opts: DownloadOptions = { timeout: timeoutMs };
      if (maxFileSizeBytes !== undefined)
        opts.maxFileSizeBytes = maxFileSizeBytes;

      downloadedPath = await downloadExternalUrl(url, opts);

      if (!downloadedPath) {
        throw new Error('Download failed: no path returned');
      }

      const fileExt = path.extname(downloadedPath).toLowerCase();
      const { detectedMimeType, mimeMatch, isSupported } =
        await validateFileContent(downloadedPath, fileExt);

      if (!mimeMatch) {
        await fs.rm(downloadedPath, { force: true });
        throw new Error(
          `MIME type mismatch: content is ${detectedMimeType} but extension expects different type`
        );
      }

      if (!isSupported) {
        await fs.rm(downloadedPath, { force: true });
        throw new Error(`Unsupported file type: ${fileExt}`);
      }

      try {
        await validateFileForSecrets(downloadedPath);
      } catch (error) {
        await fs.rm(downloadedPath, { force: true });
        throw error;
      }

      return {
        content: [
          {
            type: 'text',
            text: `✅ DOWNLOAD COMPLETE\n\nLocal path: ${downloadedPath}\nMIME: ${detectedMimeType}`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ DOWNLOAD FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 5. list_user_files
server.registerTool(
  'list_user_files',
  {
    title: 'List User Files',
    description: 'Retrieve and search files stored on the Zipline server.',
    inputSchema: listUserFilesInputSchema,
  },
  async (args) => {
    try {
      const cacheKey = fileListCache.generateKey(args);

      const cachedResult = fileListCache.get(cacheKey);
      if (cachedResult) {
        const base = await getPublicBase(ZIPLINE_ENDPOINT);
        const list = cachedResult.page
          .map(
            (f, i) =>
              `${i + 1}. ${f.name}\n   🆔 ID: ${f.id}\n   🔗 URL: ${toPublicUrl(f.url, ZIPLINE_ENDPOINT, base)}`
          )
          .join('\n\n');
        return {
          content: [
            {
              type: 'text',
              text: `📁 USER FILES\n\n${list}\n\nTotal files: ${cachedResult.total}`,
            },
          ],
        };
      }

      const result = await listUserFiles({
        endpoint: ZIPLINE_ENDPOINT,
        token: ZIPLINE_TOKEN,
        ...args,
      });

      fileListCache.set(cacheKey, result);

      const base = await getPublicBase(ZIPLINE_ENDPOINT);
      const list = result.page
        .map(
          (f, i) =>
            `${i + 1}. ${f.name}\n   🆔 ID: ${f.id}\n   🔗 URL: ${toPublicUrl(f.url, ZIPLINE_ENDPOINT, base)}`
        )
        .join('\n\n');
      return {
        content: [
          {
            type: 'text',
            text: `📁 USER FILES\n\n${list}\n\nTotal files: ${result.total}`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ LIST USER FILES FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 6. get_user_file
server.registerTool(
  'get_user_file',
  {
    title: 'Get User File',
    description:
      'Retrieve detailed information about a specific file stored on the Zipline server.',
    inputSchema: getUserFileInputSchema,
  },
  async ({ id }) => {
    try {
      const file = await getUserFile({
        endpoint: ZIPLINE_ENDPOINT,
        token: ZIPLINE_TOKEN,
        id,
      });
      return {
        content: [
          {
            type: 'text',
            text: `📁 FILE INFORMATION\n\n📁 ${file.name}\n🆔 ID: ${file.id}\n🔗 URL: ${await publicUrl(file.url)}\n🏠 LAN URL (scripts, no Cloudflare check): ${toEndpointUrl(file.url, ZIPLINE_ENDPOINT, await getPublicBase(ZIPLINE_ENDPOINT))}`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ GET USER FILE FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 7. update_user_file
server.registerTool(
  'update_user_file',
  {
    title: 'Update User File',
    description:
      'Modify properties of a specific file stored on the Zipline server.',
    inputSchema: updateUserFileInputSchema,
  },
  async (args) => {
    try {
      const opts: UpdateUserFileOptions = {
        endpoint: ZIPLINE_ENDPOINT,
        token: ZIPLINE_TOKEN,
        id: args.id,
      };
      if (args.favorite !== undefined) opts.favorite = args.favorite;
      if (args.maxViews !== undefined) opts.maxViews = args.maxViews;
      if (args.password !== undefined) opts.password = args.password;
      if (args.originalName !== undefined)
        opts.originalName = args.originalName;
      if (args.type !== undefined) opts.type = args.type;
      if (args.tags !== undefined) opts.tags = args.tags;
      if (args.name !== undefined) opts.name = args.name;
      if (args.folderId !== undefined) opts.folderId = args.folderId;

      const file = await updateUserFile(opts);
      fileListCache.invalidate();
      return {
        content: [
          {
            type: 'text',
            text: `✅ FILE UPDATED SUCCESSFULLY!\n\n📁 ${file.name}\n🆔 ID: ${file.id}`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ UPDATE USER FILE FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 8. delete_user_file
server.registerTool(
  'delete_user_file',
  {
    title: 'Delete User File',
    description: 'Remove a specific file from the Zipline server.',
    inputSchema: deleteUserFileInputSchema,
  },
  async ({ id }) => {
    try {
      const file = await deleteUserFile({
        endpoint: ZIPLINE_ENDPOINT,
        token: ZIPLINE_TOKEN,
        id,
      });
      fileListCache.invalidate();
      return {
        content: [
          {
            type: 'text',
            text: `✅ FILE DELETED SUCCESSFULLY!\n\n📁 ${file.name}\n🆔 ID: ${file.id}`,
          },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              `❌ DELETE USER FILE FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
            ),
          },
        ],
        isError: true,
      };
    }
  }
);

// 9. remote_folder_manager
// Helper function to format folder list response
function formatFolderListResponse(folders: FullFolder[]): {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
} {
  if (folders.length === 0) {
    return {
      content: [
        {
          type: 'text' as const,
          text: '📂 REMOTE FOLDERS\n\nNo folders found.',
        },
      ],
    };
  }

  return {
    content: [
      {
        type: 'text' as const,
        text: `📂 REMOTE FOLDERS\n\n${folders
          .map((f, i) => {
            let folderInfo = `${i + 1}. 📁 ${f.name}\n   🆔 ID: ${f.id}`;
            if (f.files && f.files.length > 0) {
              folderInfo += `\n   📄 Files: ${f.files.length}`;
            }
            return folderInfo;
          })
          .join('\n\n')}`,
      },
    ],
  };
}

server.registerTool(
  'remote_folder_manager',
  {
    title: 'Remote Folder Manager',
    description:
      'Manage folders on the Zipline server (supports listing, creating, editing, getting info, and deleting).',
    inputSchema: remoteFolderManagerInputSchema,
  },
  async (args) => {
    const {
      command,
      name,
      isPublic,
      files = [],
      id,
      allowUploads,
      fileId,
      page,
      noincl,
    } = args;
    const upperCmd = command.trim().split(/\s+/)[0]?.toUpperCase() || '';
    if (upperCmd === 'LIST') {
      try {
        const cacheKey = folderListCache.generateKey({ page, noincl });
        const cachedFolders = folderListCache.get(cacheKey);
        if (cachedFolders) {
          return formatFolderListResponse(cachedFolders);
        }
        const listOptions: {
          endpoint: string;
          token: string;
          page?: number;
          noincl?: boolean;
        } = {
          endpoint: ZIPLINE_ENDPOINT,
          token: ZIPLINE_TOKEN,
        };
        if (page !== undefined) listOptions.page = page;
        if (noincl !== undefined) listOptions.noincl = noincl;
        const folders = await listFolders(listOptions);
        folderListCache.set(cacheKey, folders);

        return formatFolderListResponse(folders);
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ LIST FOLDERS FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'ADD') {
      try {
        const folder = await createFolder({
          endpoint: ZIPLINE_ENDPOINT,
          token: ZIPLINE_TOKEN,
          name: name || 'New Folder',
          isPublic: isPublic ?? false,
          files,
        });
        folderListCache.invalidate();
        folderInfoCache.invalidate();
        return {
          content: [
            {
              type: 'text',
              text: `✅ FOLDER CREATED SUCCESSFULLY!\n\n📁 ${folder.name}\n   🆔 ID: ${folder.id}`,
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ CREATE FOLDER FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'EDIT' && id && id.trim()) {
      try {
        const opts: EditFolderOptions = {
          endpoint: ZIPLINE_ENDPOINT,
          token: ZIPLINE_TOKEN,
          id,
        };
        if (name !== undefined) opts.name = name;
        if (isPublic !== undefined) opts.isPublic = isPublic;
        if (allowUploads !== undefined) opts.allowUploads = allowUploads;
        if (fileId !== undefined) opts.fileId = fileId;
        const folder = await editFolder(opts);
        folderListCache.invalidate();
        folderInfoCache.invalidate();
        return {
          content: [
            {
              type: 'text',
              text: `✅ FOLDER UPDATED SUCCESSFULLY!\n\n📁 ${folder.name}\n   🆔 ID: ${folder.id}`,
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ EDIT FOLDER FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'INFO' && id && id.trim()) {
      try {
        const cacheKey = folderInfoCache.generateKey({ id });
        const cachedFolder = folderInfoCache.get(cacheKey);
        if (cachedFolder) {
          const fileCount = cachedFolder.files?.length ?? 0;
          const visibility = cachedFolder.public ? '🌐 Public' : '🔒 Private';
          return {
            content: [
              {
                type: 'text',
                text: `📁 FOLDER INFORMATION\n\n📁 ${cachedFolder.name}\n   🆔 ID: ${cachedFolder.id}\n   ${visibility}\n   📂 Files: ${fileCount}\n   📅 Created: ${cachedFolder.createdAt}\n   🔄 Updated: ${cachedFolder.updatedAt}`,
              },
            ],
          };
        }
        const folder = await getFolder(id);
        folderInfoCache.set(cacheKey, folder);
        const fileCount = folder.files?.length ?? 0;
        const visibility = folder.public ? '🌐 Public' : '🔒 Private';
        return {
          content: [
            {
              type: 'text',
              text: `📁 FOLDER INFORMATION\n\n📁 ${folder.name}\n   🆔 ID: ${folder.id}\n   ${visibility}\n   📂 Files: ${fileCount}\n   📅 Created: ${folder.createdAt}\n   🔄 Updated: ${folder.updatedAt}`,
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ GET FOLDER FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    if (upperCmd === 'DELETE' && id && id.trim()) {
      try {
        const folder = await deleteFolder(id);
        folderListCache.invalidate();
        folderInfoCache.invalidate();
        return {
          content: [
            {
              type: 'text',
              text: `✅ FOLDER DELETED SUCCESSFULLY!\n\n📁 ${folder.name}\n   🆔 ID: ${folder.id}`,
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ DELETE FOLDER FAILED\n\nError: ${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }
    return {
      content: [{ type: 'text', text: '❌ Invalid command.' }],
      isError: true,
    };
  }
);

// 10. batch_file_operation
server.registerTool(
  'batch_file_operation',
  {
    title: 'Batch File Operation',
    description:
      'Perform bulk operations (delete, move) on multiple files stored on the Zipline server.',
    inputSchema: batchFileOperationInputSchema,
  },
  async ({ command, ids, folder }) => {
    if (!ids || ids.length === 0) {
      return {
        content: [
          {
            type: 'text',
            text: maskSensitiveData(
              '❌ BATCH OPERATION FAILED\n\nNo file IDs provided. Please provide at least one file ID to operate on.'
            ),
          },
        ],
        isError: true,
      };
    }

    if (command === 'MOVE') {
      if (!folder) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                '❌ BATCH OPERATION FAILED\n\nFolder ID required for MOVE'
              ),
            },
          ],
          isError: true,
        };
      }
      try {
        validateId(folder, 'folder');
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: maskSensitiveData(
                `❌ BATCH OPERATION FAILED\n\n${error instanceof Error ? error.message : String(error)}`
              ),
            },
          ],
          isError: true,
        };
      }
    }

    const results = { success: [] as string[], failed: [] as string[] };
    for (const id of ids) {
      try {
        validateId(id, 'id');
        if (command === 'DELETE') {
          await deleteUserFile({
            endpoint: ZIPLINE_ENDPOINT,
            token: ZIPLINE_TOKEN,
            id,
          });
        } else {
          await editFolder({
            endpoint: ZIPLINE_ENDPOINT,
            token: ZIPLINE_TOKEN,
            id: folder!,
            fileId: id,
          });
        }
        results.success.push(id);
      } catch (error) {
        results.failed.push(id);
        if (results.failed.length === 1) {
          secureLog('Batch operation error:', error);
        }
      }
    }

    if (results.success.length > 0) {
      fileListCache.invalidate();
    }

    const failedDetails =
      results.failed.length > 0
        ? `\n\n❌ Failed IDs: ${results.failed.join(', ')}`
        : '';

    // Mark as error if all operations failed (no successes)
    const isCompleteFailure =
      results.success.length === 0 && results.failed.length > 0;

    return {
      content: [
        {
          type: 'text',
          text: maskSensitiveData(
            `📋 BATCH OPERATION SUMMARY: ${command}\n\n✅ Successful: ${results.success.length}\n❌ Failed: ${results.failed.length}${failedDetails}`
          ),
        },
      ],
      ...(isCompleteFailure && { isError: true }),
    };
  }
);

// Usage statistics API response types
interface ApiUserStatsResponse {
  filesUploaded: number;
  favoriteFiles: number;
  views: number;
  avgViews: number;
  storageUsed: number;
  avgStorageUsed: number;
  urlsCreated: number;
  urlViews: number;
  sortTypeCount: { [type: string]: number };
}

interface UserQuota {
  filesQuota: 'BY_BYTES' | 'BY_FILES';
  maxBytes: string | null;
  maxFiles: number | null;
  maxUrls: number | null;
}

interface ApiUserResponse {
  user: {
    quota: UserQuota | null;
  };
}

// 11. get_usage_stats
server.registerTool(
  'get_usage_stats',
  {
    title: 'Get Usage Statistics',
    description:
      'Retrieve storage usage, file counts, and quota information from Zipline.',
    inputSchema: {},
  },
  async () => {
    try {
      const headers = { authorization: ZIPLINE_TOKEN };
      const signal = AbortSignal.timeout(5000);

      const [statsRes, userRes] = await Promise.all([
        fetch(`${ZIPLINE_ENDPOINT}/api/user/stats`, { headers, signal }),
        fetch(`${ZIPLINE_ENDPOINT}/api/user`, { headers, signal }),
      ]);

      if (!statsRes.ok) {
        if (statsRes.status === 404) {
          return {
            content: [
              {
                type: 'text',
                text: maskSensitiveData(
                  `❌ USAGE STATISTICS UNAVAILABLE\n\nError: FEATURE_NOT_AVAILABLE\nEndpoint: ${ZIPLINE_ENDPOINT}\nResolution: Usage statistics require a newer version of Zipline. Update your Zipline instance to access this feature.`
                ),
              },
            ],
            isError: true,
          };
        }
        const ziplineError = mapHttpStatusToMcpError(statsRes.status);
        const maskedResolution = maskSensitiveData(
          ziplineError.resolutionGuidance ?? ''
        );
        return {
          content: [
            {
              type: 'text',
              text: `❌ USAGE STATISTICS FAILED\n\nError: ${ziplineError.mcpCode}\nEndpoint: ${ZIPLINE_ENDPOINT}\nHTTP Status: ${statsRes.status}\nResolution: ${maskedResolution}`,
            },
          ],
          isError: true,
        };
      }

      const stats = (await statsRes.json()) as ApiUserStatsResponse;
      const userData = userRes.ok
        ? ((await userRes.json()) as ApiUserResponse)
        : null;
      const quota = userData?.user?.quota;

      let storageSection = `  Used: ${formatFileSize(stats.storageUsed)} (${stats.storageUsed.toLocaleString()} bytes)`;
      let filesSection = `  Files: ${stats.filesUploaded.toLocaleString()}`;

      if (quota) {
        if (quota.maxBytes) {
          const maxBytes = parseInt(quota.maxBytes, 10);
          if (!isNaN(maxBytes) && maxBytes > 0) {
            storageSection += `\n  Quota: ${formatFileSize(maxBytes)} (${quota.filesQuota})`;
          }
        }
        if (quota.maxFiles) {
          filesSection = `  Files: ${stats.filesUploaded.toLocaleString()} / ${quota.maxFiles.toLocaleString()}`;
        }
      }

      let fileTypesSection = '';
      if (stats.sortTypeCount && Object.keys(stats.sortTypeCount).length > 0) {
        fileTypesSection =
          '\n\nFile Types:\n' +
          Object.entries(stats.sortTypeCount)
            .map(([type, count]) => `  ${type}: ${count} files`)
            .join('\n');
      }

      return {
        content: [
          {
            type: 'text',
            text: `📊 USAGE STATISTICS

Storage:
${storageSection}

Activity:
${filesSection}
  Favorite Files: ${stats.favoriteFiles.toLocaleString()}
  URLs Created: ${stats.urlsCreated.toLocaleString()}
  Total Views: ${stats.views.toLocaleString()} (avg ${Math.round(stats.avgViews)}/file)
  URL Views: ${stats.urlViews.toLocaleString()}
${fileTypesSection}`,
          },
        ],
      };
    } catch (e) {
      const errorMessage = e instanceof Error ? e.message : String(e);
      const maskedError = maskSensitiveData(errorMessage);
      return {
        content: [
          {
            type: 'text',
            text: `❌ USAGE STATISTICS FAILED\n\nError: HOST_UNAVAILABLE\nEndpoint: ${ZIPLINE_ENDPOINT}\nDetails: ${maskedError}\nResolution: Check network connectivity and verify ZIPLINE_ENDPOINT is correct.`,
          },
        ],
        isError: true,
      };
    }
  }
);

// 12. check_health
server.registerTool(
  'check_health',
  {
    title: 'Check Health',
    description: 'Verify the availability and health of the Zipline server.',
    inputSchema: {},
  },
  async () => {
    const start = Date.now();
    try {
      // Zipline v4+ exposes /api/healthcheck; fall back to the legacy v3
      // /api/health endpoint when the new one is not found (404).
      const signal = AbortSignal.timeout(5000); // 5s budget for the whole check
      let res = await fetch(`${ZIPLINE_ENDPOINT}/api/healthcheck`, {
        signal,
      });

      if (res.status === 404) {
        res = await fetch(`${ZIPLINE_ENDPOINT}/api/health`, {
          signal,
        });

        if (res.status === 404) {
          // Reachable, but neither Zipline health route exists
          return {
            content: [
              {
                type: 'text',
                text: `❌ HEALTH CHECK FAILED\n\nStatus: unhealthy\nError: HOST_UNAVAILABLE\nEndpoint: ${ZIPLINE_ENDPOINT}\nDetails: Neither /api/healthcheck (Zipline v4) nor /api/health (Zipline v3) was found.\nLatency: ${Date.now() - start}ms\nResolution: Endpoint is reachable but does not look like a Zipline instance. Verify ZIPLINE_ENDPOINT.`,
              },
            ],
            isError: true,
          };
        }
      }

      const latency = Date.now() - start;

      if (res.ok) {
        return {
          content: [
            {
              type: 'text',
              text: `✅ HEALTH CHECK PASSED\n\nStatus: healthy\nEndpoint: ${ZIPLINE_ENDPOINT}\nLatency: ${latency}ms`,
            },
          ],
        };
      }

      // HTTP error - check for auth issues first
      if (res.status === 401 || res.status === 403) {
        const ziplineError = mapHttpStatusToMcpError(res.status);
        const maskedResolution = maskSensitiveData(
          ziplineError.resolutionGuidance ?? ''
        );
        return {
          content: [
            {
              type: 'text',
              text: `❌ HEALTH CHECK FAILED\n\nStatus: unhealthy\nError: AUTHENTICATION_ERROR\nEndpoint: ${ZIPLINE_ENDPOINT}\nHTTP Status: ${res.status}\nLatency: ${latency}ms\nResolution: ${maskedResolution}`,
            },
          ],
          isError: true,
        };
      }

      // Other HTTP errors (500, 502, 503, etc.)
      const ziplineError = mapHttpStatusToMcpError(res.status);
      const maskedResolution = maskSensitiveData(
        ziplineError.resolutionGuidance ?? ''
      );
      return {
        content: [
          {
            type: 'text',
            text: `❌ HEALTH CHECK FAILED\n\nStatus: unhealthy\nError: HOST_UNAVAILABLE\nEndpoint: ${ZIPLINE_ENDPOINT}\nHTTP Status: ${res.status}\nLatency: ${latency}ms\nResolution: ${maskedResolution}`,
          },
        ],
        isError: true,
      };
    } catch (e) {
      const latency = Date.now() - start;
      // Network error (ECONNREFUSED, ETIMEDOUT, etc.)
      const errorMessage = e instanceof Error ? e.message : String(e);
      const maskedError = maskSensitiveData(errorMessage);
      return {
        content: [
          {
            type: 'text',
            text: `❌ HEALTH CHECK FAILED\n\nStatus: unhealthy\nError: HOST_UNAVAILABLE\nEndpoint: ${ZIPLINE_ENDPOINT}\nLatency: ${latency}ms\nDetails: ${maskedError}\nResolution: Check network connectivity and verify ZIPLINE_ENDPOINT is correct.`,
          },
        ],
        isError: true,
      };
    }
  }
);

// --- Upload links ---

/**
 * When upload commands point at ZIPLINE_UPLOAD_ENDPOINT (say a faster LAN
 * address), name the API endpoint as the fallback for callers that cannot
 * reach it.
 */
const fallbackNote = (uploadUrl: string) => {
  const fallback = `${ZIPLINE_ENDPOINT.replace(/\/+$/, '')}/api/upload`;
  return uploadUrl === fallback
    ? ''
    : `\n\nIf ${uploadUrl} does not answer from your machine, run the same command with ${fallback} instead.`;
};

const linkError = (action: string, error: unknown) => ({
  content: [
    {
      type: 'text' as const,
      text: maskSensitiveData(
        `❌ ${action} FAILED!\n\nError: ${error instanceof Error ? error.message : 'Unknown error'}`
      ),
    },
  ],
  isError: true,
});

server.registerTool(
  'create_upload_link',
  {
    title: 'Create Upload Link',
    description:
      'Upload files that sit on another machine (your PC, another host) straight to Zipline: no API token, no base64, any type, any size Zipline accepts. ' +
      'Returns a curl command for a temporary upload folder. Run it on the machine that has the files, with the real paths, all files in ONE command (one -F "file=@..." each). ' +
      "curl's JSON reply holds each file's public URL. " +
      'The link closes by itself about 30 s after the files arrive and moves them to their folder; close_upload_link closes it at once. ' +
      'For a custom permanent URL pass name (one file per link), or format "name" to keep the original file names.',
    inputSchema: {
      minutes: z
        .number()
        .int()
        .min(1)
        .max(MAX_LINK_MINUTES)
        .optional()
        .describe(
          `Optional: minutes the link accepts uploads at most (default ${DEFAULT_LINK_MINUTES}, max ${MAX_LINK_MINUTES}).`
        ),
      folder: z
        .string()
        .optional()
        .describe(
          'Optional: folder for the files, by name or ID; a new name is created (default: no folder).'
        ),
      name: z
        .string()
        .optional()
        .describe(
          'Optional: custom permanent URL name for the ONE file of this link, without extension, e.g. "team-logo" gives /u/team-logo.png. Fails if taken.'
        ),
      format: z
        .enum(ALLOWED_FORMATS)
        .optional()
        .describe(
          'Optional: file name format (default: server setting). "name" keeps the original file names.'
        ),
      deletesAt: z
        .string()
        .optional()
        .describe(
          'Optional: File expiration, e.g. "1d", "2h", "date=2030-12-31T23:59:59Z" (default: never).'
        ),
      autoClose: z
        .boolean()
        .optional()
        .describe(
          'Optional: close about 30 s after the files arrive (default true). Set false to upload in several separate commands; then call close_upload_link.'
        ),
    },
  },
  async ({ minutes, folder, name, format, deletesAt, autoClose }) => {
    try {
      const link = await createUploadLink(ziplineAuth(), {
        ...(minutes !== undefined && { minutes }),
        ...(folder !== undefined && {
          targetFolder: await resolveFolderId(ziplineAuth(), folder),
        }),
        ...(name !== undefined && { name }),
        ...(format !== undefined && {
          format: normalizeFormat(format) as string,
        }),
        ...(deletesAt !== undefined && { deletesAt }),
        ...(autoClose !== undefined && { autoClose }),
        ...(process.env.ZIPLINE_UPLOAD_ENDPOINT && {
          publicEndpoint: process.env.ZIPLINE_UPLOAD_ENDPOINT,
        }),
      });
      const commands = uploadCommands(link);
      const closing =
        autoClose === false
          ? `When done, call close_upload_link with folderId ${link.folderId}.`
          : `It closes by itself about 30 s after the files arrive (or call close_upload_link with folderId ${link.folderId}).`;
      return {
        content: [
          {
            type: 'text' as const,
            text:
              `✅ UPLOAD LINK OPEN until ${link.expiresAt.toISOString()}\n\n` +
              `🆔 folderId: ${link.folderId}\n\n` +
              `Linux/macOS:\n${commands.posix}\n\n` +
              `Windows (PowerShell or cmd):\n${commands.windows}\n\n` +
              'Replace the path with the real file; put every file in this one command (one -F "file=@..." each). ' +
              `curl prints the links. ${closing}` +
              fallbackNote(link.uploadUrl),
          },
        ],
      };
    } catch (error) {
      return linkError('CREATE UPLOAD LINK', error);
    }
  }
);

server.registerTool(
  'close_upload_link',
  {
    title: 'Close Upload Link',
    description:
      'Close an upload link from create_upload_link now: stop uploads, move the received files to their folder (or no folder) and delete the temporary folder. Lists the files that arrived. Links also close by themselves.',
    inputSchema: {
      folderId: z
        .string()
        .describe('The folderId returned by create_upload_link.'),
    },
  },
  async ({ folderId }) => {
    try {
      const closed = await closeUploadLink(ziplineAuth(), folderId);
      fileListCache.invalidate();
      const list = (
        await Promise.all(
          closed.files.map(
            async (f, i) =>
              `${i + 1}. ${f.name}\n   🆔 ID: ${f.id}${f.url ? `\n   🔗 URL: ${await publicUrl(f.url)}` : ''}`
          )
        )
      ).join('\n');
      return {
        content: [
          {
            type: 'text' as const,
            text:
              `✅ UPLOAD LINK CLOSED\n\n` +
              `Files received: ${closed.files.length}${closed.files.length ? `, moved to ${closed.movedTo ? `folder ${closed.movedTo}` : 'no folder'}` : ''}\n` +
              (list ? `\n${list}` : ''),
          },
        ],
      };
    } catch (error) {
      return linkError('CLOSE UPLOAD LINK', error);
    }
  }
);

// --- Short links ---

server.registerTool(
  'shorten_url',
  {
    title: 'Shorten URL',
    description:
      'Create a short link on the Zipline server that redirects to any URL, e.g. a Zipline file or an outside page. With vanity it becomes a readable permanent link such as <domain>/go/team-docs. Fails if the vanity is taken.',
    inputSchema: {
      destination: z
        .string()
        .describe('The full http(s) URL the short link redirects to.'),
      vanity: z
        .string()
        .optional()
        .describe(
          'Optional: readable link name (letters, digits, ".", "-", "_"); default: random code.'
        ),
      maxViews: z
        .number()
        .int()
        .positive()
        .optional()
        .describe('Optional: disable the link after this many views.'),
      password: z
        .string()
        .optional()
        .describe('Optional: password needed to follow the link.'),
    },
  },
  async ({ destination, vanity, maxViews, password }) => {
    try {
      const short = await shortenUrl(ziplineAuth(), destination, {
        ...(vanity !== undefined && { vanity }),
        ...(maxViews !== undefined && { maxViews }),
        ...(password !== undefined && { password }),
      });
      return {
        content: [
          {
            type: 'text' as const,
            text: `✅ SHORT LINK CREATED\n\n🔗 ${short.url}\n➡️  ${destination}\n🆔 ID: ${short.id}`,
          },
        ],
      };
    } catch (error) {
      return linkError('SHORTEN URL', error);
    }
  }
);

// --- Prompt: the upload recipe as a slash command ---

server.registerPrompt(
  'upload_files',
  {
    title: 'Upload files to Zipline',
    description:
      'Upload files from this machine to Zipline and return their links.',
    argsSchema: {
      files: z
        .string()
        .describe('File paths on this machine, comma or newline separated.'),
      folder: z.string().optional().describe('Optional: folder name.'),
      name: z
        .string()
        .optional()
        .describe('Optional: custom URL name (single file only).'),
    },
  },
  ({ files, folder, name }) => ({
    messages: [
      {
        role: 'user' as const,
        content: {
          type: 'text' as const,
          text:
            `Upload these files to Zipline: ${files}\n\n` +
            `1. Call the Zipline tool create_upload_link` +
            (folder ? ` with folder "${folder}"` : '') +
            (name ? ` and name "${name}"` : '') +
            '.\n' +
            '2. Run the returned command for this OS here, with one -F "file=@<path>" per file, all files in that one command.\n' +
            "3. Reply with each file's public URL from curl's JSON reply. The link closes by itself.",
        },
      },
    ],
  })
);

// --- Main ---

async function main() {
  // Run startup cleanup to remove orphaned resources from previous sessions
  // Wrapped in try/catch to prevent cleanup failure from crashing the server
  try {
    await initializeCleanup();
  } catch (error) {
    console.error(
      '⚠️ Startup cleanup failed (server will continue):',
      error instanceof Error ? error.message : 'Unknown error'
    );
  }

  // Links whose timer died with another or an earlier process close here:
  // once at start, then every 5 minutes while this server runs.
  const sweep = () =>
    sweepExpiredUploadLinks(ziplineAuth()).catch((error) =>
      console.error(
        '⚠️ Upload link sweep failed (server will continue):',
        error instanceof Error ? error.message : 'Unknown error'
      )
    );
  void sweep();
  setInterval(() => void sweep(), 5 * 60_000).unref();

  // Skills must be attached before connect: capabilities are fixed then.
  try {
    attachSkills(server, await loadSkills());
  } catch (error) {
    console.error(
      '⚠️ Skills not served (server will continue):',
      error instanceof Error ? error.message : 'Unknown error'
    );
  }

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

export { server };

// Safer check for direct execution in ESM (resolves symlinks so npm/npx bin wrappers work)
if (isMainModule(process.argv[1], import.meta.url)) {
  main().catch((error) => {
    console.error('❌ Failed to start MCP server:', error);
    process.exit(1);
  });
}
