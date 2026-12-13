/**
 * Serve the repo's skills/ folder over MCP: the Skills extension
 * (io.modelcontextprotocol/skills: skills/list, skills/get) plus each file as
 * a skill:// resource for clients that only read resources.
 * Spec: https://skills.extensions.modelcontextprotocol.io/specification/beta/skills
 */
import { createHash } from 'crypto';
import { readdir, readFile } from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';

export const SKILLS_EXTENSION = 'io.modelcontextprotocol/skills';

export const DEFAULT_SKILLS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  'skills'
);

interface SkillFile {
  uri: string;
  bytes: Buffer;
  mimeType: string;
}

export interface LoadedSkill {
  uri: string;
  frontmatter: { name: string; description: string; [key: string]: unknown };
  files: SkillFile[];
}

/**
 * shortcut: reads flat `key: value` frontmatter only (all our skills use
 * that); switch to a YAML parser if a skill needs lists or nested keys.
 */
export function parseFrontmatter(markdown: string): Record<string, string> {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(markdown);
  if (!match?.[1]) throw new Error('SKILL.md has no frontmatter');
  const fields: Record<string, string> = {};
  for (const line of match[1].split(/\r?\n/)) {
    const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (kv?.[1]) fields[kv[1]] = (kv[2] ?? '').replace(/^(['"])(.*)\1$/, '$2');
  }
  return fields;
}

const mimeFor = (file: string) =>
  file.endsWith('.md') ? 'text/markdown' : 'text/plain';

async function listFiles(dir: string, rel = ''): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await readdir(path.join(dir, rel), {
    withFileTypes: true,
  })) {
    const child = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...(await listFiles(dir, child)));
    else if (entry.isFile()) out.push(child);
  }
  return out.sort();
}

/** One skill per subfolder of root that holds a SKILL.md. */
export async function loadSkills(
  root = DEFAULT_SKILLS_ROOT
): Promise<LoadedSkill[]> {
  const skills: LoadedSkill[] = [];
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const dir = path.join(root, entry.name);
    const files = await listFiles(dir);
    if (!files.includes('SKILL.md')) continue;

    const loaded = await Promise.all(
      files.map(async (rel) => ({
        uri: `skill://${entry.name}/${rel}`,
        bytes: await readFile(path.join(dir, rel)),
        mimeType: mimeFor(rel),
      }))
    );
    const skillMd = loaded.find((f) => f.uri.endsWith('/SKILL.md'));
    const fields = parseFrontmatter(skillMd?.bytes.toString('utf8') ?? '');
    if (fields.name !== entry.name || !fields.description) {
      throw new Error(
        `skills/${entry.name}/SKILL.md needs name: ${entry.name} and a description`
      );
    }
    skills.push({
      uri: `skill://${entry.name}/SKILL.md`,
      frontmatter: {
        ...fields,
        name: fields.name,
        description: fields.description,
      },
      files: loaded,
    });
  }
  return skills;
}

/** The Skill entry of skills/list and skills/get: frontmatter plus digests. */
export function skillEntry(skill: LoadedSkill) {
  return {
    uri: skill.uri,
    frontmatter: skill.frontmatter,
    resources: skill.files.map((f) => ({
      uri: f.uri,
      digest: `sha256:${createHash('sha256').update(f.bytes).digest('hex')}`,
      size: f.bytes.length,
    })),
  };
}

const ListSkillsRequestSchema = z.object({
  method: z.literal('skills/list'),
  params: z.object({ cursor: z.string().optional() }).passthrough().optional(),
});

const GetSkillRequestSchema = z.object({
  method: z.literal('skills/get'),
  params: z.object({ uri: z.string() }).passthrough(),
});

export function attachSkills(mcp: McpServer, skills: LoadedSkill[]): void {
  if (skills.length === 0) return;

  for (const skill of skills) {
    for (const file of skill.files) {
      mcp.registerResource(
        file.uri.replace('skill://', ''),
        file.uri,
        {
          mimeType: file.mimeType,
          description: `Agent Skill file of ${skill.frontmatter.name}`,
        },
        () => ({
          contents: [
            {
              uri: file.uri,
              mimeType: file.mimeType,
              text: file.bytes.toString('utf8'),
            },
          ],
        })
      );
    }
  }

  mcp.server.registerCapabilities({
    extensions: { [SKILLS_EXTENSION]: {} },
  });
  mcp.server.setRequestHandler(ListSkillsRequestSchema, () => ({
    resultType: 'complete',
    skills: skills.map(skillEntry),
  }));
  mcp.server.setRequestHandler(GetSkillRequestSchema, (request) => {
    const skill = skills.find((s) => s.uri === request.params.uri);
    if (!skill) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Unknown skill: ${request.params.uri}`
      );
    }
    return {
      resultType: 'complete',
      skill: skillEntry(skill),
      ttlMs: 300_000,
      cacheScope: 'public',
    };
  });
}
