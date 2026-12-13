import { describe, it, expect } from 'vitest';
import { createHash } from 'crypto';
import { readFile } from 'fs/promises';
import path from 'path';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  attachSkills,
  DEFAULT_SKILLS_ROOT,
  loadSkills,
  parseFrontmatter,
  SKILLS_EXTENSION,
} from './skills.js';

const SkillEntry = z.object({
  uri: z.string(),
  frontmatter: z
    .object({ name: z.string(), description: z.string() })
    .passthrough(),
  resources: z.array(
    z.object({ uri: z.string(), digest: z.string(), size: z.number() })
  ),
});

async function connect() {
  const server = new McpServer({ name: 't', version: '1' });
  attachSkills(server, await loadSkills());
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1' });
  await client.connect(clientSide);
  return client;
}

describe('served skills', () => {
  it('ships the zipline-mcp skill with name and description', async () => {
    const [skill] = await loadSkills();
    expect(skill?.uri).toBe('skill://zipline-mcp/SKILL.md');
    expect(skill?.frontmatter.name).toBe('zipline-mcp');
    expect(skill?.frontmatter.description.length).toBeGreaterThan(40);
  });

  it('parses flat frontmatter and rejects a file without it', () => {
    expect(
      parseFrontmatter('---\nname: a\ndescription: "b c"\n---\n# x')
    ).toEqual({
      name: 'a',
      description: 'b c',
    });
    expect(() => parseFrontmatter('# no frontmatter')).toThrow('frontmatter');
  });

  it('declares the extension and answers skills/list, skills/get and resources/read', async () => {
    const client = await connect();
    expect(
      client.getServerCapabilities()?.extensions?.[SKILLS_EXTENSION]
    ).toEqual({});

    const list = await client.request(
      { method: 'skills/list', params: {} },
      z.object({
        resultType: z.literal('complete'),
        skills: z.array(SkillEntry),
      })
    );
    const entry = list.skills[0];
    const bytes = await readFile(
      path.join(DEFAULT_SKILLS_ROOT, 'zipline-mcp', 'SKILL.md')
    );
    expect(entry?.resources).toEqual([
      {
        uri: 'skill://zipline-mcp/SKILL.md',
        digest: `sha256:${createHash('sha256').update(bytes).digest('hex')}`,
        size: bytes.length,
      },
    ]);

    const got = await client.request(
      { method: 'skills/get', params: { uri: 'skill://zipline-mcp/SKILL.md' } },
      z.object({ skill: SkillEntry, ttlMs: z.number(), cacheScope: z.string() })
    );
    expect(got.skill).toEqual(entry);

    await expect(
      client.request(
        { method: 'skills/get', params: { uri: 'skill://nope/SKILL.md' } },
        z.object({})
      )
    ).rejects.toThrow('Unknown skill');

    const read = await client.readResource({
      uri: 'skill://zipline-mcp/SKILL.md',
    });
    expect(read.contents[0]).toMatchObject({ text: bytes.toString('utf8') });
  });
});
