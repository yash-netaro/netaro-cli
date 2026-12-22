import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { notNetaro, unreachable, type Json } from './client';
import { CLI_VERSION } from './version';

/**
 * The remote MCP server (`<base>/mcp`, streamable HTTP), as an MCP client. The CLI and the local
 * MCP server use it for everything the server already defines: the tool list and its schemas, the
 * replies with next_tool_call, wait_for, resources and prompts. The CLI keeps no copy of them.
 */
export interface ToolReply {
  [k: string]: unknown;
  content: { type: string; text?: string }[];
  structuredContent?: Json;
  isError?: boolean;
}

export async function connectRemote(
  base: string,
  token?: string | null,
  toolsets?: readonly string[],
): Promise<McpClient> {
  const c = new McpClient({ name: 'netaro-cli', version: CLI_VERSION });
  // v45: no toolsets means the server's default (operate with a key, onboard alone without, v46).
  const q = toolsets?.length ? `?toolsets=${toolsets.join(',')}` : '';
  try {
    await c.connect(
      new StreamableHTTPClientTransport(new URL(`${base}/mcp${q}`), {
        requestInit: token ? { headers: { authorization: `Bearer ${token}` } } : {},
      }),
    );
  } catch (e) {
    // The transport's errors carry the whole reply (a site's HTML): say what it means instead.
    const { code, message } = e as { code?: unknown; message: string };
    if (message === 'fetch failed') throw unreachable(base, e);
    const theirs = /"error":\{"code":"\w+","message":"([^"]+)"/.exec(message)?.[1];
    if (theirs) throw new Error(theirs, { cause: e });
    throw notNetaro(base, typeof code === 'number' && code >= 100 ? code : 200, null);
  }
  return c;
}

/** One tool call on the remote server, then close. */
export async function callRemote(
  base: string,
  token: string | null | undefined,
  name: string,
  args: Json,
): Promise<ToolReply> {
  const c = await connectRemote(base, token);
  try {
    return (await c.callTool({ name, arguments: args })) as ToolReply;
  } finally {
    await c.close();
  }
}

/** The reply object of a tool result: its structured content, else its JSON text. */
export function replyOf(r: ToolReply): Json {
  if (r.structuredContent) return r.structuredContent;
  for (const c of r.content)
    if (c.type === 'text' && c.text?.startsWith('{'))
      try {
        return JSON.parse(c.text) as Json;
      } catch {
        /* next */
      }
  return {};
}

/** The longest wait_for the server allows in one call (seconds). */
export const WAIT_MAX_SECONDS = 50;
