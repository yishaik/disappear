// Narrow stdio interface. The owner binds a session and tool set when launching
// the process. Tool calls cannot specify a session, query, URL, or message body.
import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
import { selectActions } from '../backend/access.js';
import { sessionRequest } from '../backend/accessIpc.js';

const versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const descriptions = {
  gmail: 'Count matches for fixed account access and security alert searches in Gmail.',
  drive: 'Summarize sharing on a sample of Drive files with sensitive names.',
  calendar: 'Count upcoming and explicitly public events in the primary calendar.',
  github: 'Read GitHub two-factor status and repository counts.',
  drafts: 'Create one batch of unaddressed, unsent Gmail drafts for the brokers selected by the owner. Never retry.',
};
const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export async function accessMcp(id, only, config) {
  const state = await sessionRequest(id, 'status');
  if (!state.active) throw new Error('A live local session is required.');
  const selected = selectActions(state, only);
  if (selected.some(k => !Object.hasOwn(descriptions, k)) || (state.draftsAttempted && selected.includes('drafts'))) {
    throw new Error('Operation unavailable. Review your active grant.');
  }
  if (config) {
    const args = [process.argv[1], 'access', 'mcp', '--live', '--session', id, '--only', selected.join(',')];
    console.log(JSON.stringify({ mcpServers: { 'disappear-local': { command: process.execPath, args } } }, null, 2));
    return;
  }

  const tools = selected.map(k => ({
    name: 'disappear_' + k, description: descriptions[k],
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: k !== 'drafts', destructiveHint: false, openWorldHint: true },
  }));
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  let phase = 'new';
  const send = message => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
  for await (const line of lines) {
    let req;
    try {
      if (line.length > 65536) throw new Error('Oversize');
      req = JSON.parse(line);
    } catch {
      send({ id: null, error: { code: -32700, message: 'Invalid JSON message' } });
      continue;
    }
    if (req?.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      send({ id: null, error: { code: -32600, message: 'Invalid request' } });
      continue;
    }
    const { method, params } = req;
    if (!Object.hasOwn(req, 'id')) {
      if (method === 'notifications/initialized' && phase === 'starting') phase = 'ready';
      continue;
    }
    if (typeof req.id !== 'string' && !Number.isSafeInteger(req.id)) {
      send({ id: null, error: { code: -32600, message: 'Invalid ID' } });
      continue;
    }
    const reply = result => send({ id: req.id, result });
    const reject = (code, message) => send({ id: req.id, error: { code, message } });
    if (method === 'initialize' && phase === 'new') {
      const protocolVersion = versions.includes(params?.protocolVersion) ? params.protocolVersion : versions[0];
      phase = 'starting';
      reply({ protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'disappear-local', version } });
    } else if (method === 'ping') reply({});
    else if (phase !== 'ready') reject(-32600, 'Initialize first');
    else if (method === 'tools/list') {
      const status = await sessionRequest(id, 'status');
      reply({ tools: status.active ? tools.filter(tool => !status.draftsAttempted || tool.name !== 'disappear_drafts') : [] });
    } else if (method === 'tools/call') {
      const action = selected.find(k => params?.name === 'disappear_' + k);
      const input = params?.arguments;
      if (!action || (input !== undefined && (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length))) {
        reject(-32602, 'Select a granted tool with no arguments');
        continue;
      }
      const value = await sessionRequest(id, 'run', { live: true, only: action });
      const result = value.results?.[action];
      const report = result ? { ...result, remainingRuns: value.remainingRuns } : { error: value.error || 'unavailable' };
      reply({ isError: !['queried', 'created'].includes(result?.status), content: [{ type: 'text', text: JSON.stringify(report) }] });
    } else reject(-32601, 'Method not found');
  }
}
