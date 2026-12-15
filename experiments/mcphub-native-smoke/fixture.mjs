// Public-only synthetic stdio MCP donor for an exact-release provider-native smoke.
// No external APIs, credentials, private data, or network effects.
import fs from 'node:fs';

const service = process.argv[2] === 'beta' ? 'beta' : 'alpha';
const output = '/app/data/' + service + '.effects';
let buffer = '';

function reply(id, value, error) {
  const result = { jsonrpc: '2.0', id };
  if (error) result.error = error;
  else result.result = value;
  process.stdout.write(JSON.stringify(result) + '\n');
}
function handle(raw) {
  let req;
  try { req = JSON.parse(raw); } catch { return; }
  if (!req || req.id === undefined || req.id === null) return;
  const method = req.method;
  if (method === 'initialize') {
    reply(req.id, {
      protocolVersion: '2025-11-25',
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'public-synthetic-' + service, version: '0.1.0' }
    });
    return;
  }
  if (method === 'ping') { reply(req.id, {}); return; }
  if (method === 'tools/list') {
    reply(req.id, { tools: [{
      name: 'read',
      description: 'Read one generated value for ' + service + ', no network',
      inputSchema: { type: 'object', additionalProperties: false,
        properties: { nonce: { type: 'string' } },
        required: ['nonce']
      }
    }] });
    return;
  }
  if (method === 'tools/call') {
    const name = req.params && req.params.name;
    const nonce = req.params && req.params.arguments && req.params.arguments.nonce;
    if (name !== 'read' || nonce !== service + ':synthetic') {
      reply(req.id, null, { code: -32602, message: 'invalid synthetic arguments' });
      return;
    }
    fs.appendFileSync(output, service + ':read\n');
    reply(req.id, {
      content: [{ type: 'text', text: JSON.stringify({
        synthetic: true, service, value: service === 'alpha' ? 42 : 84
      }) }],
      isError: false
    });
    return;
  }
  reply(req.id, null, { code: -32601, message: 'method not found' });
}
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffer += chunk;
  for (;;) {
    const pos = buffer.indexOf('\n');
    if (pos < 0) break;
    const line = buffer.slice(0, pos).trim();
    buffer = buffer.slice(pos + 1);
    if (line) handle(line);
  }
});
process.stdin.resume();
