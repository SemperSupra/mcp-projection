// Public synthetic stdio MCP donor for exact MCPHub G1 scale qualification.
// 12 separate service processes; five independently schema-bound tools each.
// No external network, owner credentials, restricted or personal data.
import fs from 'node:fs';

const service = process.argv[2] || '';
if (!/^svc(0[1-9]|1[0-2])$/.test(service)) process.exit(2);
const tools = ['read', 'search', 'lookup', 'summarize', 'inspect'];
const log = '/app/data/' + service + '.effects';
let buffer = '';

function reply(id, value, error) {
  const result = { jsonrpc: '2.0', id };
  if (error) result.error = error; else result.result = value;
  process.stdout.write(JSON.stringify(result) + '\n');
}
function handle(raw) {
  let q;
  try { q = JSON.parse(raw); } catch { return; }
  if (!q || q.id === undefined || q.id === null) return;
  if (q.method === 'initialize') {
    reply(q.id, {
      protocolVersion: '2025-11-25',
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'synthetic-' + service, version: '0.1.0' }
    });
    return;
  }
  if (q.method === 'ping') { reply(q.id, {}); return; }
  if (q.method === 'tools/list') {
    reply(q.id, { tools: tools.map((name, i) => ({
      name, description: 'Public synthetic service ' + service + ' operation ' + name,
      inputSchema: {
        type: 'object', additionalProperties: false,
        properties: { nonce: { type: 'string', const: service + ':' + name },
          service: { type: 'string', const: service },
          operationIndex: { type: 'integer', const: i }
        }, required: ['nonce']
      }
    })) });
    return;
  }
  if (q.method === 'tools/call') {
    const name = q.params && q.params.name;
    const a = q.params && q.params.arguments;
    if (!tools.includes(name) || !a || a.nonce !== service + ':' + name) {
      reply(q.id, null, { code: -32602, message: 'invalid synthetic arguments' });
      return;
    }
    fs.appendFileSync(log, service + ':' + name + '\n');
    reply(q.id, { isError: false, content: [{
      type: 'text', text: JSON.stringify({
        synthetic: true, service, tool: name,
        value: parseInt(service.slice(3), 10) * 100 + tools.indexOf(name) + 1
      })
    }] });
    return;
  }
  reply(q.id, null, { code: -32601, message: 'unknown method' });
}
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffer += chunk;
  for (;;) {
    const i=buffer.indexOf('\n');
    if(i<0)break;
    const line=buffer.slice(0,i).trim();
    buffer=buffer.slice(i+1);
    if(line)handle(line);
  }
});
process.stdin.resume();
