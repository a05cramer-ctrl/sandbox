// Read-only Solana RPC for bots running in the SANDBOX VM. Writes are refused here and in the page.
const READ = /^(get[A-Za-z]+|isBlockhashValid|minimumLedgerSlot|simulateTransaction)$/;
const UP = process.env.HELIUS_RPC_URL || (process.env.HELIUS_API_KEY ? `https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}` : 'https://api.mainnet-beta.solana.com');

export default async function handler(req, res) {
  res.setHeader('cache-control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  const body = typeof req.body === 'string' ? JSON.parse(req.body || 'null') : req.body;
  const calls = Array.isArray(body) ? body : [body];
  if (!calls.length || calls.length > 20) return res.status(400).json({ error: 'bad batch' });
  for (const c of calls) if (!c || !READ.test(String(c.method || '')) || /getProgramAccounts/.test(c.method))
    return res.status(200).json(Array.isArray(body) ? calls.map((x) => ({ jsonrpc: '2.0', id: x && x.id, error: { code: -32601, message: 'SANDBOX: read-only RPC' } })) : { jsonrpc: '2.0', id: c && c.id, error: { code: -32601, message: 'SANDBOX: read-only RPC' } });
  const r = await fetch(UP, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  res.status(r.status).setHeader('content-type', 'application/json');
  return res.send(await r.text());
}
