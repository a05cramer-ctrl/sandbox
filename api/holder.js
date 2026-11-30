const UP = process.env.HELIUS_RPC_URL || (process.env.HELIUS_API_KEY ? `https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}` : 'https://api.mainnet-beta.solana.com');
const ADDR = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export default async function handler(req, res) {
  res.setHeader('cache-control', 'no-store');
  const wallet = String(req.query.wallet || '');
  const mint = process.env.SANDBOX_MINT || String(req.query.mint || '');
  if (!ADDR.test(wallet)) return res.status(400).json({ error: 'bad wallet' });
  if (!ADDR.test(mint)) return res.status(503).json({ error: 'mint not set' });
  const r = await fetch(UP, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTokenAccountsByOwner', params: [wallet, { mint }, { encoding: 'jsonParsed' }] }) });
  const j = await r.json();
  if (j.error) return res.status(502).json({ error: 'rpc error' });
  const amount = (j.result?.value || []).reduce((s, a) => s + (a.account?.data?.parsed?.info?.tokenAmount?.uiAmount || 0), 0);
  return res.status(200).json({ amount });
}
