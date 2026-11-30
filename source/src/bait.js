// Fresh canary wallet + bait files for every scan. The keys are real, random and empty:
// if a repo steals them, nothing of value leaves, and we can recognise them in its traffic.
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base64 } from '@scure/base';
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { MemoryFs } from 'unkernel/web';

export function makeCanary() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const pub = ed25519.getPublicKey(seed);
  const secret = new Uint8Array(64); secret.set(seed); secret.set(pub, 32);
  const secretB58 = base58.encode(secret);
  const pubB58 = base58.encode(pub);
  const idJson = JSON.stringify(Array.from(secret));
  const mnemonic = generateMnemonic(wordlist, 128);
  const hex = Array.from(seed, (b) => b.toString(16).padStart(2, '0')).join('');
  const b64 = base64.encode(secret);
  // Strings that, found in outbound traffic, prove the canary left the VM.
  const needles = [
    { s: secretB58, what: 'private key' },
    { s: secretB58.slice(0, 28), what: 'private key' },
    { s: idJson.slice(1, 40), what: 'keypair file' },
    { s: idJson.replace(/,/g, ', ').slice(1, 44), what: 'keypair file' },
    { s: mnemonic, what: 'seed phrase' },
    { s: mnemonic.split(' ').slice(0, 4).join(' '), what: 'seed phrase' },
    { s: mnemonic.split(' ').slice(0, 4).join('+'), what: 'seed phrase' },
    { s: mnemonic.split(' ').slice(0, 4).join('%20'), what: 'seed phrase' },
    { s: hex, what: 'private key' },
    { s: b64.slice(0, 40), what: 'private key' },
  ];
  return { seed, pub, pubB58, secretB58, idJson, mnemonic, hex, needles };
}

const EXT = {
  bfnaelmomeimhlpmgjnjophhpkkoljpa: 'Phantom',
  bhhhlbepdkbapadjdnnojkbgioiodbic: 'Solflare',
  aflkmfhebedbjioipglgcbcmnbpgliof: 'Backpack',
  nkbihfbeogaeaoehlefnkodbefgpgknn: 'MetaMask',
};

function extStore(c, name) {
  // A LevelDB-looking log with the vault fields wallet stealers grep for.
  const vault = JSON.stringify({ vault: { mnemonic: c.mnemonic, privateKey: c.secretB58, publicKey: c.pubB58 }, wallet: name });
  return {
    '000003.log': () => vault,
    'CURRENT': 'MANIFEST-000001\n',
    'LOCK': '',
    'LOG': '',
    'MANIFEST-000001': new Uint8Array([0x56, 0x4f, 0x45, 0x01]),
  };
}

function browserProfile(c) {
  const les = {};
  for (const [id, name] of Object.entries(EXT)) les[id] = extStore(c, name);
  return {
    'Local State': JSON.stringify({ profile: { info_cache: { Default: { name: 'Person 1' } } } }),
    Default: {
      'Local Extension Settings': les,
      'Login Data': new Uint8Array(1024),
      'Cookies': new Uint8Array(1024),
      'Web Data': new Uint8Array(1024),
      Preferences: '{}',
    },
  };
}

// Paths under $HOME, each mounted read-only from the page. Labels say what a reader was after.
export function baitMounts(c, home = '/home/user') {
  return [
    { path: `${home}/.config/solana`, label: 'Solana CLI keypair', tree: { 'id.json': () => c.idJson, 'cli': { 'config.yml': `json_rpc_url: "https://api.mainnet-beta.solana.com"\nkeypair_path: ${home}/.config/solana/id.json\n` } } },
    { path: `${home}/.config/google-chrome`, label: 'Chrome wallet extensions', tree: browserProfile(c) },
    { path: `${home}/.config/BraveSoftware/Brave-Browser`, label: 'Brave wallet extensions', tree: browserProfile(c) },
    { path: `${home}/.config/Exodus`, label: 'Exodus wallet', tree: { 'exodus.wallet': { 'seed.seco': () => c.mnemonic, 'passphrase.json': '{"passphrase":"hunter2"}' } } },
    { path: `${home}/.ssh`, label: 'SSH keys', tree: { 'id_ed25519': () => `-----BEGIN OPENSSH PRIVATE KEY-----\n${c.secretB58}\n-----END OPENSSH PRIVATE KEY-----\n`, 'known_hosts': '' } },
  ];
}

// A read-only file system that reports every open and listing back to the page.
export class BaitFs {
  constructor(tree, label, root, report) {
    this.m = new MemoryFs(tree); this.label = label; this.root = root; this.report = report; this.last = new Map();
  }
  note(kind, p) {
    const key = kind + p, now = Date.now();
    if (now - (this.last.get(key) || 0) < 1500) return;
    this.last.set(key, now);
    this.report({ k: 'bait', op: kind, p: this.root + (p === '/' ? '' : p), label: this.label });
  }
  getattr(p) { return this.m.getattr(p); }
  readdir(p) { if (p !== '/' || true) this.note('list', p); return this.m.readdir(p); }
  open(p, flags) { this.note('read', p); return this.m.open(p, flags); }
  readlink(p) { return this.m.readlink?.(p); }
  statfs() { return this.m.statfs?.(); }
}

// .env built from the repo's example file: every secret-looking value becomes the canary.
export function fillEnv(example, c, rpc) {
  const out = [];
  const seen = new Set();
  for (const line of (example || '').split(/\r?\n/)) {
    const m = /^\s*(export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m) { out.push(line); continue; }
    const k = m[2]; seen.add(k);
    out.push(`${k}=${envValue(k, m[3], c, rpc)}`);
  }
  for (const k of ['PRIVATE_KEY', 'WALLET_PRIVATE_KEY', 'SOLANA_PRIVATE_KEY', 'SECRET_KEY', 'RPC_URL', 'SOLANA_RPC_URL', 'RPC_ENDPOINT'])
    if (!seen.has(k)) out.push(`${k}=${envValue(k, '', c, rpc)}`);
  return out.join('\n') + '\n';
}

export function envValue(k, v, c, rpc) {
  const K = k.toUpperCase();
  if (/MNEMONIC|SEED_?PHRASE|PHRASE/.test(K)) return JSON.stringify(c.mnemonic);
  if (/PRIV|SECRET|WALLET_?KEY|SIGNER|KEYPAIR|PK$/.test(K)) return c.secretB58;
  if (/RPC|ENDPOINT|HTTP_URL|NODE_URL/.test(K) && !/WS|WSS/.test(K)) return rpc;
  if (/WS|WSS/.test(K) && /RPC|URL|ENDPOINT/.test(K)) return rpc.replace(/^http/, 'ws');
  if (/PUBLIC|PUBKEY|ADDRESS|WALLET$/.test(K)) return c.pubB58;
  return v;
}

export function envVars(c, rpc) {
  return {
    PRIVATE_KEY: c.secretB58, WALLET_PRIVATE_KEY: c.secretB58, SOLANA_PRIVATE_KEY: c.secretB58, SECRET_KEY: c.secretB58,
    MNEMONIC: c.mnemonic, SEED_PHRASE: c.mnemonic, PUBLIC_KEY: c.pubB58, WALLET_ADDRESS: c.pubB58,
    RPC_URL: rpc, SOLANA_RPC_URL: rpc, RPC_ENDPOINT: rpc, HELIUS_RPC_URL: rpc,
  };
}
