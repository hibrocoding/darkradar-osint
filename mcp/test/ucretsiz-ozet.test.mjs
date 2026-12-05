// Ücretsiz (anahtarsız) arama özet yanıtı: MCP özet biçimini gösterir,
// anahtar gerektiren türde net mesaj verir. Yerel sahte API; ağ dışına çıkılmaz.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const GIRIS = fileURLToPath(new URL('../src/index.mjs', import.meta.url));
const KAYNAK = { name: 'Dark Radar', url: 'https://darkradar.com', details: 'https://darkradar.com/register' };

const YANITLAR = {
  email: [200, { success: true, data: { level: 'teaser', searchType: 'email', found: true, lastSeen: '2026-10', services: '100-999', stealerFamily: 'Lumma', privacyNote: true, source: KAYNAK } }],
  domain: [200, { success: true, data: { level: 'teaser', searchType: 'domain', found: true, range: '1000+', counts: { total: 1234, employees: 0, users: 120, thirdParties: 1114 }, categories: { employee: 0, user: 10, thirdParty: 90 }, lastSeen: '2026-11', lastUser: '2026-11-26', families: [{ name: 'LUMMAC', share: 32 }], trend: { yillar: [{ yil: 2025, adet: 276 }, { yil: 2026, adet: 0 }] }, sample: { identity: 'a***@example.com' }, source: KAYNAK } }],
  username: [200, { success: true, data: { level: 'trial', searchType: 'username', found: true, lastSeen: '2026-11', services: '100-999', stealerFamily: 'REMUS', lastSeenDate: '2026-11-23', servicesCount: 263, source: KAYNAK } }],
  ip: [403, { success: false, message: 'x', error: { errorCode: 'LOGIN_REQUIRED', details: { type: 'login_required' } } }],
};

function sahteApi() {
  const sunucu = http.createServer((req, res) => {
    const tur = new URL(req.url, 'http://x').searchParams.get('searchType');
    const [kod, govde] = YANITLAR[tur] || [404, {}];
    res.writeHead(kod, { 'Content-Type': 'application/json' }).end(JSON.stringify(govde));
  });
  return new Promise((ok) => sunucu.listen(0, '127.0.0.1', () => ok({ sunucu, adres: `http://127.0.0.1:${sunucu.address().port}/api` })));
}

async function araciCagir(adres, ad, args) {
  const p = spawn(process.execPath, [GIRIS], { env: { ...process.env, DARKRADAR_API_BASE: adres, DARKRADAR_API_KEY: '' }, stdio: ['pipe', 'pipe', 'pipe'] });
  let cikti = '';
  p.stdout.on('data', (d) => { cikti += d; });
  const yaz = (m) => p.stdin.write(JSON.stringify(m) + '\n');
  yaz({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
  yaz({ jsonrpc: '2.0', method: 'notifications/initialized' });
  yaz({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: ad, arguments: args } });
  for (let i = 0; i < 50 && !cikti.includes('"id":2'); i++) await new Promise((r) => setTimeout(r, 100));
  p.kill();
  const satir = cikti.split('\n').find((l) => l.includes('"id":2'));
  return JSON.parse(satir).result.content[0].text;
}

test('e-posta özeti: durum, ay, aile, kayıt bağlantısı; cihaz ayrıntısı yok', async () => {
  const { sunucu, adres } = await sahteApi();
  try {
    const metin = await araciCagir(adres, 'search_email', { email: 'kisi@example.com' });
    assert.match(metin, /free summary/);
    assert.match(metin, /Last seen:\*\* 2026-10/);
    assert.match(metin, /Lumma/);
    assert.match(metin, /100-999/);
    assert.match(metin, /darkradar\.com\/register/);
    assert.doesNotMatch(metin, /Computer name/);
  } finally { sunucu.close(); }
});

test('alan adı özeti: aralık, kategori payları, yıllar', async () => {
  const { sunucu, adres } = await sahteApi();
  try {
    const metin = await araciCagir(adres, 'search_domain', { domain: 'example.com' });
    assert.match(metin, /1,234 — employees 0/);
    assert.match(metin, /users 2026-11-26/);
    assert.match(metin, /LUMMAC \(32%\)/);
    assert.match(metin, /third-party sites 90%/);
    assert.match(metin, /2025: 276/);
    assert.doesNotMatch(metin, /2026: 0/);
  } finally { sunucu.close(); }
});

test('anahtarsız IP: politika engeli değil, anahtar gerekli mesajı', async () => {
  const { sunucu, adres } = await sahteApi();
  try {
    const metin = await araciCagir(adres, 'search_ip', { ip: '8.8.8.8' });
    assert.match(metin, /needs a Dark Radar API key/);
    assert.doesNotMatch(metin, /blocked by policy/);
  } finally { sunucu.close(); }
});

test('deneme anahtarı yanıtı: kesin gün ve sayı gösterilir', async () => {
  const { sunucu, adres } = await sahteApi();
  try {
    const metin = await araciCagir(adres, 'search_username', { username: 'johndoe' });
    assert.match(metin, /\(trial\)/);
    assert.match(metin, /Last compromise:\*\* 2026-11-23/);
    assert.match(metin, /device:\*\* 263/);
  } finally { sunucu.close(); }
});
