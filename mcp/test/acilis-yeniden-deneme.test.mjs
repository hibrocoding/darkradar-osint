// Açılışta anahtar özeti (`/me`) geçici hatada bir kez yeniden denenir.
// Yerel sahte API: ağ dışına çıkılmaz; anahtar sahte.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const GIRIS = fileURLToPath(new URL('../src/index.mjs', import.meta.url));

function sahteApi(yanitlar) {
  let i = 0;
  const istekler = [];
  const sunucu = http.createServer((req, res) => {
    istekler.push(req.url);
    const [kod, govde] = yanitlar[Math.min(i++, yanitlar.length - 1)];
    res.writeHead(kod, { 'Content-Type': 'application/json' }).end(JSON.stringify(govde));
  });
  return new Promise((ok) => sunucu.listen(0, '127.0.0.1', () => ok({ sunucu, istekler, adres: `http://127.0.0.1:${sunucu.address().port}/api` })));
}

function calistir(adres) {
  return new Promise((ok) => {
    const p = spawn(process.execPath, [GIRIS], { env: { ...process.env, DARKRADAR_API_BASE: adres, DARKRADAR_API_KEY: 'test-anahtar', DARKRADAR_TIMEOUT_MS: '3000' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let hata = '';
    p.stderr.on('data', (d) => { hata += d; });
    setTimeout(() => { p.kill(); ok(hata); }, 4500);
  });
}

test('429 sonra başarı → ürün araçları açılır (iki istek)', async () => {
  const { sunucu, istekler, adres } = await sahteApi([[429, { success: false }], [200, { success: true, data: { products: { corporate: true } } }]]);
  try {
    const hata = await calistir(adres);
    assert.equal(istekler.filter((u) => u.endsWith('/me')).length, 2);
    assert.doesNotMatch(hata, /product tools disabled/);
  } finally { sunucu.close(); }
});

test('401 kesin hata → yeniden denenmez, araçlar kapalı', async () => {
  const { sunucu, istekler, adres } = await sahteApi([[401, { success: false }]]);
  try {
    const hata = await calistir(adres);
    assert.equal(istekler.filter((u) => u.endsWith('/me')).length, 1);
    assert.match(hata, /product tools disabled/);
  } finally { sunucu.close(); }
});
