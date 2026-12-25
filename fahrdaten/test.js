// node test.js — prüft die Auswertung an einer künstlichen Fahrt mit bekannten Werten
const assert = require('assert'), F = require('./analyse.js');
const nah = (a, b, tol, was) => assert(Math.abs(a - b) <= tol, `${was}: ${a} statt ${b} ± ${tol}`);
for (const vorzeichen of [1, -1]) for (const montage of [[0.5, -0.9, 0.7], [2, 0.1, -1.4], [0, 0, 0]]) for (const gpsVersatz of [0, 800, 1500]) {
  const r = F.analyse(F.beispiel({ vorzeichen, montage, gpsVersatz }));
  assert.equal(r.quelle, 'sensor'); assert.deepEqual(r.hinweise, []);
  nah(r.versatz, gpsVersatz, 200, 'Versatz');
  const b = r.ereignisse.filter(e => e.art === 'brems'), k = r.ereignisse.filter(e => e.art === 'kurve');
  assert.equal(b.length, 4); assert.equal(r.ereignisse.filter(e => e.art === 'gas').length, 3);
  assert.deepEqual(b.map(e => e.stufe), [0, 2, 1, 0]);
  nah(r.stat.maxBrems, 5, 0.4, 'stärkste Bremsung');
  assert.deepEqual(k.map(e => e.seite), ['rechts', 'links', 'rechts', 'links']);
  nah(r.stat.maxKurve, 4.4, 0.4, 'stärkste Kurve');
}
// Ohne Bewegungssensor, ohne GPS, leer, GPS ohne Tempo: darf nicht abstürzen
const d = F.beispiel();
assert.equal(F.analyse({ m: [], g: d.g }).quelle, 'gps');
assert.equal(F.analyse({ m: d.m, g: [] }).stat.weg, 0);
F.analyse({ m: [], g: [] });
nah(F.analyse({ m: d.m, g: d.g.map(p => [...p.slice(0, 4), null, null, null]) }).stat.maxBrems, 5, 0.6, 'ohne GPS-Tempo');
// GPS-Unterbruch wird gemeldet
assert(F.analyse({ m: d.m, g: d.g.filter(p => p[0] < 60000 || p[0] > 75000) }).hinweise.some(h => h.includes('Unterbruch')));
// 3 Stunden Fahrt
const lang = { m: [], g: [] }, L = d.m.length * 50;
for (let i = 0; i < 55; i++) { for (const r of d.m) lang.m.push([r[0] + i * L, ...r.slice(1)]); for (const r of d.g) lang.g.push([r[0] + i * L, ...r.slice(1)]); }
const t0 = Date.now(); F.analyse(lang); console.log('3 h Fahrt ausgewertet in', Date.now() - t0, 'ms');
console.log('alles ok');
