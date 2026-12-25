'use strict';
const $ = id => document.getElementById(id), KMH = 3.6;
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const zeit = s => { s = Math.floor(s); const h = s / 3600 | 0, m = (s / 60 | 0) % 60, x = String(s % 60).padStart(2, '0'); return h ? `${h}:${String(m).padStart(2, '0')}:${x}` : `${m}:${x}`; };
const zeige = id => { for (const s of ['heim', 'auf', 'det']) $(s).hidden = s !== id; scrollTo(0, 0); };
const fehler = t => { $('fehler').textContent = t; $('fehler').hidden = !t; };

// ---------- Speicher (IndexedDB) ----------
const dbp = new Promise((ok, nein) => {
  const r = indexedDB.open('fahrdaten', 1);
  r.onupgradeneeded = () => {
    r.result.createObjectStore('fahrten', { keyPath: 'id' });
    r.result.createObjectStore('stuecke', { autoIncrement: true }).createIndex('fahrt', 'fahrt');
  };
  r.onsuccess = () => ok(r.result); r.onerror = () => nein(r.error);
});
dbp.catch(() => fehler('Der Speicher ist nicht verfügbar. Bitte privaten Modus ausschalten.'));
async function tx(stores, modus, fn) {
  const db = await dbp;
  return new Promise((ok, nein) => {
    const t = db.transaction(stores, modus), r = fn(t);
    t.oncomplete = () => ok(r && r.result); t.onerror = t.onabort = () => nein(t.error);
  });
}
const speichere = f => tx(['fahrten'], 'readwrite', t => t.objectStore('fahrten').put(f));
async function lade(id) {
  const st = await tx(['stuecke'], 'readonly', t => t.objectStore('stuecke').index('fahrt').getAll(id));
  const roh = { m: [], g: [] };
  for (const s of st) { for (const x of s.m) roh.m.push(x); for (const x of s.g) roh.g.push(x); }
  return roh;
}
const loesche = id => tx(['fahrten', 'stuecke'], 'readwrite', t => {
  t.objectStore('fahrten').delete(id);
  t.objectStore('stuecke').index('fahrt').openKeyCursor(id).onsuccess = e => {
    const c = e.target.result; if (c) { t.objectStore('stuecke').delete(c.primaryKey); c.continue(); }
  };
});

// ---------- Aufnahme ----------
let A = null;   // laufende Aufnahme
async function starte() {
  if (A) return; fehler('');
  if (!isSecureContext || !navigator.geolocation) return fehler('GPS geht nur über eine https-Adresse.');
  // Muss direkt im Tippen passieren, sonst fragt iOS nicht nach
  let motion = typeof DeviceMotionEvent !== 'undefined';
  $('start').disabled = true;
  try {
    if (motion && DeviceMotionEvent.requestPermission) motion = await DeviceMotionEvent.requestPermission() === 'granted';
  } catch { motion = false; }
  $('start').disabled = false;
  const t0 = Date.now();
  A = { id: t0, t0, m: [], g: [], bin: null, letzte: null, weg: 0, vmax: 0, motion, letzterSensor: 0, letztesGps: 0, wach: null };
  try { await speichere({ id: t0, name: '' }); } catch { A = null; return fehler('Die Fahrt kann nicht gespeichert werden. Ist der Speicher voll?'); }
  navigator.storage?.persist?.().catch(() => {});
  $('tempo').textContent = $('ag').textContent = '–'; $('aweg').textContent = '0.0'; $('avmax').textContent = '0';
  $('kraft').textContent = ''; $('bi').style.width = 0; $('status').textContent = 'GPS wird gesucht …';
  zeige('auf');
  if (motion) addEventListener('devicemotion', bewegung);
  gpsAn(); wachhalten();
  A.takt = setInterval(takt, 500); A.sichern = setInterval(sichere, 5000);
}
function gpsAn() {
  if (A.watch != null) navigator.geolocation.clearWatch(A.watch);
  A.watch = navigator.geolocation.watchPosition(ort, e => {
    if (!A) return;
    A.gpsFehler = e.code === 1 ? 'Kein Zugriff auf den Standort. Einstellungen › Datenschutz › Ortungsdienste › Safari-Websites: «Beim Verwenden» und «Genauer Standort» einschalten.' : 'Kein GPS-Signal.';
  }, { enableHighAccuracy: true, maximumAge: 0, timeout: 20000 });
}
async function wachhalten() {
  const a = A;
  try {
    const w = await navigator.wakeLock.request('screen');
    if (A !== a) return w.release();
    a.wach = w; a.keinWach = false; w.addEventListener('release', () => { if (a.wach === w) a.wach = null; });
  } catch { a.keinWach = true; }
}
function bewegung(e) {
  const a = e.acceleration, s = e.accelerationIncludingGravity, r = e.rotationRate;
  if (!A || !a || a.x == null || !s || s.x == null) return;
  const t = Date.now() - A.t0, w = [a.x, a.y, a.z, s.x - a.x, s.y - a.y, s.z - a.z, r ? Math.hypot(r.alpha || 0, r.beta || 0, r.gamma || 0) : 0];
  A.letzterSensor = Date.now();
  // 60 Hz auf ~20 Hz mitteln
  let b = A.bin;
  if (!b || t - b.t >= 48) {
    if (b) {
      const mw = b.s.map(x => Math.round(x / b.n * 1000) / 1000); A.m.push([b.t, ...mw]);
      const gl = Math.hypot(mw[3], mw[4], mw[5]) || 1, senk = (mw[0] * mw[3] + mw[1] * mw[4] + mw[2] * mw[5]) / gl;
      const h = Math.sqrt(Math.max(0, mw[0] ** 2 + mw[1] ** 2 + mw[2] ** 2 - senk ** 2));
      A.kraft = (A.kraft ?? h) + (h - (A.kraft ?? h)) * 0.15;
    }
    b = A.bin = { t, n: 0, s: [0, 0, 0, 0, 0, 0, 0] };
  }
  b.n++; for (let i = 0; i < 7; i++) b.s[i] += w[i];
}
function ort(p) {
  if (!A) return;
  const c = p.coords, jetzt = Date.now(), ts = Math.abs(p.timestamp - jetzt) < 10000 ? p.timestamp : jetzt, t = ts - A.t0, l = A.letzte;
  if (t < 0 || (l && t <= l.t)) return;
  A.letztesGps = jetzt; A.gpsFehler = null; A.genau = c.accuracy;
  A.g.push([t, c.latitude, c.longitude, c.accuracy, c.speed, c.heading, c.altitude]);
  if (c.accuracy > 50) return;
  const dt = l ? (t - l.t) / 1000 : 0, d = l ? Fahrt.hav(l.lat, l.lon, c.latitude, c.longitude) : 0;
  const v = c.speed != null && c.speed >= 0 ? c.speed : dt ? d / dt : 0;
  if (l && v > 0.8) A.weg += dt < 5 ? v * dt : d;
  A.beschl = dt && dt < 3 ? (v - l.v) / dt : 0;
  A.vmax = Math.max(A.vmax, v); A.letzte = { t, lat: c.latitude, lon: c.longitude, v };
}
function takt() {
  if (!A) return;
  const jetzt = Date.now(), frisch = A.letztesGps && jetzt - A.letztesGps < 4000;
  $('uhr').textContent = zeit((jetzt - A.t0) / 1000);
  $('status').textContent = frisch ? `Nimmt auf · GPS auf ${Math.round(A.genau)} m genau` : 'GPS wird gesucht …';
  $('tempo').textContent = frisch && A.letzte ? Math.round(A.letzte.v * KMH) : '–';
  $('aweg').textContent = (A.weg / 1000).toFixed(1); $('avmax').textContent = Math.round(A.vmax * KMH);
  $('ag').textContent = A.kraft == null ? '–' : (A.kraft / Fahrt.G).toFixed(2);
  const b = frisch ? A.beschl || 0 : 0, w = Math.min(50, Math.abs(b) / 6 * 50);
  $('bi').style.cssText = `width:${w}%;background:var(--${b < 0 ? 'brems' : 'gas'});${b < 0 ? `left:${50 - w}%` : ''}`;
  $('kraft').textContent = `${b < 0 ? '−' : '+'}${Math.abs(b).toFixed(1)} m/s²`;
  const w2 = A.speicherFehler ? 'Speichern klappt nicht. Ist der Speicher voll?' : A.gpsFehler ||
    (!A.motion ? 'Kein Zugriff auf den Bewegungssensor. Es wird nur mit GPS aufgenommen.' :
      jetzt - A.t0 > 4000 && jetzt - A.letzterSensor > 3000 ? 'Der Bewegungssensor liefert keine Daten. Es wird nur mit GPS aufgenommen.' :
        A.keinWach ? 'Das Display kann von selbst ausgehen. Einstellungen › Anzeige & Helligkeit › Automatische Sperre auf «Nie» stellen.' : '');
  $('warn').textContent = w2 || ''; $('warn').hidden = !w2;
}
async function sichere() {
  const a = A; if (!a || !(a.m.length + a.g.length)) return;
  const st = { fahrt: a.id, m: a.m, g: a.g }; a.m = []; a.g = [];
  try { await tx(['stuecke'], 'readwrite', t => t.objectStore('stuecke').add(st)); a.speicherFehler = false; }
  catch { a.speicherFehler = true; a.m = st.m.concat(a.m); a.g = st.g.concat(a.g); }
}
async function stoppe() {
  if (!A || !confirm('Aufnahme beenden?')) return;
  await sichere();
  if (A.speicherFehler && !confirm('Die letzten Daten konnten nicht gespeichert werden. Trotzdem beenden?')) return;
  const id = A.id;
  removeEventListener('devicemotion', bewegung); navigator.geolocation.clearWatch(A.watch);
  clearInterval(A.takt); clearInterval(A.sichern); A.wach?.release(); A = null;
  oeffne(id);
}
document.addEventListener('visibilitychange', () => {
  if (!A) return;
  if (document.hidden) sichere(); else { gpsAn(); wachhalten(); }
});
addEventListener('pagehide', () => sichere());

// ---------- Liste ----------
const datum = id => new Date(id).toLocaleString('de-CH', { weekday: 'short', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const nameVon = f => f.name || `Fahrt vom ${new Date(f.id).toLocaleDateString('de-CH')}`;
async function heim() {
  zeige('heim');
  const alle = (await tx(['fahrten'], 'readonly', t => t.objectStore('fahrten').getAll())).sort((a, b) => b.id - a.id);
  $('liste').innerHTML = alle.map(f => `<button class="fahrt" data-id="${f.id}"><span><b>${esc(nameVon(f))}</b><span class="leise klein">${esc(datum(f.id))}</span></span><span class="klein">${f.kurz ? `${(f.kurz.weg / 1000).toFixed(1)} km<br>${f.kurz.stark} stark` : 'Auswerten'}</span></button>`).join('') || '<p class="leise">Noch keine Fahrt aufgenommen.</p>';
}

// ---------- Auswertung ----------
let D = null;   // { f, roh, r, von, bis, cur, art, demo }
async function oeffne(id) {
  const f = await tx(['fahrten'], 'readonly', t => t.objectStore('fahrten').get(id)), roh = await lade(id);
  zeigeFahrt(f, roh, false);
  f.kurz = { weg: D.r.stat.weg, stark: D.r.ereignisse.filter(e => e.stufe === 2).length };
  speichere(f).catch(() => {});
}
const ARTEN = { brems: 'Bremsungen', gas: 'Beschleunigungen', kurve: 'Kurven' }, STUFE = ['sanft', 'mittel', 'stark'];
function zeigeFahrt(f, roh, demo) {
  const r = Fahrt.analyse(roh), s = r.stat;
  D = { f, roh, r, von: 0, bis: r.n - 1, cur: null, art: 'brems', demo };
  zeige('det');
  $('dname').textContent = demo ? 'Beispielfahrt' : nameVon(f);
  $('ddatum').textContent = demo ? 'Berechnete Daten, keine echte Fahrt' : datum(f.id);
  $('umb').hidden = $('weg').hidden = demo;
  $('dhinweis').innerHTML = r.hinweise.map(h => `<p class="hinweis">${esc(h)}</p>`).join('');
  $('dzahlen').innerHTML = [[(s.weg / 1000).toFixed(1), 'km'], [zeit(s.dauer), 'Dauer'], [zeit(s.stand), 'davon Stillstand'],
    [Math.round(s.vmax * KMH), 'max. km/h'], [Math.round(s.vschnitt * KMH), 'Ø km/h rollend'], s.auf100 ? ['ca. ' + s.auf100.toFixed(1), 's auf 100 km/h'] : [s.auf50 ? 'ca. ' + s.auf50.toFixed(1) : '–', 's auf 50 km/h']]
    .map(([a, b]) => `<div><b>${a}</b><span>${b}</span></div>`).join('');
  const max = { brems: s.maxBrems, gas: s.maxGas, kurve: s.maxKurve };
  $('dtab').innerHTML = `<tr><th>Anzahl</th>${STUFE.map(x => `<th>${x}</th>`).join('')}<th>max. m/s²</th></tr>` + Object.keys(ARTEN).map(a =>
    `<tr><td>${ARTEN[a]}</td>${[0, 1, 2].map(k => { const n = r.ereignisse.filter(e => e.art === a && e.stufe === k).length; return `<td${k === 2 && n ? ' class="s2"><b>' + n + '</b>' : '>' + n}</td>`; }).join('')}<td>${max[a] ? max[a].toFixed(1) : '–'}</td></tr>`).join('');
  $('zonen').innerHTML = ['bis 30 km/h', '30 bis 50', '50 bis 80', '80 bis 100', 'über 100'].map((n, i) =>
    `<div class="zone"><span>${n}</span><div><i style="width:${s.zonen[i] * 100}%"></i></div><span>${Math.round(s.zonen[i] * 100)}%</span></div>`).join('');
  $('dquelle').textContent = r.quelle === 'sensor' ? `Kräfte aus dem Bewegungssensor, Übereinstimmung mit dem GPS ${Math.round(r.guete * 100)}%.` : 'Kräfte nur aus dem GPS geschätzt.';
  manoever(); fenster(0, r.n - 1);
}
function manoever() {
  $('wahl').innerHTML = Object.keys(ARTEN).map(a => `<button data-art="${a}" aria-pressed="${a === D.art}">${{ brems: 'Bremsen', gas: 'Gas', kurve: 'Kurven' }[a]}</button>`).join('');
  const l = D.r.ereignisse.map((e, i) => [e, i]).filter(([e]) => e.art === D.art).sort((a, b) => b[0].max - a[0].max), k = x => Math.round(x * KMH);
  $('evs').innerHTML = l.slice(0, D.mehr ? 1e9 : 30).map(([e, i]) => `<button class="ev" data-ev="${i}"><span>${zeit(e.t)}</span><span><b>${e.art === 'kurve' ? `${e.seite}, ${k(e.v0)} km/h` : `${k(e.v0)} → ${k(e.v1)} km/h`}</b><span class="klein">${e.dauer.toFixed(1)} s, ${Math.round(e.weg)} m, Ø ${e.mittel.toFixed(1)} m/s², Ruck ${e.ruck.toFixed(0)} m/s³</span></span><span class="stufe s${e.stufe}">${e.max.toFixed(1)}<br>${STUFE[e.stufe]}</span></button>`).join('')
    + (l.length > 30 && !D.mehr ? `<button data-mehr>Alle ${l.length} zeigen</button>` : '') || '<p class="leise">Keine erkannt.</p>';
}
function fenster(a, b) {
  D.von = Math.max(0, a); D.bis = Math.max(D.von + 1, Math.min(D.r.n - 1, b));
  $('ganz').hidden = D.von === 0 && D.bis === D.r.n - 1; zeichne();
}

// ---------- Zeichnen ----------
const farbe = n => { const x = document.createElement('i'); x.style.color = `var(--${n})`; document.body.append(x); const c = getComputedStyle(x).color; x.remove(); return c; };
function flaeche(id) {
  const c = $(id), d = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
  c.width = w * d; c.height = h * d; const g = c.getContext('2d'); g.scale(d, d); g.font = '13px -apple-system,system-ui,sans-serif'; g.lineJoin = g.lineCap = 'round';
  return { g, w, h };
}
const RAND = 34, XH = 18;
function verlauf(id, a, k, F, nullig) {
  const { g, w, h } = flaeche(id), { von, bis } = D, px = w - RAND, n = bis - von, H = h - XH;
  let hi = nullig ? 3 : 30, lo = 0;
  for (let i = von; i <= bis; i++) { const x = a[i] * k; if (x > hi) hi = x; if (nullig && -x > hi) hi = -x; }
  const schritt = nullig ? (hi > 6 ? 4 : 2) : hi > 120 ? 50 : hi > 60 ? 30 : 10; hi *= 1.08; if (nullig) lo = -hi;
  const X = i => RAND + (i - von) / n * px, Y = v => 4 + (hi - v) / (hi - lo) * (H - 8);
  g.strokeStyle = F.linie; g.fillStyle = F.leise; g.lineWidth = 1; g.textBaseline = 'middle'; g.textAlign = 'right';
  for (let v = Math.ceil(lo / schritt) * schritt; v <= hi; v += schritt) {
    g.beginPath(); g.moveTo(RAND, Y(v)); g.lineTo(w, Y(v)); g.stroke(); g.fillText(v < 0 ? '−' + -v : v, RAND - 6, Y(v));
  }
  const sek = n / D.r.hz, ts = [1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600].find(x => sek / x <= 5) || 7200;
  g.textAlign = 'center'; for (let t = Math.ceil(von / D.r.hz / ts) * ts; t <= bis / D.r.hz; t += ts) { const x = X(t * D.r.hz); if (x > RAND + 10 && x < w - 16) g.fillText(zeit(t), x, h - 7); }
  g.lineWidth = 2;
  if (nullig) {
    // je Pixel Minimum und Maximum, damit kurze Spitzen sichtbar bleiben
    const breit = Math.max(1, px / n);
    for (let x = 0; x < px; x += breit) {
      let mi = 0, ma = 0; const s = von + Math.floor(x / px * n), e = Math.max(s, Math.min(bis, von + Math.ceil((x + breit) / px * n) - 1));
      for (let i = s; i <= e; i++) { if (a[i] < mi) mi = a[i]; if (a[i] > ma) ma = a[i]; }
      const f = id === 'lc' ? [F.gas, F.brems] : [F.leise, F.leise];
      if (ma) { g.fillStyle = f[0]; g.fillRect(RAND + x, Y(ma), breit + .3, Y(0) - Y(ma)); }
      if (mi) { g.fillStyle = f[1]; g.fillRect(RAND + x, Y(0), breit + .3, Y(mi) - Y(0)); }
    }
  } else {
    g.strokeStyle = F.gas; g.beginPath(); let an = false; const st = Math.max(1, Math.floor(n / px));
    for (let i = von; i <= bis; i += st) { const v = a[i] * k; if (v !== v) { an = false; continue; } an ? g.lineTo(X(i), Y(v)) : g.moveTo(X(i), Y(v)); an = true; }
    g.stroke();
  }
  if (D.cur != null && D.cur >= von && D.cur <= bis) { g.strokeStyle = F.ink; g.lineWidth = 1; g.beginPath(); g.moveTo(X(D.cur), 0); g.lineTo(X(D.cur), H); g.stroke(); }
}
function strecke(F) {
  const { g, w, h } = flaeche('spur'), { lat, lon, along, n } = D.r;
  let a = 90, b = -90, c = 180, d = -180;
  for (let i = 0; i < n; i++) if (lat[i] === lat[i]) { a = Math.min(a, lat[i]); b = Math.max(b, lat[i]); c = Math.min(c, lon[i]); d = Math.max(d, lon[i]); }
  if (b < a) { g.fillStyle = F.leise; g.fillText('Keine GPS-Daten', 0, 20); return; }
  const q = Math.cos((a + b) / 2 * Math.PI / 180), k = Math.min((w - 32) / Math.max((d - c) * q, 1e-4), (h - 32) / Math.max(b - a, 1e-4));
  const X = i => w / 2 + (lon[i] - (c + d) / 2) * q * k, Y = i => h / 2 - (lat[i] - (a + b) / 2) * k;
  const st = Math.max(1, Math.floor(n / 6000));
  // Bremsen und Gas zuletzt, damit sie nicht überdeckt werden
  for (const [col, br, ok] of [[F.mitte, 3, () => true], [F.gas, 5, i => along[i] > 1], [F.brems, 5, i => along[i] < -1]]) {
    g.strokeStyle = col; g.lineWidth = br; g.beginPath();
    for (let i = 0; i + st < n; i += st) if (lat[i] === lat[i] && lat[i + st] === lat[i + st] && ok(i)) { g.moveTo(X(i), Y(i)); g.lineTo(X(i + st), Y(i + st)); }
    g.stroke();
  }
  const punkt = (i, r, f) => { g.beginPath(); g.arc(X(i), Y(i), r, 0, 7); g.fillStyle = f; g.fill(); g.lineWidth = 2; g.strokeStyle = F.bg; g.stroke(); };
  const s = lat.findIndex(x => x === x); punkt(s, 6, F.ink); g.fillStyle = F.ink; g.textAlign = X(s) > w - 60 ? 'right' : 'left'; g.fillText('Start', X(s) + (X(s) > w - 60 ? -11 : 11), Y(s) + 4);
  if (D.cur != null && lat[D.cur] === lat[D.cur]) punkt(D.cur, 9, F.ink);
}
function kreis(F) {
  const { g, w, h } = flaeche('gg'), r = D.r, R = h / 2 - 20; let M = 6.5;
  for (let i = 0; i < r.n; i++) if (r.v[i] > 1) M = Math.max(M, Math.min(12, Math.abs(r.along[i]), 12), Math.min(12, Math.abs(r.alat[i])));
  g.strokeStyle = F.linie; for (const x of [2, 4, 6]) { g.beginPath(); g.arc(w / 2, h / 2, x / M * R, 0, 7); g.stroke(); }
  g.fillStyle = F.ink; g.globalAlpha = .3; const st = Math.max(1, Math.floor(r.n / 8000));
  for (let i = 0; i < r.n; i += st) if (r.v[i] > 1) { g.beginPath(); g.arc(w / 2 + r.alat[i] / M * R, h / 2 - r.along[i] / M * R, 2, 0, 7); g.fill(); }
  g.globalAlpha = 1; g.fillStyle = F.leise; g.textAlign = 'center'; g.fillText('Gas', w / 2, 13); g.fillText('Bremsen', w / 2, h - 5);
  g.textAlign = 'right'; g.fillText('links', w / 2 - R - 6, h / 2 + 4); g.textAlign = 'left'; g.fillText('rechts', w / 2 + R + 6, h / 2 + 4);
}
function zeichne(nurCursor) {
  if (!D || $('det').hidden) return;
  const F = {}; for (const n of ['bg', 'ink', 'leise', 'linie', 'gas', 'brems', 'mitte']) F[n] = farbe(n);
  const r = D.r, i = D.cur, z = (x, k = 1, n = 1) => x === x ? (x * k).toFixed(n).replace('-', '−') : '–';
  verlauf('vc', r.v, KMH, F); verlauf('lc', r.along, 1, F, true); verlauf('qc', r.alat, 1, F, true); strecke(F); if (nurCursor !== true) kreis(F);
  $('cinfo').textContent = i == null ? 'Mit dem Finger über die Kurve fahren' : `Zeitpunkt ${zeit(i / r.hz)}`;
  $('cv').textContent = i == null ? '' : z(r.v[i], KMH, 0); $('cl').textContent = i == null ? '' : z(r.along[i]); $('cq').textContent = i == null ? '' : z(r.alat[i]);
}
let bild = 0;
for (const id of ['vc', 'lc', 'qc']) for (const ev of ['pointerdown', 'pointermove']) $(id).addEventListener(ev, e => {
  const b = $(id).getBoundingClientRect(), u = (e.clientX - b.left - RAND) / (b.width - RAND);
  D.cur = Math.round(D.von + Math.min(1, Math.max(0, u)) * (D.bis - D.von));
  cancelAnimationFrame(bild); bild = requestAnimationFrame(() => zeichne(true));
});
addEventListener('resize', zeichne); matchMedia('(prefers-color-scheme:dark)').addEventListener('change', zeichne);

// ---------- Export ----------
async function teile(inhalt, endung, typ) {
  const d = new Date(D.f.id), p = x => String(x).padStart(2, '0');
  const n = D.demo ? `beispielfahrt.${endung}` : `fahrt_${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}.${endung}`;
  const f = new File([inhalt], n, { type: typ });
  if (navigator.canShare?.({ files: [f] })) try { return await navigator.share({ files: [f] }); } catch (e) { if (e.name === 'AbortError') return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(f); a.download = n; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
$('csv').onclick = () => {
  const r = D.r, z = ['zeit_s,lat,lon,tempo_kmh,laengs_ms2,quer_ms2'], x = (v, n) => v === v ? v.toFixed(n) : '';
  for (let i = 0; i < r.n; i++) z.push([(i / r.hz).toFixed(1), x(r.lat[i], 6), x(r.lon[i], 6), x(r.v[i] * KMH, 1), x(r.along[i], 2), x(r.alat[i], 2)].join());
  teile(z.join('\n'), 'csv', 'text/csv');
};
$('raw').onclick = () => teile(JSON.stringify({ start: D.demo ? null : new Date(D.f.id).toISOString(),
  spalten: { m: ['t_ms', 'ax', 'ay', 'az', 'gx', 'gy', 'gz', 'drehrate_grad_s'], g: ['t_ms', 'lat', 'lon', 'genauigkeit_m', 'tempo_ms', 'kurs_grad', 'hoehe_m'] }, ...D.roh }), 'json', 'application/json');

// ---------- Bedienung ----------
$('start').onclick = starte; $('stopp').onclick = stoppe;
$('zurueck').onclick = () => { D = null; heim(); };
$('demo').onclick = () => zeigeFahrt({ id: Date.now() }, Fahrt.beispiel(), true);
$('liste').onclick = e => { const b = e.target.closest('[data-id]'); if (b) oeffne(+b.dataset.id); };
$('wahl').onclick = e => { const b = e.target.closest('[data-art]'); if (b) { D.art = b.dataset.art; D.mehr = false; manoever(); } };
$('evs').onclick = e => {
  if (e.target.closest('[data-mehr]')) { D.mehr = true; return manoever(); }
  const b = e.target.closest('[data-ev]'); if (!b) return;
  const v = D.r.ereignisse[b.dataset.ev]; D.cur = Math.round((v.s + v.e) / 2); fenster(v.s - 80, v.e + 80);
  $('spur').scrollIntoView();
};
$('ganz').onclick = () => { D.cur = null; fenster(0, D.r.n - 1); };
$('umb').onclick = async () => { const n = prompt('Name der Fahrt', nameVon(D.f)); if (n == null) return; D.f.name = n.trim(); await speichere(D.f); $('dname').textContent = nameVon(D.f); };
$('weg').onclick = async () => { if (confirm('Diese Fahrt endgültig löschen?')) { await loesche(D.f.id); D = null; heim(); } };
$('install').hidden = !(/iPhone|iPad/.test(navigator.userAgent) && !navigator.standalone);
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
heim();
