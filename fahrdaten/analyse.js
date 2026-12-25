// Auswertung einer Fahrt. Läuft im Browser und in Node (siehe test.js).
//
// Rohdaten:  m = [[t, ax,ay,az, gx,gy,gz, dreh], ...]  Bewegungssensor, ~20 Hz
//            g = [[t, lat, lon, genauigkeit, tempo|null, kurs|null, höhe|null], ...]  GPS, ~1 Hz
//            t in ms seit Start, a = Beschleunigung ohne Schwerkraft (m/s²), g = Schwerkraft
//
// Das Handy darf beliebig (aber fest) montiert sein: "unten" kommt aus der Schwerkraft,
// "vorne" aus dem Vergleich der Sensorwerte mit der Tempo- und Kursänderung im GPS.
(function (root) {
  const HZ = 10, G = 9.81, RAD = Math.PI / 180;
  // Orientierungswerte in m/s²: [mittel ab, stark ab]
  const STUFEN = { brems: [2.5, 4], gas: [2, 3], kurve: [2.5, 4] };

  const hav = (a, b, c, d) => {
    const x = Math.sin((c - a) * RAD / 2) ** 2 +
      Math.cos(a * RAD) * Math.cos(c * RAD) * Math.sin((d - b) * RAD / 2) ** 2;
    return 12742000 * Math.asin(Math.sqrt(x));
  };
  const median = a => { const s = [...a].sort((x, y) => x - y); return s[s.length >> 1]; };
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const norm = a => { const l = Math.hypot(...a) || 1; return a.map(x => x / l); };

  // Gleitender Mittelwert über ±r Werte, NaN wird ausgelassen
  function glatt(a, r) {
    const n = a.length, out = new Float64Array(n);
    let s = 0, c = 0;
    const add = (i, k) => { if (i >= 0 && i < n && a[i] === a[i]) { s += k * a[i]; c += k; } };
    for (let i = 0; i < r; i++) add(i, 1);
    for (let i = 0; i < n; i++) {
      add(i + r, 1); add(i - r - 1, -1);
      out[i] = c && a[i] === a[i] ? s / c : NaN;
    }
    return out;
  }

  function gpsAufbereiten(roh) {
    const g = [];
    let kurs = null;
    for (const p of roh) {
      if (p[3] > 50) continue;
      const v = g[g.length - 1];
      if (v && p[0] <= v.t) continue;
      let tempo = p[4], k = p[5];
      const d = v ? hav(v.lat, v.lon, p[1], p[2]) : 0;
      if (tempo == null || tempo < 0) tempo = v ? d / ((p[0] - v.t) / 1000) : 0;
      if (k == null || k < 0 || k !== k || tempo < 2) k = null;
      if (k != null) kurs = kurs == null ? k : kurs + (((k - kurs) % 360) + 540) % 360 - 180;
      g.push({ t: p[0], lat: p[1], lon: p[2], v: tempo, kurs });
    }
    let erster = g.find(p => p.kurs != null);
    for (const p of g) if (p.kurs == null) p.kurs = erster ? erster.kurs : 0;
    return g;
  }

  // GPS auf das 10-Hz-Raster legen; Lücken über 5 s bleiben NaN
  function raster(g, n, versatz) {
    const f = { v: 0, kurs: 0, lat: 0, lon: 0 };
    for (const k in f) f[k] = new Float64Array(n).fill(NaN);
    let j = 0;
    for (let i = 0; i < n; i++) {
      const t = i * 1000 / HZ + versatz;
      while (j < g.length - 2 && g[j + 1].t < t) j++;
      const a = g[j], b = g[j + 1];
      if (!b || t < a.t || t > b.t || b.t - a.t > 5000) continue;
      const u = (t - a.t) / (b.t - a.t);
      for (const k in f) f[k][i] = a[k] + u * (b[k] - a[k]);
    }
    return f;
  }

  function gpsBeschl(f, n) {
    const l = new Float64Array(n).fill(NaN), q = new Float64Array(n).fill(NaN);
    for (let i = HZ; i < n - HZ; i++) {
      l[i] = (f.v[i + HZ] - f.v[i - HZ]) / 2;
      q[i] = f.v[i] > 3 ? f.v[i] * (f.kurs[i + HZ] - f.kurs[i - HZ]) * RAD / 2 : 0;
    }
    return { l, q };
  }

  // Dreht (und spiegelt nötigenfalls) die Sensorebene so, dass sie zum GPS passt.
  function passe(h1, h2, gl, gq) {
    let n = 0, m = [0, 0, 0, 0];
    const ok = i => h1[i] === h1[i] && gl[i] === gl[i] && gq[i] === gq[i];
    for (let i = 0; i < gl.length; i++) if (ok(i)) { n++; m[0] += h1[i]; m[1] += h2[i]; m[2] += gl[i]; m[3] += gq[i]; }
    if (n < 300) return null;
    m = m.map(x => x / n);
    let rr = 0, ri = 0, sr = 0, si = 0, hh = 0, gg = 0;
    for (let i = 0; i < gl.length; i++) if (ok(i)) {
      const a = h1[i] - m[0], b = h2[i] - m[1], c = gl[i] - m[2], d = gq[i] - m[3];
      rr += c * a + d * b; ri += d * a - c * b;
      sr += c * a - d * b; si += d * a + c * b;
      hh += a * a + b * b; gg += c * c + d * d;
    }
    const spiegel = Math.hypot(sr, si) > Math.hypot(rr, ri), k = spiegel ? -1 : 1;
    const x = spiegel ? sr : rr, y = spiegel ? si : ri, l = Math.hypot(x, y) || 1;
    const co = x / l, s = y / l;
    return {
      guete: l / Math.sqrt(hh * gg || 1), streuung: Math.sqrt(gg / n),
      dreh: (a, b) => {
        a -= m[0]; b = (b - m[1]) * k;
        return [co * a - s * b + m[2], s * a + co * b + m[3]];
      }
    };
  }

  function ereignisse(a, v, art, vorz) {
    const [mittel, stark] = STUFEN[art], out = [], n = a.length;
    let i = 0;
    while (i < n) {
      if (!(vorz * a[i] > 1)) { i++; continue; }
      let s = i, e = i;
      while (s > 0 && vorz * a[s - 1] > 0.5) s--;
      while (e < n - 1 && vorz * a[e + 1] > 0.5) e++;
      i = e + 1;
      let max = 0, weg = 0, sum = 0, ruck = 0, vmax = 0;
      for (let k = s; k <= e; k++) {
        max = Math.max(max, vorz * a[k]); sum += vorz * a[k];
        if (v[k] === v[k]) { weg += v[k] / HZ; vmax = Math.max(vmax, v[k]); }
        if (k - 3 >= s) ruck = Math.max(ruck, Math.abs(a[k] - a[k - 3]) / 0.3);
      }
      const dauer = (e - s + 1) / HZ;
      if (max < 1.5 || dauer < 0.5 || !(vmax > 1.4)) continue;
      out.push({
        art, s, e, t: s / HZ, dauer, max, mittel: sum / (e - s + 1), weg, ruck,
        v0: v[s], v1: v[e], stufe: max >= stark ? 2 : max >= mittel ? 1 : 0,
        seite: art === 'kurve' ? (vorz > 0 ? 'rechts' : 'links') : ''
      });
    }
    return out;
  }

  // Schnellster Sprint aus dem Stand auf ziel (m/s)
  function sprint(v, ziel) {
    let start = -1, best = null;
    for (let i = 0; i < v.length; i++) {
      if (!(v[i] === v[i])) start = -1;
      else if (v[i] < 0.5) start = i;
      else if (start >= 0 && v[i] >= ziel) {
        const d = (i - start) / HZ;
        if (d < 60 && (best == null || d < best)) best = d;
        start = -1;
      }
    }
    return best;
  }

  function analyse(roh) {
    const g = gpsAufbereiten(roh.g), m = roh.m, hinweise = [];
    const ende = Math.max(m.length ? m[m.length - 1][0] : 0, g.length ? g[g.length - 1].t : 0);
    const n = Math.floor(ende / 1000 * HZ) + 1;
    let f = raster(g, n, 0), gb = gpsBeschl(f, n);
    let along = gb.l, alat = gb.q, quelle = 'gps', guete = null, versatz = 0;

    if (m.length > 200) {
      const schritt = Math.ceil(m.length / 4000), probe = m.filter((_, i) => i % schritt === 0);
      const unten = norm([4, 5, 6].map(k => median(probe.map(r => r[k]))));
      const schief = probe.filter(r => dot(norm(r.slice(4, 7)), unten) < Math.cos(25 * RAD)).length / probe.length;
      if (schief > 0.1) hinweise.push('Das Handy wurde während der Fahrt bewegt. Die Kräfte sind darum ungenau.');
      const e1 = norm(cross(unten, Math.abs(unten[0]) < 0.8 ? [1, 0, 0] : [0, 1, 0])), e2 = cross(unten, e1);
      const h1 = new Float64Array(n), h2 = new Float64Array(n), c = new Uint16Array(n);
      for (const r of m) {
        const i = Math.min(n - 1, Math.floor(r[0] / 1000 * HZ)), a = [r[1], r[2], r[3]];
        h1[i] += dot(a, e1); h2[i] += dot(a, e2); c[i]++;
      }
      for (let i = 0; i < n; i++) { h1[i] = c[i] ? h1[i] / c[i] : NaN; h2[i] = c[i] ? h2[i] / c[i] : NaN; }
      // Einzelne leere Rasterfelder (Sensor-Jitter) schliessen
      for (const h of [h1, h2]) for (let i = 1; i < n; i++) if (!c[i] && c[i - 1]) h[i] = h[i - 1];
      // Das GPS-Tempo hinkt nach: Versatz mit der besten Übereinstimmung suchen
      const w1 = glatt(h1, HZ), w2 = glatt(h2, HZ);
      let best = null;
      for (let vs = 0; vs <= 2500; vs += 100) {
        const ff = raster(g, n, vs), b = gpsBeschl(ff, n), p = passe(w1, w2, b.l, b.q);
        if (p && (!best || p.guete > best.p.guete)) best = { p, vs, ff, b };
      }
      if (best && best.p.streuung > 0.25 && best.p.guete > 0.6) {
        f = best.ff; gb = best.b; versatz = best.vs; guete = best.p.guete; quelle = 'sensor';
        const s1 = glatt(h1, 2), s2 = glatt(h2, 2);
        along = new Float64Array(n); alat = new Float64Array(n);
        for (let i = 0; i < n; i++) {
          const [l, q] = best.p.dreh(s1[i], s2[i]);
          along[i] = l === l ? l : gb.l[i]; alat[i] = q === q ? q : gb.q[i];
        }
      } else hinweise.push('Sensor und GPS passen nicht zusammen (Fahrt zu kurz oder Handy lose). Die Kräfte stammen nur aus dem GPS, kurze Spitzen fehlen.');
    } else hinweise.push('Keine Bewegungssensor-Daten. Die Kräfte stammen nur aus dem GPS, kurze Spitzen fehlen.');

    let luecke = 0;
    for (let i = 1; i < g.length; i++) if (g[i].t - g[i - 1].t > 5000) luecke += (g[i].t - g[i - 1].t) / 1000;
    if (luecke) hinweise.push(`GPS-Unterbruch von insgesamt ${Math.round(luecke)} s (Tunnel, Display gesperrt oder andere App).`);

    let weg = 0, stand = 0, gueltig = 0;
    const zonen = [0, 0, 0, 0, 0];
    for (let i = 0; i < n; i++) {
      const v = f.v[i]; if (v !== v) continue;
      gueltig++;
      if (v < 0.8) { stand++; continue; }
      weg += v / HZ;
      const k = v * 3.6; zonen[k < 30 ? 0 : k < 50 ? 1 : k < 80 ? 2 : k < 100 ? 3 : 4]++;
    }
    const fahr = gueltig - stand;
    const ev = [...ereignisse(along, f.v, 'brems', -1), ...ereignisse(along, f.v, 'gas', 1),
      ...ereignisse(alat, f.v, 'kurve', 1), ...ereignisse(alat, f.v, 'kurve', -1)].sort((a, b) => a.s - b.s);
    const maxVon = art => ev.reduce((x, e) => e.art === art ? Math.max(x, e.max) : x, 0);
    const vmax = g.reduce((x, p) => Math.max(x, p.v), 0);
    return {
      hz: HZ, n, v: f.v, lat: f.lat, lon: f.lon, along, alat, ereignisse: ev, hinweise, quelle, guete, versatz,
      stat: {
        dauer: ende / 1000, weg, vmax, vschnitt: fahr ? weg / (fahr / HZ) : 0, stand: stand / HZ,
        zonen: zonen.map(z => fahr ? z / fahr : 0),
        maxBrems: maxVon('brems'), maxGas: maxVon('gas'), maxKurve: maxVon('kurve'),
        auf50: sprint(f.v, 50 / 3.6), auf100: sprint(f.v, 100 / 3.6)
      }
    };
  }

  // Künstliche Fahrt mit bekannten Werten: für Tests und die Beispielfahrt.
  function beispiel({ vorzeichen = 1, gpsVersatz = 800, montage = [0.5, -0.9, 0.7] } = {}) {
    let s = 7; const z = () => { s = (s * 16807) % 2147483647; return s / 2147483647 - 0.5; };
    // [Dauer s, Längs m/s², Quer m/s² (rechts +)]
    const plan = [[6, 0, 0], [7, 2, 0], [12, 0, 0], [4, 0, 2.8], [8, 0, 0], [5, -1.8, 0], [4, 0, -3], [5, 1.8, 0], [15, 0, 0],
      [2.8, -5, 0], [5, 0, 0], [8, 1.5, 0], [6, 1.2, 0], [20, 0, 0], [6, 0, 1.9], [10, 0, 0], [4, -3, 0], [10, 0, 0], [5, 0, -4.4],
      [12, 0, 0], [5, -1.7, 0], [30, 0, 0]];
    const [A, B, C] = montage, c = Math.cos, q = Math.sin;
    const R = [[c(A) * c(B), c(A) * q(B) * q(C) - q(A) * c(C), c(A) * q(B) * c(C) + q(A) * q(C)],
      [q(A) * c(B), q(A) * q(B) * q(C) + c(A) * c(C), q(A) * q(B) * c(C) - c(A) * q(C)], [-q(B), c(B) * q(C), c(B) * c(C)]];
    const dreh = x => R.map(r => vorzeichen * dot(r, x));
    const m = [], g = [], spur = [];
    let v = 0, k = 40, x = 0, y = 0, t = 0, l = 0, w = 0;
    for (const [d, al, aq] of plan) for (let i = 0; i < d * 20; i++) {
      l += (al - l) * 0.25; w += (aq - w) * 0.2;
      v = Math.max(0, v + l * 0.05); if (v === 0 && l < 0) l = 0;
      if (v > 1) k += w / v / RAD * 0.05;
      x += v * q(k * RAD) * 0.05; y += v * c(k * RAD) * 0.05;
      const ruettel = v > 0 ? 0.8 : 0.1;
      m.push([t, ...dreh([l + ruettel * z(), -w + ruettel * z(), ruettel * z()]), ...dreh([0, 0, 9.81]), 0]);
      spur.push([v, k, x, y]);
      if (t % 1000 === 0) {
        const p = spur[Math.max(0, spur.length - 1 - gpsVersatz / 50)];
        g.push([t, 47 + p[3] / 111195, 8 + p[2] / (111195 * c(47 * RAD)), 5, Math.max(0, p[0] + 0.1 * z()), ((p[1] % 360) + 360) % 360, 400]);
      }
      t += 50;
    }
    return { m, g };
  }

  root.Fahrt = { analyse, beispiel, STUFEN, G, hav };
  if (typeof module !== 'undefined') module.exports = root.Fahrt;
})(typeof window !== 'undefined' ? window : globalThis);
