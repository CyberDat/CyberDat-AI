/* Threat Intelligence: a dotted globe with a beacon on each of the countries that data.places names: [name, share, lat, lon], the strongest first.
   Without places it is a globe and nothing else. The dots are land, no borders: Natural Earth 1:110m (public domain) through world-atlas 2.0.2
   (ISC, see assets/maps/NOTICE.md). LAND holds the distance from one point on land to the next on a spiral of 15000 points, base 36, z = 35 more. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, smooth, hash, CY, VI, RE, YE, TE, WH } = S;
  const ll = (la, lo) => {
    la *= Math.PI / 180;
    lo *= Math.PI / 180;
    return [Math.cos(la) * Math.sin(lo), Math.sin(la), -Math.cos(la) * Math.cos(lo)];
  };
  const LAND =
    'zl5d3d5355123a535538585885867811b15223531c1521c1c1711741431183117413112114313131414313153413131113341312213131311113241121112111212411211122111123112121213112111211121211211111112111111221211121212111111112111111211311111121211122121112121112111211112111221211121211111111111111111112231112121111112111211121211121111111112111211312212112111121111112121131111112111111223111212113111111211121223111212111111112121112122311121211111122121112122311111121112122314121121111111211121223111111211312231133113111111211312231133113111231112323112112113122313131131121121133231121121131431223113131311332313131131431132123112131135311111311311213113212313131135311123113131311353121131131311211321113131311353111113113131311321113111113113413112121113131311331131111131131121311213113112131135311212111311213113211131111131132213112131131121311331131121311311213113211131121311321231121311311213113211131121311322131121211131121311322131121311311213113311311331132111311331131121311321113113311322131121311311331132111311331132213113211131121311322131121311311331132213113311322131132111311213142111311331132213113221311213113221311331131121314221311213113221314211411213113221311331131121311322131121311322131431411213142111311331134131422131121311321113113314143142213113311322131422411331431131132111311213142213113314221314224143144131132111341314224113314413113221311331134131133113413113224113311341314221353113413113311341311322131134133113142213531132241441341314221314413413113311341311322414413413142213531134414413413113221314311331131431135311322414413221314413531133113144132213144131441322131431135314211131441322131422135442111314311323314211131441322131441353142213144132331422135413221314413531422135413233142111353142213144132331422135413221314221323314221354132331422132331132213113413233113221354132331132111323311322132341323311322132331132332322132331132332341323311322132331132213113413233113262341323323233233113233234132331132332331132213232332331132623413233232332331423323233233113233234132213113233233113262322132213232332331426232332331132332341323311323323311326232332332323323442332323326113233232213261132332713262323326232332322423323233261132332323326113233261132332323326232332322633232332713221323233283233252132332323328323323221521532332715332323328322132526332323327132332322132263221327153532332832332526832332251535323328322132521533232332853325262632213225153532213283233252158322132853323226832213262583221328533252158322132856232242853325358322158524258852132625623235852425358322132852425358521325125623235852425358323328562328856253583288524253585885623288524253583262856253585358583282652425125853526585352653524258323585242233585352658233526582652653322652623352653526582123526582312526323526582335265826582335265823352632332265823352425824258233526d26526236226582335242d2652629226d26322422b26d26526d26524229226d26322422b26762b26d26524229226d2632262b2674229226d2652422b26742292262b2652422922427422b262b2674229226d2b242292267422b262b2652422922422562b262b2625422472422b2b2422922625422b26247285422472422472443262452262562b26247244562472422416283262452284162b11624728562b2624162831162472856283262416284162b28416283262452284162832624142283262b2841628326245228562b262542283262b2444142283242247285422b24456283262b1184162b262b283262b28562b262b28562b262b283262b28562b2624728562b26256247262b2856247262b2443262b285624252624728562b262b247262b24456247262472443262b244b2425262b244562b262472425262b244b2425262472422326247244472425262b244b2472444724258247244b2425262472422b2472444724258247244b24724447242d2472444724252444724447247244472425622472444724724447242b224724447242524224724445224724447242652247244472472444724265224724447242b2247248522472444724265224724872472444724852247248724854472485224724872485224724872481444724852247248724854472487248144472485224724872481444724872472487248544724872481487248544724872481444724872494872c544724872c14872c9494872c5f2c9d489c5449c9dc9cmc9cmc9dc9cmc9dlcmc9cm759dlcm7rlyzk7rly7rly7qmyzkzkyzky7zdyzkzkyzkyl1xzkyzkzzjzkzzjzk';
  const land = (() => {
    const o = [];
    let i = 0,
      N = 15000;
    for (const ch of LAND) {
      if (ch === 'z') {
        i += 35;
        continue;
      }
      i += parseInt(ch, 36);
      const y = 1 - (2 * (i + 0.5)) / N,
        lo = ((i * 137.50776405) % 360) - 180;
      o.push([...ll((Math.asin(y) * 180) / Math.PI, lo), hash(i, 3)]);
    }
    return o;
  })();
  /** Position on the globe turned to longitude `middle`, in the coordinates of the stage. */
  const turned = (v, middle) => {
    const a = (middle * Math.PI) / 180,
      c = Math.cos(a),
      s = Math.sin(a);
    return [v[0] * c + v[2] * s, v[1], v[2] * c - v[0] * s];
  };
  /** The longitude in the middle of the picture: the one from which the countries are seen best, also at both ends of the sway. */
  const turn = (places, sway, tilt) => {
    let best = -42,
      most = -Infinity;
    if (!places.length) return best;
    for (let middle = -180; middle < 180; middle += 3) {
      let score = 0;
      for (const b of places) {
        let least = 1;
        for (const a of [-sway, 0, sway]) {
          const v = turned(b.at, middle + a);
          least = Math.min(least, v[1] * Math.sin(tilt) - v[2] * Math.cos(tilt) - 0.2);
        }
        score += Math.min(least, 0.3) * (least < 0 ? 3 : 1) * (1 + b.share / 100);
      }
      if (score > most + 1e-9) {
        most = score;
        best = middle;
      }
    }
    return best;
  };
  /** Where a label is when the end of its beam is at q. side: -1 left, 1 right, 0 above it. */
  const spot = (g, l, q) => {
    const x = l.side < 0 ? q[0] - 42 - l.w : l.side > 0 ? q[0] + 42 : q[0] - l.w / 2;
    return { x: clamp(x, g.low(), g.W - l.w - 6), y: q[1] + l.dy, w: l.w };
  };
  /** Labels that fit: the strongest country first, each beside its beam and clear of the others and of the text at every point of the sway. The rest have none. */
  const arrange = (g, places, middle, sway, tilt) => {
    const out = [],
      most = g.mode === 'phone' ? 2 : 4,
      ways = [-sway, -sway / 2, 0, sway / 2, sway];
    if (g.mode === 'tile' || !g.W) return out;
    const mx = g.mx;
    g.mx = 0;
    g.cam(0, tilt);
    const end = (b, a) => g.p(...turned(b.at, middle + a).map((z) => z * (1 + b.beam)));
    for (const b of places) {
      if (out.length >= most) break;
      const w = g.wide(b.text),
        side = end(b, 0)[0] < g.CX ? -1 : 1;
      if (-turned(b.at, middle)[2] * Math.cos(tilt) + b.at[1] * Math.sin(tilt) < 0.2) continue; // behind the globe
      const tries = [
        [side, -6],
        [side, -26],
        [side, 18],
        [side, -46],
        [0, -26],
        [0, -48],
        [side, 38],
        [-side, -6],
        [-side, -30],
      ];
      const good = tries.find(([s, dy]) =>
        ways.every((a) => {
          const q = end(b, a),
            l = { side: s, dy, w },
            r = spot(g, l, q),
            free = s < 0 ? r.x + w <= q[0] - 20 : s > 0 ? r.x >= q[0] + 20 : true;
          return (
            free &&
            r.y >= 18 &&
            r.y <= g.hh - 16 &&
            r.x >= g.low() &&
            r.x + w <= g.W - 5 &&
            out.every((o) => {
              const p = spot(g, o, end(o.b, a));
              return r.x > p.x + p.w + 12 || p.x > r.x + w + 12 || Math.abs(r.y - p.y) > 32;
            })
          );
        })
      );
      if (good) out.push({ b, w, side: good[0], dy: good[1] });
    }
    g.mx = mx;
    return out;
  };
  S.scenes.intelligence = (data) => {
    const most = Math.max(1, ...data.places.map((p) => p.share)),
      SWAY = 15,
      lats = data.places.map((p) => p.lat),
      // Seen from 30 degrees north as a rule, from further south when that is where the countries are.
      TILT = (clamp(lats.length ? (Math.min(...lats) + Math.max(...lats)) / 2 : 30, -30, 30) * Math.PI) / 180;
    // Strongest first; the beam is as high as the share.
    const B = data.places.map((p, i) => ({
      text: `${p.name} ${p.share.toFixed(1)}%`,
      at: ll(p.lat, p.lon),
      share: p.share,
      beam: 0.16 + 0.34 * Math.sqrt(p.share / most),
      col: i < 2 ? RE : YE,
    }));
    const middle = turn(B, SWAY, TILT);
    let labels = [];
    const O = [
      [1.34, 0.35, 0.2, 0.5, CY],
      [1.5, -0.5, 0.5, 0.36, VI],
      [1.24, 0.95, -0.3, 0.62, TE],
    ];
    const d = (g, t) => {
      const c = g.c,
        k = ease(t / 2.4),
        R = g.S,
        l0 = ((middle + Math.sin(t * 0.1) * SWAY - (1 - k) * 170) * Math.PI) / 180;
      g.dust(t);
      g.cam(0, TILT);
      const cl = Math.cos(l0),
        sl = Math.sin(l0),
        rot = (v) => [v[0] * cl + v[2] * sl, v[1], v[2] * cl - v[0] * sl],
        hor = -1 / g.F;
      const orbit = (o, front) => {
        const pt = (a) => {
          const x = Math.cos(a) * o[0],
            z = Math.sin(a) * o[0],
            y = z * Math.sin(o[1]) + x * Math.sin(o[2]);
          return g.p(x * Math.cos(o[2]), y, z * Math.cos(o[1]));
        };
        for (let i = 0; i < 120; i++) {
          const a = (i / 120) * TAU,
            q = pt(a);
          if (q[3] < 0 !== front) continue;
          const m = pt(a + 0.03);
          c.beginPath();
          c.moveTo(q[0], q[1]);
          c.lineTo(m[0], m[1]);
          g.st(o[4], (front ? 0.5 : 0.16) * k, 1.1);
        }
        const h = t * o[3] + o[0] * 9,
          q = pt(h);
        if (q[3] < 0 === front) {
          g.add();
          for (let i = 1; i < 26; i++) {
            const m = pt(h - i * 0.018);
            g.glow(m[0], m[1], 5 * (1 - i / 26), o[4], 0.35 * (1 - i / 26));
          }
          g.glow(q[0], q[1], 13, o[4], 1);
          g.over();
        }
      };
      let a = c.createRadialGradient(g.CX, g.CY, R * 0.92, g.CX, g.CY, R * 1.5);
      a.addColorStop(0, `rgba(0,190,255,${0.42 * k})`);
      a.addColorStop(0.35, `rgba(40,110,255,${0.13 * k})`);
      a.addColorStop(1, 'rgba(0,0,0,0)');
      c.fillStyle = a;
      c.fillRect(g.CX - R * 1.6, g.CY - R * 1.6, R * 3.2, R * 3.2);
      O.forEach((o) => orbit(o, false));
      a = c.createRadialGradient(g.CX - R * 0.4, g.CY - R * 0.55, R * 0.1, g.CX, g.CY, R * 1.03);
      a.addColorStop(0, '#12466a');
      a.addColorStop(0.55, '#0a2540');
      a.addColorStop(1, '#04101e');
      c.fillStyle = a;
      c.beginPath();
      c.arc(g.CX, g.CY, R * 1.014, 0, TAU);
      c.fill();
      g.st(CY, 0.75 * k, 1.4);
      c.beginPath();
      for (let m = 0; m < 12; m++)
        for (let i = 0, on = 0; i <= 40; i++) {
          const v = rot(ll(-80 + i * 4, m * 30)),
            q = g.p(...v);
          if (q[3] < hor) {
            on ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1]);
            on = 1;
          } else on = 0;
        }
      for (let m = -2; m < 3; m++)
        for (let i = 0, on = 0; i <= 72; i++) {
          const q = g.p(...rot(ll(m * 30, i * 5)));
          if (q[3] < hor) {
            on ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1]);
            on = 1;
          } else on = 0;
        }
      g.st(CY, 0.13, 1);
      const lv = [[], [], [], [], []];
      const ps = clamp(R / 190, 0.6, 1.5);
      for (const v of land) {
        const n = clamp(t * 0.9 - v[3] * 1.5);
        if (n <= 0) continue;
        const r = rot(v),
          q = g.p(r[0] * (1 + (1 - ease(n)) * 0.8), r[1] * (1 + (1 - ease(n)) * 0.8), r[2] * (1 + (1 - ease(n)) * 0.8));
        if (q[3] > hor) continue;
        const f = clamp(-q[3] * 1.15),
          w = 0.5 + 0.5 * Math.sin(t * 1.7 + v[3] * 60),
          i = Math.min(4, (f * 3.2 + w * 1.2) | 0);
        lv[i].push(q[0], q[1], (1.1 + f * 1.1) * ps);
      }
      lv.forEach((l, i) => {
        c.beginPath();
        for (let j = 0; j < l.length; j += 3) c.rect(l[j] - l[j + 2] / 2, l[j + 1] - l[j + 2] / 2, l[j + 2], l[j + 2]);
        g.fi(i > 3 ? '200,255,252' : '64,224,236', 0.4 + i * 0.15);
      });
      g.add();
      B.forEach((b, i) => {
        const s = ease((t - 1.9 - i * 0.35) / 0.9);
        if (s <= 0) return;
        const v = rot(b.at),
          q = g.p(...v);
        const f = smooth((hor - q[3]) * 4);
        if (f <= 0) return;
        const e = [-v[2], 0, v[0]],
          L = Math.hypot(e[0], e[2]) || 1;
        e[0] /= L;
        e[2] /= L;
        const n = [v[1] * e[2] - v[2] * e[1], v[2] * e[0] - v[0] * e[2], v[0] * e[1] - v[1] * e[0]];
        for (let w = 0; w < 3; w++) {
          const h = (t * 0.42 + w / 3 + i * 0.2) % 1,
            o = [];
          for (let j = 0; j <= 30; j++) {
            const a = (j / 30) * TAU,
              r = h * 0.26;
            o.push(g.p(...[0, 1, 2].map((z) => v[z] * 1.004 + (e[z] * Math.cos(a) + n[z] * Math.sin(a)) * r)));
          }
          g.path(o);
          g.st(b.col, (1 - h) * 0.85 * f, 1.5);
        }
        const top = g.p(...v.map((z) => z * (1 + b.beam * s))),
          gr = c.createLinearGradient(q[0], q[1], top[0], top[1]);
        gr.addColorStop(0, `rgba(${b.col},${0.95 * f})`);
        gr.addColorStop(1, `rgba(${b.col},${0.1 * f})`);
        c.strokeStyle = gr;
        c.lineCap = 'round';
        c.lineWidth = 7 * ps;
        c.globalAlpha = 0.28;
        c.beginPath();
        c.moveTo(q[0], q[1]);
        c.lineTo(top[0], top[1]);
        c.stroke();
        c.globalAlpha = 1;
        c.lineWidth = 2.4 * ps;
        c.stroke();
        g.glow(q[0], q[1], (20 + 4 * Math.sin(t * 4 + i)) * ps, b.col, f);
        g.glow(top[0], top[1], 9 * ps, WH, f);
      });
      g.over();
      O.forEach((o) => orbit(o, true));
      labels.forEach((l, i) => {
        const s = smooth((t - 2.7 - i * 0.35) / 0.5);
        if (s <= 0) return;
        const v = rot(l.b.at),
          f = smooth((hor - g.p(...v)[3]) * 4) * s;
        if (f < 0.02) return;
        const q = g.p(...v.map((z) => z * (1 + l.b.beam))),
          r = spot(g, l, q);
        g.path(l.side ? [q, [r.x + (l.side < 0 ? r.w + 8 : -8), r.y], [r.x + (l.side < 0 ? r.w : 0), r.y]] : [q, [clamp(q[0], r.x + 8, r.x + r.w - 8), r.y + 13]]);
        g.st(WH, 0.6 * f, 1);
        g.pill(l.b.text, r.x, r.y, l.b.col, f);
      });
    };
    d.place = (g) => {
      labels = [];
      g.F = 5;
      g.CX = g.ax;
      g.S = g.mode === 'tile' ? g.hh * 0.4 : g.mode === 'phone' ? g.hh * 0.36 : g.hh * 0.43;
      g.CY = g.hh * (g.mode === 'band' ? 0.6 : 0.56);
      labels = arrange(g, B, middle, SWAY, TILT);
      d.labels = labels;
    };
    return d;
  };
})();
