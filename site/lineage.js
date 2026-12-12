// Decorative meshes illustrate the sequence, not the topology or size of a model.
(() => {
  "use strict";
  const canvas = document.getElementById("evolution");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const controls = document.getElementById("generations");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const tau = Math.PI * 2;
  const { sin, cos, sqrt } = Math;
  let visible = false,
    tick = 0,
    frame,
    previous = 0;
  const shapes = [];

  function mesh(kind) {
    const points = [],
      edges = [];
    if (kind === 0) {
      for (let i = 0; i < 64; i++) {
        const xyz = [i % 4, (i >> 2) & 3, i >> 4];
        points.push(xyz.map((x) => (x - 1.5) * 0.37));
        xyz.forEach((v, axis) => {
          if (v) edges.push([i, i - 4 ** axis]);
        });
      }
    } else if (kind === 1) {
      for (let layer = -2; layer <= 2; layer++) {
        for (let i = 0; i < 12; i++) {
          const a = (tau * (i + 0.3 * layer)) / 12;
          const r = 0.94 - 0.095 * layer ** 2;
          const n = points.length;
          points.push([layer * 0.45, r * sin(a), r * cos(a)]);
          edges.push([n, i === 11 ? n - 11 : n + 1]);
          if (layer > -2) for (const j of [-2, 0, 2]) edges.push([n, n - i - 12 + ((i + 12 + j) % 12)]);
        }
      }
    } else {
      // Fibonacci sphere with short links between neighbours.
      for (let i = 0; i < 155; i++) {
        const y = ((i + 0.5) / 155) * 2 - 1,
          r = sqrt(1 - y * y),
          a = i * 2.399963;
        const p = [r * sin(a), y, r * cos(a)];
        points.forEach(([x, y, z], j) => {
          if ((x - p[0]) ** 2 + (y - p[1]) ** 2 + (z - p[2]) ** 2 < 0.108) edges.push([i, j]);
        });
        points.push(p);
      }
    }
    return { points, edges };
  }
  for (let i = 0; i < 3; i++) shapes.push(mesh(i));

  function glow(x, y, r, color, opacity) {
    const g = ctx.createRadialGradient(x, y, 0, x, y, r);
    g.addColorStop(0, color);
    g.addColorStop(1, color + "00");
    ctx.globalAlpha = opacity;
    ctx.fillStyle = g;
    ctx.fillRect(x - r, y - r, r * 2, r * 2);
  }

  function drawModel(kind, x, y, radius, color, selected, dark) {
    const { points, edges } = shapes[kind];
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(kind === 1 ? -0.32 : 0.08);
    const a = kind === 1 ? 0.27 + 0.1 * sin(tick) : kind === 0 ? 0.72 + 0.19 * sin(tick * 0.5) : 0.7 + tick * 0.18;
    const b = kind === 0 ? -0.5 : -0.3;
    const screen = points.map(([x, y, z]) => {
      const d = z * cos(a) - x * sin(a);
      return [radius * (x * cos(a) + z * sin(a)), radius * (y * cos(b) - d * sin(b)), d * cos(b) + y * sin(b)];
    });
    glow(0, 0, radius * 1.48, color, selected ? 0.34 : 0.19);
    ctx.strokeStyle = color;
    ctx.lineWidth = kind === 0 ? 1 : 0.85;
    for (const [i, j] of edges) {
      const [x, y, z] = screen[i],
        q = screen[j];
      ctx.globalAlpha = (kind === 0 ? 0.52 : 0.38) + (z + q) * 0.15;
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(q[0], q[1]);
      ctx.stroke();
    }
    if (selected) {
      ctx.rotate(tick * 0.18);
      ctx.globalAlpha = 0.5;
      ctx.lineWidth = 1;
      ctx.setLineDash([2, 5]);
      ctx.beginPath();
      ctx.arc(0, 0, radius * 1.25, 0, tau);
      ctx.stroke();
      ctx.setLineDash([]);
      for (let i = 0; i < 3; i++) {
        ctx.rotate(tau / 3);
        ctx.beginPath();
        ctx.arc(0, 0, radius * 1.34, 0, 0.5);
        ctx.stroke();
      }
      ctx.rotate(-tick * 0.18);
    }
    screen.forEach(([x, y, z], i) => {
      const size = 0.92 + z * 0.48 + (i % 7 === 0 ? 0.85 : 0);
      if (i % 4 === 0) glow(x, y, Math.min(5, radius * 0.1), color, 0.55);
      ctx.globalAlpha = 0.8 + z * 0.2;
      ctx.fillStyle = dark && i % 3 === 0 ? "#ffffff" : color;
      ctx.beginPath();
      ctx.arc(x, y, size, 0, tau);
      ctx.fill();
    });
    ctx.restore();
  }

  function paint() {
    const w = canvas.clientWidth,
      h = canvas.clientHeight;
    if (!w || !h) return;
    const dpr = Math.min(devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const list = [...controls.querySelectorAll("button")];
    if (!list.length) return;
    const dark = document.documentElement.dataset.theme === "dark";
    const colors = dark ? ["#48f5e1", "#55acff", "#ba92ff"] : ["#008678", "#1367d7", "#7440dc"];
    const step = w / list.length,
      y = h * 0.5,
      r = Math.min(step * 0.265, h * 0.33);
    const gradient = ctx.createLinearGradient(0, 0, w, 0);
    list.forEach((el, i) => gradient.addColorStop((i + 0.5) / list.length, colors[+el.dataset.shape]));
    ctx.strokeStyle = gradient;
    for (let j = 0; j < 29 && list.length > 1; j++) {
      const start = step * 0.5,
        end = w - start;
      const wave = (u) =>
        y +
        r *
          (0.32 * sin(j * 3.4 + tick * 0.6) * sin(u * Math.PI) +
            0.13 * cos(u * tau * 1.5 + j * 0.22 + tick) +
            0.12 * sin(j * 7));
      ctx.beginPath();
      for (let i = 0; i < list.length - 1; i++) {
        for (let k = 0; k <= 48; k++) ctx.lineTo(start + (i + k / 48) * step, wave(k / 48));
      }
      ctx.globalAlpha = j % 8 ? 0.15 : 0.55;
      ctx.lineWidth = j % 8 ? 0.65 : 1;
      ctx.stroke();
      const x = start + (end - start) * ((tick * 0.09 + j * 0.618) % 1);
      ctx.fillStyle = dark ? "#e2ffff" : "#4744db";
      ctx.globalAlpha = 0.86;
      ctx.beginPath();
      ctx.arc(x, wave(((x - start) / step) % 1), j % 3 ? 0.9 : 1.6, 0, tau);
      ctx.fill();
    }
    list.forEach((el, i) => {
      const selected = el.getAttribute("aria-pressed") === "true";
      const kind = +el.dataset.shape;
      drawModel(kind, step * (i + 0.5), y, r * (selected ? 1.04 : 0.92), colors[kind], selected, dark);
    });
  }

  function animate(now) {
    if (now - previous >= 40) {
      tick += Math.min(now - previous, 100) / 1000;
      previous = now;
      paint();
    }
    frame = requestAnimationFrame(animate);
  }
  function refresh() {
    cancelAnimationFrame(frame);
    if (!visible || document.hidden) return;
    paint();
    if (!reduce.matches) frame = requestAnimationFrame(animate);
  }
  new ResizeObserver(refresh).observe(canvas);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    refresh();
  }).observe(canvas);
  new MutationObserver(refresh).observe(controls, { childList: true, subtree: true, attributes: true });
  new MutationObserver(refresh).observe(document.documentElement, { attributeFilter: ["data-theme"] });
  reduce.addEventListener("change", refresh);
  document.addEventListener("visibilitychange", refresh);
})();
