// Illustration only. No measurement of peers or file transfers.
(() => {
  "use strict";
  const c = document.querySelector("canvas"),
    ctx = c.getContext("2d");
  if (!ctx) return;
  const pi = Math.PI,
    s = Math.sin,
    co = Math.cos;
  let scale = 1;
  function size() {
    scale = (Math.min(devicePixelRatio || 1, 2) * c.clientWidth) / 650;
    c.width = 650 * scale;
    c.height = 500 * scale;
    draw(0);
  }
  function draw(time) {
    let t = time * 0.00022;
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    ctx.clearRect(0, 0, 650, 500);
    ctx.save();
    ctx.translate(330, 245);
    function dot(x, y, r, color) {
      ctx.beginPath();
      ctx.arc(x, y, r, 0, 2 * pi);
      ctx.fillStyle = color;
      ctx.fill();
    }
    function arc(rx, ry, rot, start, end, color, width = 1) {
      ctx.beginPath();
      ctx.ellipse(0, 0, rx, ry, rot, start, end);
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.stroke();
    }
    for (let i = 0; i < 120; i++) {
      let a = (i * 2 * pi) / 120;
      ctx.save();
      ctx.rotate(a);
      ctx.fillStyle = "#9fb7ef66";
      ctx.fillRect(180, 0, i % 5 ? 3 : 7, 1);
      ctx.restore();
    }
    arc(170, 170, 0, 0, pi * 2, "#99bfff66");
    arc(194, 194, 0, -0.36, 1.14, "#95acff77");
    arc(194, 194, 0, 2.85, 4.48, "#95acff77");
    const glow = ctx.createRadialGradient(0, 0, 10, 0, 0, 173);
    glow.addColorStop(0, "#799bff40");
    glow.addColorStop(0.73, "#b5d7ff65");
    glow.addColorStop(1, "#edf6ff00");
    dot(0, 0, 174, glow);
    for (let i = 0; i < 3; i++) {
      let rot = [-0.36, 0.43, -0.05][i];
      arc(247 - i * 9, 77 + i * 13, rot, 0, pi * 2, "#85a6ff77", 1.1);
    }
    ctx.save();
    ctx.rotate(-0.34);
    for (let j = 0; j < 74; j++) {
      const p = ((j + 0.5) / 74) * pi,
        rr = s(p),
        y = co(p),
        count = Math.ceil(152 * rr);
      for (let i = 0; i < count; i++) {
        const a = (i * 2 * pi) / count + t,
          xx = co(a) * rr,
          z = s(a) * rr,
          h = 3 * a + 4 * p + t * 2,
          warp = 1 + 0.062 * s(h) * rr + 0.036 * co(5 * p - t),
          x = xx * 146 * warp,
          yy = (y * 0.965 - z * 0.26) * 146 * warp + 4 * s(5 * a + 2 * p + t) * rr,
          zz = y * 0.26 + z * 0.965,
          b = 0.5 + zz * 0.5;
        let shade =
          zz < -0.1 ? "#8cabff55" : b > 0.76 ? (s(a * 3 + p * 7 + t) > 0 ? "#1b3bf5" : "#0c6efa") : "#3960ffb5";
        dot(x, yy, 0.62 + 0.83 * b * b + 0.25 * co(5 * p + t), shade);
      }
    }
    ctx.restore();
    for (let i = 0; i < 3; i++) {
      let rot = [-0.36, 0.43, -0.05][i],
        a = t * (i + 1) * 0.95 + i * 2.14,
        rx = 247 - i * 9,
        ry = 77 + i * 13;
      ctx.save();
      ctx.rotate(rot);
      arc(rx, ry, 0, a - 0.76, a, "#335dff99", 1.3);
      let x = co(a) * rx,
        y = s(a) * ry;
      dot(x, y, 8, "#4772ff24");
      dot(x, y, 3.4, "#2448ff");
      ctx.restore();
    }
    for (const [x, y, u, v] of [
      [-194, -115, -106, -69],
      [-226, 100, -112, 55],
      [222, 0, 111, 0],
    ]) {
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(u, v);
      ctx.strokeStyle = "#416bff";
      ctx.lineWidth = 1.2;
      ctx.stroke();
      let f = (time * 0.00038) % 1;
      if (x > 0) f = 1 - f;
      dot(x + (u - x) * f, y + (v - y) * f, 3.5, "#1744ff");
      dot(u, v, 6, "white");
      dot(u, v, 3.5, "#2948ff");
    }
    ctx.restore();
  }

  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  let prev = 0,
    frame,
    visible = false;
  function tick(time) {
    if (time - prev > 48) {
      draw(time);
      prev = time;
    }
    frame = requestAnimationFrame(tick);
  }
  function update() {
    cancelAnimationFrame(frame);
    if (visible && !motion.matches) frame = requestAnimationFrame(tick);
    else draw(0);
  }
  size();
  window.addEventListener("resize", size);
  motion.addEventListener("change", update);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    update();
  }).observe(c);
})();
