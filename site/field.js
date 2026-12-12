// Decorative light paths. Generations refer to the playground, never live node activity.
(() => {
  "use strict";
  const canvas = document.getElementById("neural-field");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const art = canvas.parentElement;
  const motion = document.getElementById("field-motion");
  const lineage = document.getElementById("lineage-select");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const tau = 2 * Math.PI;
  const sparks = Array.from({ length: 125 }, () => ({
    phase: Math.random() * tau, radius: 0.57 + Math.random() * 0.55,
    rate: 0.016 + Math.random() * 0.07, size: 0.4 + Math.random() * 0.85
  }));
  let width, height, frame, last = 0, clock = 0;
  let paused = reduced.matches, visible = false, dark, generation;
  const pointer = { x: 0, y: 0, tx: 0, ty: 0 };
  let pulse = null;

  function glow(x, y, r, power) {
    const halo = ctx.createRadialGradient(x, y, 0, x, y, r);
    halo.addColorStop(0, dark ? "#e6ffff" : "#1924fc");
    halo.addColorStop(.14, dark ? "#61ffff" : "#475dff");
    halo.addColorStop(.29, dark ? "#34e8ff55" : "#244aff40");
    halo.addColorStop(1, dark ? "#009eff00" : "#184bff00");
    ctx.globalAlpha = power;
    ctx.fillStyle = halo;
    ctx.fillRect(x - r, y - r, 2 * r, 2 * r);
  }

  function draw() {
    if (!width || !height) return;
    ctx.clearRect(0, 0, width, height);
    ctx.save();
    ctx.translate(width * .486 + pointer.x * width * .016, height * .484 + pointer.y * height * .028);
    const rx = width * .438, ry = height * .42;
    ctx.fillStyle = dark ? "#92efff" : "#334eff";
    for (const s of sparks) {
      const angle = s.phase + clock * s.rate;
      const x = Math.cos(angle) * rx * s.radius, y = Math.sin(angle) * ry * s.radius;
      ctx.globalAlpha = .42 + .36 * Math.sin(s.phase * 3 + clock * 1.6);
      ctx.fillRect(x, y, s.size, s.size);
    }
    // Project the inclined rings as ellipses. Only their foreground arcs cross the artwork.
    for (let i = 0; i <= generation; i++) {
      ctx.save();
      ctx.rotate([-.37, .27, -.15][i] + pointer.x * .07);
      const a = rx * [1, .89, .97][i], b = ry * [.52, .76, .44][i] + pointer.y * height * .044;
      const start = [.9, .28, 2.42][i] + clock * [.32, -.21, .41][i];
      ctx.lineWidth = .85;
      ctx.strokeStyle = dark ? "#64daff" : "#3a4ffe";
      ctx.globalAlpha = i === 2 ? .15 : .26;
      ctx.beginPath();
      ctx.ellipse(0, 0, a, b, 0, -.55, Math.PI + .58);
      ctx.stroke();
      for (let j = 0; j < 2; j++) {
        const angle = start + j * Math.PI;
        if (Math.sin(angle) < -.52) continue;
        for (let k = 0; k < 16; k++) {
          const t = angle - k * .018 * (i === 1 ? -1 : 1);
          ctx.globalAlpha = (1 - k / 16) * .78;
          ctx.beginPath();
          ctx.ellipse(0, 0, a, b, 0, t, t + .019);
          ctx.stroke();
        }
        glow(a * Math.cos(angle), b * Math.sin(angle), width * .015, .98);
      }
      ctx.restore();
    }
    ctx.restore();
    if (pulse) {
      const t = (clock - pulse.start) / .95;
      if (t >= 1) pulse = null;
      else {
        ctx.save();
        ctx.strokeStyle = dark ? "#73f6ff" : "#2842ff";
        ctx.globalAlpha = .65 * (1 - t);
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(pulse.x * width, pulse.y * height, width * .46 * t, 0, tau);
        ctx.stroke();
        glow(pulse.x * width, pulse.y * height, width * .1, .7 * (1 - t));
        ctx.restore();
      }
    }
  }

  function tick(now) {
    frame = requestAnimationFrame(tick);
    if (now - last < 1000 / 32) return;
    const dt = Math.min(.08, (now - last) / 1000);
    last = now;
    clock += dt;
    const ease = 1 - Math.exp(-7 * dt);
    pointer.x += (pointer.tx - pointer.x) * ease;
    pointer.y += (pointer.ty - pointer.y) * ease;
    draw();
  }

  function sync() {
    cancelAnimationFrame(frame);
    dark = document.documentElement.dataset.theme === "dark";
    generation = Math.max(0, [...lineage.children].findIndex(btn => btn.getAttribute("aria-pressed") === "true"));
    motion.classList.toggle("paused", paused);
    motion.setAttribute("aria-label", paused ? "播放动画 / Play animation" : "暂停动画 / Pause animation");
    draw();
    if (!paused && visible && !document.hidden) {
      last = performance.now();
      frame = requestAnimationFrame(tick);
    }
  }

  function resize() {
    const scale = Math.min(devicePixelRatio || 1, 2);
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    sync();
  }

  function point(event) {
    if (paused) return;
    const rect = canvas.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width, y = (event.clientY - rect.top) / rect.height;
    pointer.tx = 2 * x - 1;
    pointer.ty = 2 * y - 1;
    if (event.type === "pointerdown") pulse = { x, y, start: clock };
  }

  art.addEventListener("pointerdown", point);
  art.addEventListener("pointermove", point);
  art.addEventListener("pointerleave", () => { pointer.tx = pointer.ty = 0; });
  motion.addEventListener("click", () => { paused = !paused; sync(); });
  motion.hidden = false;
  reduced.addEventListener("change", () => { paused = reduced.matches; sync(); });
  document.addEventListener("visibilitychange", sync);
  new MutationObserver(sync).observe(document.documentElement, { attributeFilter: ["data-theme"] });
  new MutationObserver(() => {
    if (!paused) pulse = { x: .49, y: .47, start: clock };
    sync();
  }).observe(lineage, { subtree: true, attributeFilter: ["aria-pressed"] });
  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; sync(); }).observe(art);
})();
