// Decorative only. The playground owns model selection and verification.
(() => {
  "use strict";
  const root = document.documentElement;
  const control = document.getElementById("field-motion");
  const lineage = document.getElementById("lineage-select");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let paused = reduced.matches;
  let scene;

  function syncMotion() {
    root.classList.toggle("motion-off", paused);
    control.classList.toggle("paused", paused);
    control.title = paused ? "播放动画 / Play animation" : "暂停动画 / Pause animation";
    control.setAttribute("aria-label", control.title);
    scene?.setPaused(paused);
  }
  control.onclick = () => {
    paused = !paused;
    syncMotion();
  };
  control.hidden = false;
  reduced.addEventListener("change", () => {
    paused = reduced.matches;
    syncMotion();
  });
  syncMotion();

  // Draw a small projection of each form without requiring a WebGL context.
  lineage.querySelectorAll("svg").forEach((svg, kind) => {
    for (let j = 0; j < 9; j++) {
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      let d = "";
      for (let i = 0; i <= 100; i++) {
        const a = (i * Math.PI) / 50;
        const r = 18 + 4 * Math.sin(j * 0.46 + 3 * a);
        const x = kind === 2 ? r * Math.cos(a) : (19 + j * 0.7) * Math.cos(a);
        const y = kind === 2 ? r * Math.sin(a) : (9 + j * 0.72) * Math.sin(kind ? 2 * a + j * 0.13 : a);
        d += (i ? "L" : "M") + (32 + x).toFixed(2) + " " + (32 + y).toFixed(2);
      }
      if (!kind) path.setAttribute("transform", "rotate(" + j * 20 + " 32 32)");
      path.setAttribute("d", d);
      path.setAttribute("opacity", 0.26 + j * 0.07);
      svg.append(path);
    }
  });

  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add("in-view");
      observer.unobserve(entry.target);
    }
  });
  document
    .querySelectorAll(".comparison, .triage-card, .more, .resource-links")
    .forEach((el) => observer.observe(el));

  const selected = () => [...lineage.children].findIndex((btn) => btn.getAttribute("aria-pressed") === "true");
  const sky = document.getElementById("neural-field");
  const area = document.querySelector(".hero-art");
  if (
    navigator.connection?.saveData ||
    !window.WebGL2RenderingContext ||
    matchMedia("(forced-colors: active)").matches
  )
    return;

  import("./scene.js")
    .then(({ start }) => {
      scene = start(sky, area, paused, selected());
      if (!scene) return;
      new MutationObserver(() => scene.select(selected())).observe(lineage, {
        subtree: true,
        attributeFilter: ["aria-pressed"],
      });
    })
    .catch(() => root.classList.remove("has-scene"));
})();
