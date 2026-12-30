(() => {
  "use strict";
  const page = new URL(location.href);
  const english = page.searchParams.get("lang") === "en";
  const language = document.querySelector("#language");
  if (english) {
    document.documentElement.lang = "en";
    document.querySelectorAll("[data-en]").forEach(el => { el.textContent = el.dataset.en; });
    language.lang = "zh-CN";
    document.querySelector('meta[name="description"]').content =
      "Track launch requirements, completed tests and remaining work for the Noegesis public testnet.";
  }
  // Keep the current section when switching languages, even after an in-page jump.
  function syncLink() {
    const url = new URL(location.href);
    url.searchParams.set("lang", english ? "zh" : "en");
    language.href = url.href;
  }
  syncLink();
  window.addEventListener("hashchange", syncLink);
  for (const link of document.querySelectorAll('a[href]')) {
    if (link === language || link.origin !== page.origin || link.getAttribute("href").startsWith("#")) continue;
    const url = new URL(link.href);
    url.searchParams.set("lang", english ? "en" : "zh");
    link.href = url.href;
  }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});

  // A static illustration, independent of node data. No animation loop or remote assets.
  const canvas = document.querySelector("#orbit");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  function paint() {
    const scale = Math.min(devicePixelRatio, 2);
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    const light = document.documentElement.dataset.theme === "light";
    const unit = Math.min(w / 540, h / 330) * scale;
    ctx.setTransform(unit, 0, 0, unit, canvas.width / 2, canvas.height / 2);
    const ice = light ? "#2147d7" : "#66f7ff", blue = light ? "#5054ed" : "#546bff";
    const tau = Math.PI * 2;
    function dot(x, y, r, color, alpha) {
      ctx.globalAlpha = alpha;
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, tau);
      ctx.fill();
    }
    const glow = ctx.createRadialGradient(0, 0, 16, 0, 0, 208);
    glow.addColorStop(0, light ? "#b9e7ff" : "#0c3778");
    glow.addColorStop(1, light ? "#e6eeff00" : "#0b3b9800");
    dot(0, 0, 208, glow, .8);
    for (let x = -240; x <= 240; x += 16) {
      for (let y = -128; y <= 128; y += 16) dot(x, y, .8, ice, .18);
    }
    ctx.rotate(-.33);
    for (let i = 0; i < 3; i++) {
      ctx.globalAlpha = i === 0 ? .68 : .32;
      ctx.strokeStyle = i === 0 ? ice : blue;
      ctx.lineWidth = .95;
      ctx.setLineDash(i === 2 ? [2, 5] : []);
      ctx.beginPath();
      ctx.ellipse(0, 0, 218 - i * 25, 54 + i * 32, 0, 0, tau);
      ctx.stroke();
    }
    ctx.setLineDash([]);
    // Project latitude bands onto a tilted sphere, fading points on the back.
    for (let row = -37; row <= 37; row++) {
      const lat = row * Math.PI / 76;
      const r = 116 * Math.cos(lat), y = 116 * Math.sin(lat);
      const count = Math.ceil(r * 1.65);
      for (let j = 0; j < count; j++) {
        const angle = j * tau / count + .17 * Math.sin(4 * lat);
        const x = r * Math.cos(angle), z = r * Math.sin(angle);
        const depth = z * Math.cos(.43) - y * Math.sin(.43);
        const intensity = .5 + .5 * Math.cos(3 * angle + 7 * lat);
        dot(x, y * Math.cos(.43) + z * Math.sin(.43), .65 + intensity * .42,
            Math.cos(angle + 2 * lat) > -.3 ? ice : blue,
            depth < 0 ? .1 : .35 + intensity * .57);
      }
    }
    for (const angle of [.32, 2.58, 4.96]) {
      const x = 218 * Math.cos(angle), y = 54 * Math.sin(angle);
      dot(x, y, 12, ice, .1);
      dot(x, y, 7, ice, .22);
      dot(x, y, 3.4, ice, 1);
      dot(x, y, 1.8, "#fff", 1);
    }
  }
  new ResizeObserver(paint).observe(canvas);
  new MutationObserver(paint).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
})();
