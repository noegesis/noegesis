// Apply the theme before paint and carry it between pages in this tab.
(() => {
  "use strict";
  const root = document.documentElement;
  const key = "noegesis.theme";
  function applyTheme(preferred) {
    let theme = preferred;
    try {
      theme ||= sessionStorage.getItem(key);
    } catch {} // Storage can be disabled.
    if (theme !== "dark" && theme !== "light") theme = root.dataset.theme || "light";
    root.dataset.theme = theme;
    try {
      sessionStorage.setItem(key, theme);
    } catch {}
  }
  applyTheme(new URLSearchParams(location.search).get("theme"));

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector("#theme-toggle, #theme");
    toggle.addEventListener("click", () => {
      applyTheme(root.dataset.theme === "dark" ? "light" : "dark");
      const next = new URL(location.href);
      next.searchParams.set("theme", root.dataset.theme);
      history.replaceState(null, "", next.href);
      // Download language and version links preserve the current query.
      for (const link of document.querySelectorAll("#language, #versions a")) {
        const url = new URL(link.href);
        url.searchParams.set("theme", root.dataset.theme);
        link.href = url.href;
      }
    });

    const button = document.getElementById("mobile-menu-btn");
    const drawer = document.getElementById("mobile-nav-drawer");
    if (!button || !drawer) return;
    function setOpen(open) {
      drawer.classList.toggle("open", open);
      button.setAttribute("aria-expanded", String(open));
    }
    button.addEventListener("click", () => setOpen(!drawer.classList.contains("open")));
    document.addEventListener("click", (event) => {
      if (!drawer.classList.contains("open") || button.contains(event.target)) return;
      if (!drawer.contains(event.target) || event.target.closest("a")) setOpen(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || !drawer.classList.contains("open")) return;
      setOpen(false);
      button.focus({ preventScroll: true });
    });
    // Respect each page's CSS breakpoint without duplicating it in JS.
    new ResizeObserver(() => {
      if (!button.getClientRects().length) setOpen(false);
    }).observe(button);
  });
})();
