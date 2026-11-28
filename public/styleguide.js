(() => {
  const root = document.documentElement;
  const theme = document.querySelector("#theme-select");
  const mode = document.querySelector("#mode-toggle");
  const direction = document.querySelector("#direction-toggle");
  const themes = new Set([
    "midnight",
    "arctic",
    "aurora",
    "lavender",
    "rose",
    "obsidian",
    "solar",
    "sage",
    "ember",
    "tidepool",
    "dawn",
  ]);

  function syncControls() {
    theme.value = root.dataset.theme;
    mode.setAttribute("aria-pressed", String(root.dataset.mode === "light"));
    mode.textContent = root.dataset.mode === "light" ? "Preview dark mode" : "Preview light mode";
    direction.setAttribute("aria-pressed", String(root.dir === "rtl"));
    direction.textContent = root.dir === "rtl" ? "Preview LTR" : "Preview RTL";
  }

  syncControls();
  theme.addEventListener("change", () => {
    root.dataset.theme = themes.has(theme.value) ? theme.value : "midnight";
  });
  mode.addEventListener("click", () => {
    root.dataset.mode = root.dataset.mode === "light" ? "dark" : "light";
    syncControls();
  });
  direction.addEventListener("click", () => {
    root.dir = root.dir === "rtl" ? "ltr" : "rtl";
    syncControls();
  });
})();
