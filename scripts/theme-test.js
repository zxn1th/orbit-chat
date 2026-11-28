// Theme-palette consistency checks. No browser or production data is required.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.join(__dirname, "..");
const app = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
const appHtml = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
const guideHtml = fs.readFileSync(path.join(root, "public/styleguide.html"), "utf8");
const guideCss = fs.readFileSync(path.join(root, "public/styleguide.css"), "utf8");
const glassCss = fs.readFileSync(path.join(root, "public/liquid-glass.css"), "utf8");

const expectedThemes = [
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
];
const paletteMatch = app.match(/const PALETTES = ({[\s\S]*?\n});\nconst LEGACY_THEMES/);
assert.ok(paletteMatch, "application palette table exists");
const palettes = vm.runInNewContext(`(${paletteMatch[1]})`);
assert.deepEqual(
  Object.keys(palettes).sort(),
  [...expectedThemes].sort(),
  "application palette set matches the expected eleven themes"
);

const requiredFields = [
  "bg",
  "bgRgb",
  "panel",
  "panelRgb",
  "panel2",
  "panel2Rgb",
  "line",
  "text",
  "muted",
  "accent",
  "accent2",
  "green",
  "danger",
  "glassRgb",
  "glassAlpha",
  "secondaryRgb",
  "secondaryAlpha",
  "borderRgb",
  "borderAlpha",
  "highlightRgb",
  "highlightAlpha",
  "reflectionRgb",
  "shadowAlpha",
  "blur",
  "saturation",
  "glow",
  "atmosphereA",
  "atmosphereB",
  "incomingRgb",
  "outgoingRgb",
];
for (const [name, palette] of Object.entries(palettes)) {
  for (const field of requiredFields) assert.ok(field in palette, `${name} includes ${field}`);
  for (const field of ["bg", "panel", "panel2", "line", "text", "muted", "accent", "accent2", "green", "danger"]) {
    assert.match(palette[field], /^#[\da-f]{6}$/i, `${name}.${field} is a six-digit color`);
  }
  assert.ok(palette.glow <= 12, `${name} uses restrained ambient glow`);
  assert.ok(palette.blur <= 11, `${name} uses restrained glass blur`);
  assert.ok(palette.saturation <= 106, `${name} uses restrained backdrop saturation`);
  assert.ok(palette.borderAlpha <= 0.11, `${name} uses quiet glass borders`);
  assert.ok(palette.highlightAlpha <= 0.035, `${name} uses quiet glass highlights`);
}

for (const name of expectedThemes) {
  assert.ok(appHtml.includes(`<option value="${name}"`), `settings picker includes ${name}`);
  assert.ok(guideHtml.includes(`<option value="${name}"`), `style guide includes ${name}`);
  assert.ok(guideCss.includes(`data-theme="${name}"`), `style guide defines ${name}`);
  const guideRule = guideCss.match(new RegExp(`:root\\[data-theme="${name}"\\]\\s*\\{([^}]+)\\}`));
  assert.ok(guideRule, `style guide defines a complete ${name} rule`);
  const palette = palettes[name];
  for (const field of ["bg", "panel", "panel2", "line", "text", "muted", "accent", "accent2", "green", "danger"]) {
    assert.ok(guideRule[1].includes(`--${field}:${palette[field]};`), `style guide ${name} ${field} matches the app`);
  }
}

assert.match(
  app,
  /["']--accent-rgb["']\s*:\s*accentRgb/,
  "custom accent RGB reaches all components through the root token"
);
assert.ok(
  /["']--on-accent["']\s*:\s*contrastText\(state\.appearance\.accent\)/.test(app),
  "custom accent button text uses a contrast-aware foreground"
);
assert.ok(app.includes("themeColor.content = palette.bg"), "browser chrome color follows the selected palette");
assert.ok(
  app.includes("localStorage.setItem(`orbit:appearance:${state.me.id}`"),
  "appearance remains local to the account in this browser"
);
assert.ok(glassCss.includes("color: var(--on-accent);"), "primary and status badges use a shared foreground token");
assert.ok(
  glassCss.includes(".section-label") && glassCss.includes("color: var(--muted);"),
  "navigation section labels follow each palette"
);
assert.match(
  glassCss,
  /#settings-dialog \.settings-layout\s*\{[^}]*grid-template-rows:\s*minmax\(56px,\s*auto\)\s+minmax\(0,\s*1fr\);/,
  "mobile settings preserve a visible tab row and a separately scrolling panel"
);
assert.match(
  glassCss,
  /#settings-dialog \.settings-nav\s*\{[^}]*min-height:\s*56px;[^}]*overflow-y:\s*hidden;/,
  "mobile settings tabs keep a 56px touch row without vertical collapse"
);
assert.ok(
  glassCss.includes(".image-viewer") && glassCss.includes("background: var(--bg);"),
  "media viewer follows the selected background"
);
assert.ok(
  glassCss.includes(".call-dialog::backdrop") && glassCss.includes("background: var(--scrim);"),
  "call overlay uses the shared scrim token"
);
assert.ok(glassCss.includes("Quiet premium glass"), "app surfaces use the restrained glass treatment");
assert.ok(glassCss.includes("background: var(--accent);"), "primary actions use a quiet solid accent");

const contrastMatch = app.match(/function contrastText\(hex\) \{[\s\S]*?\n\}/);
assert.ok(contrastMatch, "contrast foreground helper exists");
const contrastText = vm.runInNewContext(`${contrastMatch[0]}; contrastText`);
function luminance(hex) {
  const value = Number.parseInt(hex.slice(1), 16);
  const channels = [value >> 16, (value >> 8) & 255, value & 255].map((channel) => {
    const srgb = channel / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  });
  return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
}
function contrastRatio(left, right) {
  const [lighter, darker] = [luminance(left), luminance(right)].sort((a, b) => b - a);
  return (lighter + 0.05) / (darker + 0.05);
}
assert.equal(contrastText("#ffffff"), "#000000", "light accent gets dark text");
assert.equal(contrastText("#000000"), "#ffffff", "dark custom accent gets light text");
for (const [name, palette] of Object.entries(palettes)) {
  assert.ok(
    contrastRatio(palette.accent, contrastText(palette.accent)) >= 4.5,
    `${name} accent foreground meets WCAG AA contrast`
  );
  assert.ok(
    contrastRatio(palette.accent2, contrastText(palette.accent2)) >= 4.5,
    `${name} secondary accent foreground meets WCAG AA contrast`
  );
}

console.log(`THEME CHECKS PASSED (${expectedThemes.length} palettes and shared-surface tokens)`);
