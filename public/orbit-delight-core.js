/* Local-only comfort controls and optional Hindi phonetic input. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitDelightCore = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";

  const CHAT_ACCENTS = Object.freeze({
    default: "",
    rose: "#c7a0a8",
    lavender: "#b1a2d1",
    sage: "#9daf9f",
    tide: "#8daeb0",
    amber: "#bea27a",
  });
  const HAPTIC_STYLES = new Set(["off", "soft", "double"]);
  const COMMON_HINDI_WORDS = Object.freeze({
    aap: "आप",
    chalo: "चलो",
    dhanyavaad: "धन्यवाद",
    ghar: "घर",
    kaise: "कैसे",
    kyaa: "क्या",
    hai: "है",
    hain: "हैं",
    haan: "हाँ",
    nahi: "नहीं",
    namaskar: "नमस्कार",
    namaste: "नमस्ते",
    theek: "ठीक",
    mera: "मेरा",
    meri: "मेरी",
  });
  const CONSONANTS = Object.freeze({
    chh: "छ",
    kh: "ख",
    gh: "घ",
    ch: "च",
    jh: "झ",
    th: "थ",
    dh: "ध",
    ph: "फ",
    bh: "भ",
    sh: "श",
    ng: "ङ",
    ny: "ञ",
    k: "क",
    g: "ग",
    c: "च",
    j: "ज",
    t: "त",
    d: "द",
    n: "न",
    p: "प",
    b: "ब",
    m: "म",
    y: "य",
    r: "र",
    l: "ल",
    v: "व",
    w: "व",
    s: "स",
    h: "ह",
    f: "फ़",
    z: "ज़",
    q: "क़",
  });
  const VOWELS = Object.freeze({
    aa: ["आ", "ा"],
    ii: ["ई", "ी"],
    ee: ["ई", "ी"],
    uu: ["ऊ", "ू"],
    oo: ["ऊ", "ू"],
    ai: ["ऐ", "ै"],
    au: ["औ", "ौ"],
    ri: ["ऋ", "ृ"],
    a: ["अ", "ा"],
    i: ["इ", "ि"],
    u: ["उ", "ु"],
    e: ["ए", "े"],
    o: ["ओ", "ो"],
  });

  function normalizeComfort(value = {}) {
    const haptics = value.haptics && typeof value.haptics === "object" ? value.haptics : {};
    const fontScale = Number(value.fontScale);
    return {
      fontScale: Number.isFinite(fontScale) ? Math.max(100, Math.min(145, Math.round(fontScale))) : 100,
      readingStyle: value.readingStyle === "open" ? "open" : "standard",
      direction: ["auto", "ltr", "rtl"].includes(value.direction) ? value.direction : "auto",
      transliteration: value.transliteration === "hi" ? "hi" : "off",
      sound: value.sound === "soft" ? "soft" : "off",
      hapticsEnabled: value.hapticsEnabled === true,
      haptics: Object.fromEntries(
        ["core", "close", "known", "distant"].map((ring) => [
          ring,
          HAPTIC_STYLES.has(haptics[ring]) ? haptics[ring] : ring === "distant" ? "off" : "soft",
        ])
      ),
    };
  }

  function normalizeChatStyle(value = {}) {
    return {
      accent: Object.hasOwn(CHAT_ACCENTS, value.accent) ? value.accent : "default",
      wallpaper: ["none", "orbit", "grid", "custom"].includes(value.wallpaper) ? value.wallpaper : "none",
    };
  }

  function hapticPattern(ring, comfort) {
    const settings = normalizeComfort(comfort);
    if (!settings.hapticsEnabled) return [];
    const style = settings.haptics[ring] || "off";
    if (style === "soft") return [10];
    if (style === "double") return [8, 48, 8];
    return [];
  }

  function transliterateHindi(input) {
    const text = String(input || "");
    return text.replace(/[A-Za-z]+/g, (word) => {
      const known = COMMON_HINDI_WORDS[word.toLowerCase()];
      return known || transliterateHindiWord(word);
    });
  }

  function transliterateHindiWord(word) {
    const consonantTokens = Object.keys(CONSONANTS).sort((a, b) => b.length - a.length);
    const vowelTokens = Object.keys(VOWELS).sort((a, b) => b.length - a.length);
    let output = "";
    let pendingConsonant = false;
    for (let index = 0; index < word.length;) {
      const rest = word.slice(index).toLowerCase();
      const vowel = vowelTokens.find((token) => rest.startsWith(token));
      if (vowel) {
        output += pendingConsonant ? VOWELS[vowel][1] : VOWELS[vowel][0];
        pendingConsonant = false;
        index += vowel.length;
        continue;
      }
      const consonant = consonantTokens.find((token) => rest.startsWith(token));
      if (consonant) {
        if (pendingConsonant) output += "्";
        output += CONSONANTS[consonant];
        pendingConsonant = true;
        index += consonant.length;
        continue;
      }
      const character = word[index];
      output += character;
      if (!/[\u0900-\u097f]/u.test(character)) pendingConsonant = false;
      index += 1;
    }
    return output;
  }

  return Object.freeze({ CHAT_ACCENTS, normalizeComfort, normalizeChatStyle, hapticPattern, transliterateHindi });
});
