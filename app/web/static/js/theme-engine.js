(function () {
  "use strict";

  var key = "gkr-theme";
  var legacyKey = "theme";
  var paletteKey = "gkr-theme-palette-v1";
  var root = document.documentElement;
  var media = null;
  var preference = "system";
  var temporaryPreference = null;
  var temporaryProfile;
  var profile = null;
  var current = "light";
  var buttons = [];
  var listeners = new Set();
  var previousState = null;

  function validLegacy(value) {
    return value === "light" || value === "dark";
  }

  function validMode(value) {
    return validLegacy(value) || value === "system";
  }

  function validInt(value, max) {
    return Number.isInteger(value) && value >= 0 && value <= max;
  }

  function normalizeProfile(value) {
    if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 4 ||
        !["version", "hue", "chroma", "brightness"].every(function (name) {
          return Object.prototype.hasOwnProperty.call(value, name);
        }) || value.version !== 1 || !validInt(value.hue, 359) ||
        !validInt(value.chroma, 100) || !validInt(value.brightness, 100)) return null;
    return {version: 1, hue: value.hue, chroma: value.chroma, brightness: value.brightness};
  }

  function read(name) {
    try {
      return window.localStorage.getItem(name);
    } catch (error) {
      return null;
    }
  }

  function persist(name, value) {
    try {
      var storage = window.localStorage;
      if (value === null) storage.removeItem(name);
      else storage.setItem(name, value);
      return storage.getItem(name) === value;
    } catch (error) {
      return false;
    }
  }

  function resolvePreference() {
    if (validMode(temporaryPreference)) return temporaryPreference;
    var stored = read(key);
    if (validMode(stored)) return stored;
    var legacy = read(legacyKey);
    if (validLegacy(legacy)) {
      if (!persist(key, legacy)) temporaryPreference = legacy;
      return legacy;
    }
    return "system";
  }

  function resolveProfile() {
    if (temporaryProfile !== undefined) return temporaryProfile;
    var stored = read(paletteKey);
    if (typeof stored !== "string" || stored.length > 512) return null;
    try {
      return normalizeProfile(JSON.parse(stored));
    } catch (error) {
      return null;
    }
  }

  function getState() {
    return {mode: preference, effectiveMode: current, profile: profile ? normalizeProfile(profile) : null};
  }

  function syncControls() {
    var meta = document.querySelector('meta[name="theme-color"][data-theme-color-light][data-theme-color-dark]');
    if (meta) {
      meta.setAttribute("content", meta.getAttribute("data-theme-color-" + current));
    }
    buttons.forEach(function (button) {
      if (button.hasAttribute("aria-pressed")) {
        button.setAttribute("aria-pressed", current === "dark" ? "true" : "false");
      } else {
        button.setAttribute("aria-label", current === "dark" ? "Switch to light mode" : "Switch to dark mode");
      }
    });
  }

  function apply() {
    current = preference === "system" ? (media && media.matches ? "dark" : "light") : preference;
    root.setAttribute("data-theme", current);
    syncControls();
    var serialized = JSON.stringify(getState());
    if (serialized === previousState) return;
    previousState = serialized;
    Array.from(listeners).forEach(function (listener) {
      try {
        listener(getState());
      } catch (error) {
        return;
      }
    });
  }

  function setMode(value) {
    if (!validMode(value)) return {applied: false, persisted: false};
    var saved = persist(key, value);
    temporaryPreference = saved ? null : value;
    preference = value;
    apply();
    return {applied: true, persisted: saved};
  }

  function saveProfile(value) {
    var normalized = normalizeProfile(value);
    if (!normalized) return {applied: false, persisted: false};
    var saved = persist(paletteKey, JSON.stringify(normalized));
    temporaryProfile = saved ? undefined : normalized;
    profile = normalized;
    apply();
    return {applied: true, persisted: saved};
  }

  function resetProfile() {
    var saved = persist(paletteKey, null);
    temporaryProfile = saved ? undefined : null;
    profile = null;
    apply();
    return {applied: true, persisted: saved};
  }

  function subscribe(listener) {
    if (typeof listener !== "function") throw new TypeError("Theme listener must be a function");
    listeners.add(listener);
    return function () { listeners.delete(listener); };
  }

  function choose() {
    setMode(current === "dark" ? "light" : "dark");
  }

  function refresh() {
    preference = resolvePreference();
    profile = resolveProfile();
    apply();
  }

  function bindControls() {
    buttons = Array.prototype.slice.call(document.querySelectorAll("[data-theme-toggle]"));
    buttons.forEach(function (button) {
      button.addEventListener("click", choose);
    });
    syncControls();
  }

  if (typeof window.matchMedia === "function") {
    try {
      media = window.matchMedia("(prefers-color-scheme: dark)");
    } catch (error) {
      media = null;
    }
  }

  window.GKRTheme = Object.freeze({
    getState: getState, setMode: setMode, saveProfile: saveProfile,
    resetProfile: resetProfile, subscribe: subscribe
  });

  refresh();

  if (media) {
    if (typeof media.addEventListener === "function") {
      media.addEventListener("change", refresh);
    } else if (typeof media.addListener === "function") {
      media.addListener(refresh);
    }
  }

  window.addEventListener("storage", function (event) {
    if (event.key !== null && event.key !== key && event.key !== legacyKey && event.key !== paletteKey) return;
    try {
      if (event.storageArea && event.storageArea !== window.localStorage) return;
    } catch (error) {
      return;
    }
    if (event.key !== paletteKey) temporaryPreference = null;
    if (event.key === null || event.key === paletteKey) temporaryProfile = undefined;
    refresh();
  });

  window.addEventListener("pageshow", function (event) {
    if (event.persisted) refresh();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindControls, { once: true });
  } else {
    bindControls();
  }
})();
