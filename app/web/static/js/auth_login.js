const PASSKEY_ORIGIN = "https://passkey.glitter.kr";

function b64uToBytes(s) {
  let str = (s || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = str.length % 4;
  if (pad) str += "====".slice(pad);
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64u(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function arrayBufferToB64u(buf) {
  return bytesToB64u(new Uint8Array(buf));
}

function normalizePublicKeyCreateOptions(pk) {
  const out = pk || {};
  if (out.challenge && typeof out.challenge === "string") out.challenge = b64uToBytes(out.challenge);
  if (out.user && out.user.id && typeof out.user.id === "string") out.user.id = b64uToBytes(out.user.id);
  if (out.excludeCredentials && out.excludeCredentials.length) {
    for (let i = 0; i < out.excludeCredentials.length; i += 1) {
      const c = out.excludeCredentials[i];
      if (c && c.id && typeof c.id === "string") c.id = b64uToBytes(c.id);
    }
  }
  return out;
}

function normalizePublicKeyOptions(pk) {
  const out = pk || {};
  if (out.challenge && typeof out.challenge === "string") out.challenge = b64uToBytes(out.challenge);
  if (out.allowCredentials && out.allowCredentials.length) {
    for (let i = 0; i < out.allowCredentials.length; i += 1) {
      const c = out.allowCredentials[i];
      if (c && c.id && typeof c.id === "string") c.id = b64uToBytes(c.id);
    }
  }
  return out;
}

function setLoginError(text) {
  const box = document.getElementById("login-error");
  if (!box) return;
  box.textContent = window.gkrAuthText(text, "Login failed.");
}

function decodeLoop(v) {
  let cur = v;
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch (_err) {
      break;
    }
  }
  return cur;
}

function sanitizeNextPath(raw, fallback = "/") {
  const value = String(raw || "").trim();
  if (!value) return fallback;
  if (!value.startsWith("/")) return fallback;
  if (value.startsWith("//")) return fallback;
  if (value.includes("\\")) return fallback;
  if (/[\u0000-\u001f\u007f]/.test(value)) return fallback;

  const decoded = decodeLoop(value);
  if (decoded.startsWith("//")) return fallback;
  if (decoded.includes("\\")) return fallback;
  if (/[\u0000-\u001f\u007f]/.test(decoded)) return fallback;

  let parsed;
  try {
    parsed = new URL(value, window.location.origin);
  } catch (_err) {
    return fallback;
  }

  if (parsed.origin !== window.location.origin) return fallback;
  const candidate = `${parsed.pathname || "/"}${parsed.search || ""}${parsed.hash || ""}`;
  if (!candidate.startsWith("/")) return fallback;
  if (candidate.startsWith("//")) return fallback;

  const candidateDecoded = decodeLoop(candidate);
  if (/\/(?:\.|\.\.)(?:\/|$)/.test(candidateDecoded)) return fallback;

  return candidate;
}

function getServerProvidedNext() {
  const el = document.getElementById("login-page");
  if (!el) return "";
  return sanitizeNextPath(el.getAttribute("data-next") || "", "");
}

function getQueryParam(name) {
  const params = new URLSearchParams(window.location.search || "");
  return params.get(name) || "";
}

function getNextRedirectUrl() {
  const serverNext = getServerProvidedNext();
  if (serverNext) return sanitizeNextPath(serverNext, "/");
  return sanitizeNextPath(getQueryParam("next"), "/");
}

function getNextRedirectUrlForPasskey() {
  const next = getNextRedirectUrl();
  return next && next !== "/" ? next : "/profile";
}

function getLoginEmailValue() {
  const emailInput = document.getElementById("login-email");
  return emailInput ? emailInput.value.trim() : "";
}

function setLoginEmailValue(email) {
  const emailInput = document.getElementById("login-email");
  if (emailInput && email && !emailInput.value) emailInput.value = email;
}

function passkeyStartUrl(nextUrl) {
  return `${PASSKEY_ORIGIN}/start?next=${encodeURIComponent(sanitizeNextPath(nextUrl, "/profile"))}`;
}

function persistPasskeyFlow(mode, email, nextUrl) {
  sessionStorage.setItem("pk_pending", "1");
  sessionStorage.setItem("pk_mode", mode);
  sessionStorage.setItem("pk_email", email || "");
  sessionStorage.setItem("pk_next", sanitizeNextPath(nextUrl, "/profile"));
}

function clearPasskeyFlow() {
  sessionStorage.removeItem("pk_pending");
  sessionStorage.removeItem("pk_mode");
  sessionStorage.removeItem("pk_email");
  sessionStorage.removeItem("pk_next");
}

function redirectToPasskeyStart(nextUrl, mode, email) {
  persistPasskeyFlow(mode, email, nextUrl);
  window.location.href = passkeyStartUrl(nextUrl);
}

function fetchJson(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    credentials: "include",
    body: JSON.stringify(body || {}),
  }).then((res) =>
    res
      .json()
      .catch(() => ({}))
      .then((data) => ({ ok: res.ok, status: res.status, data }))
  );
}

function gotoRedirect(to, nextUrl) {
  const fallback = sanitizeNextPath(nextUrl || getNextRedirectUrl(), "/");
  if (!to) {
    window.location.href = fallback;
    return;
  }
  const s = String(to || "").trim();
  if (!s) {
    window.location.href = fallback;
    return;
  }

  if (s.startsWith("/callback")) {
    window.location.href = `${PASSKEY_ORIGIN}${s}`;
    return;
  }

  if (s.startsWith("http://") || s.startsWith("https://")) {
    try {
      const u = new URL(s);
      if (u.origin === PASSKEY_ORIGIN && u.pathname.startsWith("/callback")) {
        window.location.href = `${u.origin}${u.pathname}${u.search}${u.hash}`;
        return;
      }
    } catch (_err) {
      window.location.href = fallback;
      return;
    }
    window.location.href = fallback;
    return;
  }

  const safe = sanitizeNextPath(s, "");
  if (!safe) {
    window.location.href = fallback;
    return;
  }
  window.location.href = safe;
}

function buildAssertion(assertion) {
  return {
    id: assertion.id,
    rawId: arrayBufferToB64u(assertion.rawId),
    type: assertion.type,
    response: {
      authenticatorData: arrayBufferToB64u(assertion.response.authenticatorData),
      clientDataJSON: arrayBufferToB64u(assertion.response.clientDataJSON),
      signature: arrayBufferToB64u(assertion.response.signature),
      userHandle: assertion.response.userHandle ? arrayBufferToB64u(assertion.response.userHandle) : null,
    },
  };
}

function buildAttestation(attestation) {
  return {
    id: attestation.id,
    rawId: arrayBufferToB64u(attestation.rawId),
    type: attestation.type,
    response: {
      clientDataJSON: arrayBufferToB64u(attestation.response.clientDataJSON),
      attestationObject: arrayBufferToB64u(attestation.response.attestationObject),
    },
  };
}

function doDiscover(nextUrl) {
  setLoginError("");
  return fetchJson(`${PASSKEY_ORIGIN}/webauthn/auto/begin`, { email: "" }).then((out) => {
    if (!out.ok) {
      const detail = (out.data && out.data.detail) || "Passkey login failed.";
      if (detail === "missing_state") {
        redirectToPasskeyStart(nextUrl, "discover", "");
        return Promise.reject(new Error("redirecting"));
      }
      return Promise.reject(new Error(detail));
    }
    if (!out.data || out.data.action !== "discover" || !out.data.publicKey || !out.data.state) {
      return Promise.reject(new Error("Passkey login failed."));
    }
    const publicKey = normalizePublicKeyOptions(out.data.publicKey);
    return navigator.credentials
      .get({ publicKey, mediation: "optional" })
      .then((assertion) => fetchJson(`${PASSKEY_ORIGIN}/webauthn/auth/discover/finish`, { state: out.data.state, credential: buildAssertion(assertion) }))
      .then((finishOut) => {
        if (!finishOut.ok) {
          const detail = (finishOut.data && finishOut.data.detail) || "Passkey login failed.";
          return Promise.reject(new Error(detail));
        }
        gotoRedirect(finishOut.data && finishOut.data.redirect_to, nextUrl);
        return null;
      });
  });
}

function doAuthOrRegister(email, nextUrl) {
  setLoginError("");
  return fetchJson(`${PASSKEY_ORIGIN}/webauthn/auto/begin`, { email }).then((out) => {
    if (!out.ok) {
      const detail = (out.data && out.data.detail) || "Passkey flow failed.";
      if (detail === "missing_state") {
        redirectToPasskeyStart(nextUrl, "auto", email);
        return Promise.reject(new Error("redirecting"));
      }
      return Promise.reject(new Error(detail));
    }

    const action = out.data && out.data.action;
    if (!action || !out.data.publicKey || !out.data.state) return Promise.reject(new Error("Passkey flow failed."));

    if (action === "auth") {
      const pkAuth = normalizePublicKeyOptions(out.data.publicKey);
      return navigator.credentials
        .get({ publicKey: pkAuth, mediation: "optional" })
        .then((assertion) => fetchJson(`${PASSKEY_ORIGIN}/webauthn/auth/finish`, { state: out.data.state, credential: buildAssertion(assertion) }))
        .then((finishOut) => {
          if (!finishOut.ok) {
            const detail = (finishOut.data && finishOut.data.detail) || "Passkey login failed.";
            return Promise.reject(new Error(detail));
          }
          gotoRedirect(finishOut.data && finishOut.data.redirect_to, nextUrl);
          return null;
        });
    }

    if (action === "register") {
      const pkReg = normalizePublicKeyCreateOptions(out.data.publicKey);
      return navigator.credentials
        .create({ publicKey: pkReg })
        .then((attestation) => fetchJson(`${PASSKEY_ORIGIN}/webauthn/register/finish`, { credential: buildAttestation(attestation) }))
        .then((finishOut) => {
          if (!finishOut.ok) {
            const detail = (finishOut.data && finishOut.data.detail) || "Passkey registration failed.";
            return Promise.reject(new Error(detail));
          }
          return doAuthOrRegister(email, nextUrl);
        });
    }

    return Promise.reject(new Error("Passkey flow failed."));
  }).catch((err) => {
    if (!err || err.message === "redirecting") return;
    if (err && err.name === "NotAllowedError") return;
    setLoginError((err && err.message) || "Passkey flow failed.");
  });
}

function setupPasskeyLogin() {
  const btn = document.getElementById("passkey-login-btn");
  if (!btn) return;

  btn.addEventListener("click", () => {
    const nextUrl = getNextRedirectUrlForPasskey();
    const email = getLoginEmailValue();
    persistPasskeyFlow("auto", email, nextUrl);

    doDiscover(nextUrl).catch(() => {
      if (!email) {
        setLoginError("Email is required to register a new passkey.");
        return;
      }
      doAuthOrRegister(email, nextUrl);
    });
  });
}

function tryResumePasskey() {
  if (sessionStorage.getItem("pk_pending") !== "1") return;

  const mode = sessionStorage.getItem("pk_mode") || "auto";
  const email = sessionStorage.getItem("pk_email") || "";
  const nextUrl = sanitizeNextPath(sessionStorage.getItem("pk_next") || getNextRedirectUrlForPasskey(), "/profile");

  clearPasskeyFlow();
  if (email) setLoginEmailValue(email);

  if (mode === "discover") {
    doDiscover(nextUrl).catch(() => {});
    return;
  }

  if (mode === "auto") {
    doDiscover(nextUrl).catch(() => {
      if (!email) {
        setLoginError("Email is required to register a new passkey.");
        return;
      }
      doAuthOrRegister(email, nextUrl);
    });
  }
}

function setupUserLoginForm() {
  const form = document.getElementById("login-form");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const emailInput = document.getElementById("login-email");
    const pwInput = document.getElementById("login-password");
    const email = emailInput ? emailInput.value.trim() : "";
    const password = pwInput ? pwInput.value : "";

    setLoginError("");
    if (!email || !password) {
      setLoginError("Email and password are required.");
      return;
    }

    fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ email, password }),
    })
      .then((res) => {
        if (!res.ok) {
          return res
            .json()
            .catch(() => ({}))
            .then((data) => {
              let msg = "Login failed.";
              if (data && data.detail) msg = data.detail;
              throw new Error(msg);
            });
        }
        return res.json();
      })
      .then(() => {
        authStore.setSessionHint();
        window.location.href = getNextRedirectUrl();
      })
      .catch((err) => {
        setLoginError((err && err.message) || "Login failed.");
      });
  });
}

function setupLoginCancelBack() {
  const cancelLink = document.querySelector("#login-page .login-cancel-link");
  if (!cancelLink) return;

  cancelLink.addEventListener("click", (e) => {
    e.preventDefault();
    if (window.history.length > 1) window.history.back();
    else window.location.href = "/";
  });
}

function initAuthLoginScripts() {
  setupUserLoginForm();
  setupPasskeyLogin();
  setupLoginCancelBack();
  tryResumePasskey();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initAuthLoginScripts);
} else {
  initAuthLoginScripts();
}
