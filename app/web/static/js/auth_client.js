const authStore = {
  sessionHintKey: "gkr_has_session",
  hasSessionHint() {
    try {
      return window.localStorage.getItem(this.sessionHintKey) === "1";
    } catch (e) {
      return !1;
    }
  },
  setSessionHint() {
    try {
      window.localStorage.setItem(this.sessionHintKey, "1");
    } catch (e) {}
  },
  clear() {
    try {
      window.sessionStorage.removeItem("gkr_access_token");
    } catch (e) {}
    try {
      window.localStorage.removeItem(this.sessionHintKey);
    } catch (e) {}
  },
};
function applyAuthFromLoginResponse(data, onSuccess) {
  authStore.setSessionHint();
  if ("function" == typeof onSuccess) return onSuccess();
  window.location.href = "/profile";
}
async function performPasskeyFinish(payload, errorElement, onSuccess) {
  errorElement && (errorElement.textContent = "");
  let res;
  try {
    res = await fetch(PASSKEY_ORIGIN + "/webauthn/auth/discover/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify(payload || {}),
    });
  } catch (e) {
    return void (errorElement && (errorElement.textContent = window.gkrAuthText("Network error.")));
  }
  if (!res.ok) {
    let msg = "Passkey login failed.";
    try {
      const data = await res.json();
      data && data.detail && (msg = data.detail);
    } catch (e2) {}
    return void (errorElement && (errorElement.textContent = window.gkrAuthText(msg)));
  }
  let data;
  try {
    data = await res.json();
  } catch (e3) {
    return void (
      errorElement && (errorElement.textContent = window.gkrAuthText("Login response error."))
    );
  }
  if (data && data.redirect_to) {
    const to = String(data.redirect_to || "");
    if (to.indexOf("http://") === 0 || to.indexOf("https://") === 0) {
      window.location.href = to;
      return;
    }
    window.location.href =
      PASSKEY_ORIGIN + (to.charAt(0) === "/" ? to : "/" + to);
    return;
  }
  applyAuthFromLoginResponse(data, onSuccess);
}
function setHidden(el, hidden) {
  if (!el) return;
  hidden ? el.classList.add("is-hidden") : el.classList.remove("is-hidden");
}
function setMsgTone(el, tone) {
  if (!el) return;
  el.classList.remove("is-danger", "is-accent");
  "danger" === tone && el.classList.add("is-danger");
  "accent" === tone && el.classList.add("is-accent");
}
function getCookieValue(name) {
  const parts = document.cookie ? document.cookie.split(";") : [];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i].trim();
    if (part.indexOf(name + "=") === 0) {
      return decodeURIComponent(part.substring(name.length + 1));
    }
  }
  return "";
}
function isUnsafeMethod(method) {
  const m = String(method || "GET").toUpperCase();
  return m === "POST" || m === "PUT" || m === "PATCH" || m === "DELETE";
}
function addCsrfHeader(headers, method) {
  if (!isUnsafeMethod(method)) return headers;
  const token = getCookieValue("csrf_token");
  if (token) headers["X-CSRF-Token"] = token;
  return headers;
}
async function authFetch(input, init = {}) {
  const url = "string" == typeof input ? input : input.url,
    options = { ...init };
  options.headers = { ...(init.headers || {}) };
  options.credentials = "include";
  addCsrfHeader(options.headers, options.method);
  let response = await fetch(url, options);
  if (
    401 !== response.status ||
    url.endsWith("/auth/login") ||
    url.endsWith("/auth/refresh")
  )
    return response;
  if (!authStore.hasSessionHint()) return response;
  const refreshRes = await fetch("/auth/refresh", {
    method: "POST",
    credentials: "include",
  });
  if (!refreshRes.ok) return (authStore.clear(), response);
  authStore.setSessionHint();
  const retryOptions = {
    ...options,
    headers: { ...options.headers },
    credentials: "include",
  };
  addCsrfHeader(retryOptions.headers, retryOptions.method);
  return await fetch(url, retryOptions);
}
async function logoutCurrentSession() {
  try {
    await authFetch("/auth/logout", { method: "POST" });
  } catch (e) {}
  authStore.clear();
  window.location.href = "/";
}
async function logoutAllSessions() {
  try {
    await authFetch("/auth/logout_all", { method: "POST" });
  } catch (e) {}
  authStore.clear();
  window.location.href = "/";
}
async function loadProfileData() {
  const profileDisplayName = document.getElementById("profile-display-name"),
    profileEmail = document.getElementById("profile-email"),
    profileMessage = document.getElementById("profile-message"),
    res = await authFetch("/auth/me", { method: "GET" });
  if (!res.ok)
    return (
      401 === res.status &&
        (authStore.clear(),
        profileMessage &&
          (profileMessage.textContent = window.gkrAuthText("Please log in again."))),
      void 0
    );
  let data;
  try {
    data = await res.json();
  } catch (e) {
    return;
  }
  profileEmail && (profileEmail.textContent = data.email || "");
  profileDisplayName && (profileDisplayName.value = data.display_name || "");
}
async function submitProfileUpdate() {
  const profileDisplayName = document.getElementById("profile-display-name"),
    profileMessage = document.getElementById("profile-message"),
    displayNameValue = profileDisplayName
      ? profileDisplayName.value.trim()
      : "",
    res = await authFetch("/auth/profile", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ display_name: displayNameValue }),
    });
  if (!res.ok) {
    let msg = "Profile update failed.";
    try {
      const data = await res.json();
      data && data.detail && (msg = data.detail);
    } catch (e) {}
    return void (profileMessage && (profileMessage.textContent = window.gkrAuthText(msg, "Profile update failed.")));
  }
  profileMessage && (profileMessage.textContent = window.gkrAuthText("Profile updated."));
}
async function submitPasswordChange() {
  const oldInput = document.getElementById("change-old-password"),
    newInput = document.getElementById("change-new-password"),
    confirmInput = document.getElementById("change-new-password-confirm"),
    msgBox = document.getElementById("change-password-message"),
    oldPassword = oldInput ? oldInput.value : "",
    newPassword = newInput ? newInput.value : "",
    confirmPassword = confirmInput ? confirmInput.value : "";
  if (
    (msgBox && (msgBox.textContent = ""),
    !newPassword || newPassword !== confirmPassword)
  )
    return void (
      msgBox && (msgBox.textContent = window.gkrAuthText("New passwords do not match."))
    );
  const res = await authFetch("/auth/change_password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      old_password: oldPassword,
      new_password: newPassword,
    }),
  });
  if (!res.ok) {
    let msg = "Failed to change password.";
    try {
      const data = await res.json();
      data && data.detail && (msg = data.detail);
    } catch (e) {}
    return void (msgBox && (msgBox.textContent = window.gkrAuthText(msg, "Failed to change password.")));
  }
  authStore.clear();
  msgBox && (msgBox.textContent = window.gkrAuthText("Password changed. Please log in again."));
  window.location.href = "/";
}
async function submitRegister() {
  const emailInput = document.getElementById("register-email"),
    nameInput = document.getElementById("register-display-name"),
    pwInput = document.getElementById("register-password"),
    pw2Input = document.getElementById("register-password-confirm"),
    msgBox = document.getElementById("register-message");
  msgBox && (msgBox.textContent = "");
  const email = emailInput ? emailInput.value.trim() : "",
    displayName = nameInput ? nameInput.value.trim() : "",
    pw = pwInput ? pwInput.value : "",
    pw2 = pw2Input ? pw2Input.value : "";
  if (!email || !pw)
    return void (
      msgBox && (msgBox.textContent = "Email and password are required.")
    );
  if (pw !== pw2)
    return void (msgBox && (msgBox.textContent = "Passwords do not match."));
  const res = await fetch("/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: email,
      password: pw,
      display_name: displayName,
    }),
  });
  if (!res.ok) {
    let msg = "Registration failed.";
    try {
      const data = await res.json();
      data && data.detail && (msg = data.detail);
    } catch (e) {}
    return void (msgBox && (msgBox.textContent = msg));
  }
  msgBox &&
    (msgBox.textContent =
      "Registration successful. Check your inbox to verify your email.");
}
async function performLogin(email, password, errorElement, onSuccess) {
  errorElement && (errorElement.textContent = "");
  let res;
  try {
    res = await fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ email: email, password: password }),
    });
  } catch (e) {
    return void (errorElement && (errorElement.textContent = window.gkrAuthText("Network error.")));
  }
  if (!res.ok) {
    let msg = "Login failed.";
    try {
      const data = await res.json();
      data && data.detail && (msg = data.detail);
    } catch (e2) {}
    return void (errorElement && (errorElement.textContent = window.gkrAuthText(msg)));
  }
  let data;
  try {
    data = await res.json();
  } catch (e3) {
    return void (
      errorElement && (errorElement.textContent = window.gkrAuthText("Login response error."))
    );
  }
  applyAuthFromLoginResponse(data, onSuccess);
}
function setupAuthUi() {
  const loginForm = document.getElementById("login-form"),
    loginError = document.getElementById("login-error"),
    passkeyBtn = document.getElementById("passkey-login-btn"),
    navLoginBtn = document.getElementById("nav-login-btn"),
    loginModal = document.getElementById("login-modal"),
    loginModalForm = document.getElementById("login-modal-form"),
    loginModalEmail = document.getElementById("login-modal-email"),
    loginModalPassword = document.getElementById("login-modal-password"),
    loginModalError = document.getElementById("login-modal-error"),
    loginModalPasskeyBtn = document.getElementById("login-modal-passkey-btn"),
    loginBackdrop = loginModal
      ? loginModal.querySelector(".login-backdrop")
      : null,
    loginCancelBack = document.getElementById("login-cancel-back"),
    loginModalCancel = loginModal
      ? loginModal.querySelector(".login-cancel-link")
      : null;
  let loginModalOpener = null;
  function showLoginModal(opener) {
    loginModal &&
      ((loginModalOpener = opener),
      loginModal.classList.remove("hidden"),
      loginModal.setAttribute("aria-hidden", "false"),
      loginModalEmail && loginModalEmail.focus());
  }
  function hideLoginModal() {
    loginModal &&
      (loginModal.classList.add("hidden"),
      loginModal.setAttribute("aria-hidden", "true"));
    if (
      loginModalOpener &&
      loginModalOpener.isConnected &&
      loginModalOpener.tabIndex >= 0 &&
      !loginModalOpener.matches(":disabled") &&
      !loginModalOpener.closest("[inert]") &&
      loginModalOpener.getClientRects().length
    )
      loginModalOpener.focus();
    loginModalOpener = null;
  }
  navLoginBtn &&
    loginModal &&
    navLoginBtn.addEventListener("click", function (e) {
      authStore.hasSessionHint()
        ? void 0
        : (e.preventDefault(), showLoginModal(e.currentTarget));
    });
  loginModal &&
    loginModal.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !loginModal.classList.contains("hidden")) {
        e.preventDefault();
        hideLoginModal();
      }
    });
  loginBackdrop &&
    loginBackdrop.addEventListener("click", function () {
      hideLoginModal();
    });
  loginForm && !document.getElementById("login-page") &&
    loginForm.addEventListener("submit", function (e) {
      e.preventDefault();
      const emailInput = document.getElementById("login-email"),
        passwordInput = document.getElementById("login-password"),
        email = emailInput ? emailInput.value.trim() : "",
        password = passwordInput ? passwordInput.value : "";
      performLogin(email, password, loginError, function () {
        window.location.href = "/profile";
      });
    });
  loginModalForm &&
    loginModalForm.addEventListener("submit", function (e) {
      e.preventDefault();
      const email = loginModalEmail ? loginModalEmail.value.trim() : "",
        password = loginModalPassword ? loginModalPassword.value : "";
      performLogin(email, password, loginModalError, function () {
        hideLoginModal();
        window.location.href = "/profile";
      });
    });
  loginCancelBack &&
    loginCancelBack !== loginModalCancel &&
    !document.getElementById("login-page") &&
    loginCancelBack.addEventListener("click", function (e) {
      e.preventDefault();
      window.location.href = "/";
    });
  loginModalCancel &&
    loginModalCancel.addEventListener("click", function (e) {
      e.preventDefault();
      hideLoginModal();
    });
  passkeyBtn && !document.getElementById("login-page") &&
    passkeyBtn.addEventListener("click", function (e) {
      e.preventDefault();
      const payload = window.gkrPasskeyPayload || null;
      performPasskeyFinish(payload, loginError, function () {
        window.location.href = "/profile";
      });
    });
  loginModalPasskeyBtn &&
    loginModalPasskeyBtn.addEventListener("click", function (e) {
      e.preventDefault();
      const payload = window.gkrPasskeyPayload || null;
      performPasskeyFinish(payload, loginModalError, function () {
        hideLoginModal();
        window.location.href = "/profile";
      });
    });
  const registerForm = document.getElementById("register-form");
  registerForm && !document.getElementById("register-submit") &&
    registerForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitRegister();
    });
  const profileForm = document.getElementById("profile-form");
  profileForm &&
    (loadProfileData(),
    profileForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitProfileUpdate();
    }));
  const changePasswordForm = document.getElementById("change-password-form");
  changePasswordForm &&
    changePasswordForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitPasswordChange();
    });
  const btnLogout = document.getElementById("btn-logout"),
    btnLogoutAll = document.getElementById("btn-logout-all");
  btnLogout &&
    btnLogout.addEventListener("click", function (e) {
      e.preventDefault();
      logoutCurrentSession();
    });
  btnLogoutAll &&
    btnLogoutAll.addEventListener("click", function (e) {
      e.preventDefault();
      logoutAllSessions();
    });
}
function setupAvatarUploadFromProfile() {
  const uploadBtn = document.getElementById("avatar-upload-button"),
    uploadInput = document.getElementById("avatar-upload-input"),
    msgBox = document.getElementById("avatar-upload-message");
  if (!uploadBtn || !uploadInput) return;
  uploadBtn.addEventListener("click", function (e) {
    e.preventDefault();
    uploadInput.click();
  });
  uploadInput.addEventListener("change", async function () {
    if (!uploadInput.files || 0 === uploadInput.files.length) return;
    const file = uploadInput.files[0];
    msgBox && (msgBox.textContent = "");
    let grantRes;
    try {
      grantRes = await authFetch("/auth/upload-grant", { method: "POST" });
    } catch (e) {
      msgBox && (msgBox.textContent = window.gkrAuthText("Avatar grant error."));
      uploadInput.value = "";
      return void 0;
    }
    if (!grantRes.ok) {
      let msg = "Avatar grant failed.";
      try {
        const data = await grantRes.json();
        data && data.detail && (msg = data.detail);
      } catch (e2) {}
      msgBox && (msgBox.textContent = window.gkrAuthText(msg, "Avatar grant failed."));
      uploadInput.value = "";
      return void 0;
    }
    let grant;
    try {
      grant = await grantRes.json();
    } catch (e3) {
      msgBox && (msgBox.textContent = window.gkrAuthText("Avatar grant response error."));
      uploadInput.value = "";
      return void 0;
    }
    const token = grant && grant.token ? String(grant.token) : "";
    if (!token) {
      msgBox && (msgBox.textContent = window.gkrAuthText("Avatar grant missing."));
      uploadInput.value = "";
      return void 0;
    }
    const formData = new FormData();
    formData.append("file", file);
    let res;
    try {
      const uploadHeaders = { "X-Upload-Token": token };
      addCsrfHeader(uploadHeaders, "POST");
      res = await fetch("/auth/upload/avatar", {
        method: "POST",
        headers: uploadHeaders,
        body: formData,
        credentials: "include",
      });
    } catch (e4) {
      msgBox && (msgBox.textContent = window.gkrAuthText("Avatar upload error."));
      uploadInput.value = "";
      return void 0;
    }
    if (!res.ok) {
      let msg = "Avatar upload failed.";
      try {
        const data = await res.json();
        data && data.detail && (msg = data.detail);
      } catch (e5) {}
      msgBox && (msgBox.textContent = window.gkrAuthText(msg, "Avatar upload failed."));
      uploadInput.value = "";
      return void 0;
    }
    let data;
    try {
      data = await res.json();
    } catch (e6) {
      uploadInput.value = "";
      return void 0;
    }
    const avatarImg = document.querySelector(
        ".profile-header-avatar img.avatar-img",
      ),
      avatarDefault = document.querySelector(
        ".profile-header-avatar .avatar-default",
      ),
      avatarEmoji = document.querySelector(
        ".profile-header-avatar .avatar-emoji",
      );
    avatarImg &&
      data.avatar_image &&
      ((avatarImg.src = data.avatar_image + "?t=" + Date.now()),
      setHidden(avatarImg, !1));
    setHidden(avatarDefault, !0);
    setHidden(avatarEmoji, !0);
    msgBox && (msgBox.textContent = window.gkrAuthText("Avatar updated."));
    uploadInput.value = "";
  });
}
function setAuthState(isAuthed, displayName, isAdmin) {
  const navUser = document.getElementById("nav-user"),
    navLoginBtn = document.getElementById("nav-login-btn"),
    nameSpan = document.getElementById("nav-user-name"),
    adminLink = document.querySelector("[data-nav-admin='1']"),
    workLinks = document.querySelectorAll("[data-nav-work='1']");
  if (!navUser || !navLoginBtn) return;
  isAuthed
    ? (navUser.classList.add("nav-user-visible"),
      setHidden(navLoginBtn, !0),
      nameSpan && displayName && (nameSpan.textContent = displayName),
      setHidden(adminLink, !isAdmin),
      workLinks.forEach(function (el) {
        el.classList.remove("nav-link-hidden");
      }))
    : (navUser.classList.remove("nav-user-visible"),
      setHidden(navLoginBtn, !1),
      setHidden(adminLink, !0),
      workLinks.forEach(function (el) {
        el.classList.add("nav-link-hidden");
      }));
}
function isProtectedPath(pathname) {
  if (!pathname) return !1;
  return (
    pathname === "/profile" ||
    pathname === "/ip" ||
    pathname === "/work" ||
    pathname === "/album" ||
    pathname.startsWith("/work/") ||
    pathname.startsWith("/album/")
  );
}
function initNavUser() {
  const navUser = document.getElementById("nav-user"),
    navUserButton = document.getElementById("nav-user-button"),
    navUserMenu = document.getElementById("nav-user-menu"),
    logoutBtn = document.getElementById("nav-logout-btn");
  function setStateFromData(data) {
    const name =
        (data && (data.display_name || data.user_id || data.email)) ||
        "Account",
      isAdmin = !!(data && (data.is_admin || data.is_superadmin));
    setAuthState(!0, name, isAdmin);
  }
  const shouldProbe =
    authStore.hasSessionHint() ||
    isProtectedPath(window.location.pathname || "");
  if (!shouldProbe) {
    setAuthState(!1);
  } else {
    authFetch("/auth/me", {
      method: "GET",
      headers: { Accept: "application/json" },
    })
      .then(function (res) {
        if (!res.ok) {
          res.status === 401 && authStore.clear();
          return void setAuthState(!1);
        }
        return res
          .json()
          .then(function (data) {
            authStore.setSessionHint();
            setStateFromData(data);
          })
          .catch(function () {
            authStore.clear();
            setAuthState(!1);
          });
      })
      .catch(function () {
        authStore.clear();
        setAuthState(!1);
      });
  }
  function closeMenu(ev) {
    (navUser && navUser.contains(ev.target)) ||
      (navUser && navUser.classList.remove("is-open"));
  }
  navUserButton &&
    navUserMenu &&
    navUser &&
    navUserButton.addEventListener("click", function (e) {
      e.preventDefault();
      const isOpen = navUser.classList.toggle("is-open");
      isOpen &&
        setTimeout(function () {
          document.addEventListener("click", closeMenu, { once: !0 });
        }, 0);
    });
  logoutBtn &&
    logoutBtn.addEventListener("click", function (e) {
      e.preventDefault();
      logoutCurrentSession();
    });
}
function setupTempAccessLinks() {
  const protectedLinks = document.querySelectorAll("[data-auth-link='1']");
  if (!protectedLinks.length) return;
  function getTempEmail() {
    let v = "";
    try {
      v = window.localStorage.getItem("gkr_temp_email") || "";
    } catch (e) {}
    return v;
  }
  function setTempEmail(email) {
    try {
      window.localStorage.setItem("gkr_temp_email", email || "");
    } catch (e) {}
  }
  const modal = document.getElementById("temp-access-modal"),
    backdrop = modal ? modal.querySelector(".temp-backdrop") : null,
    form = document.getElementById("temp-access-modal-form"),
    emailInput = document.getElementById("temp-access-email"),
    msgBox = document.getElementById("temp-access-msg"),
    submitBtn = document.getElementById("temp-access-submit");
  submitBtn && (submitBtn.type = "button");
  let pendingTarget = null;
  function showModal(targetPath) {
    modal &&
      ((pendingTarget = targetPath || "/"),
      modal.classList.remove("hidden"),
      emailInput && ((emailInput.value = getTempEmail()), emailInput.focus()),
      msgBox && (msgBox.textContent = ""));
  }
  function hideModal() {
    modal && (modal.classList.add("hidden"), (pendingTarget = null));
  }
  async function sendTempAccess(ev) {
    ev && (ev.preventDefault(), ev.stopPropagation());
    if (!pendingTarget) return;
    const email = emailInput ? emailInput.value.trim() : "";
    if (!email)
      return void (msgBox && (msgBox.textContent = window.gkrAuthText("Email is required.")));
    setTempEmail(email);
    msgBox && (msgBox.textContent = "");
    let res;
    try {
      res = await fetch("/auth/temp_request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email, target_path: pendingTarget }),
      });
    } catch (e) {
      return void (msgBox && (msgBox.textContent = window.gkrAuthText("Request failed.")));
    }
    if (!res.ok) {
      let msg = "Unable to send verification mail.";
      try {
        const data = await res.json();
        data && data.detail && (msg = data.detail);
      } catch (e2) {}
      return void (msgBox && (msgBox.textContent = window.gkrAuthText(msg)));
    }
    msgBox &&
      (msgBox.textContent =
        window.gkrAuthText("Verification mail sent. Please check the authentication in your mailbox."));
  }
  backdrop &&
    backdrop.addEventListener("click", function () {
      hideModal();
    });
  submitBtn && submitBtn.addEventListener("click", sendTempAccess);
  form && form.addEventListener("submit", sendTempAccess);
  protectedLinks.forEach(function (el) {
    el.addEventListener("click", function (e) {
      if (authStore && authStore.hasSessionHint()) return;
      const href = el.getAttribute("href") || "/";
      href.startsWith("/") && (e.preventDefault(), showModal(href));
    });
  });
}
function setupPasswordResetModal() {
  const modal = document.getElementById("password-reset-modal");
  const form = document.getElementById("password-reset-form");
  const emailInput = document.getElementById("password-reset-email");
  const errorBox = document.getElementById("password-reset-error");
  if (!modal || !form || !emailInput || !errorBox) return;

  const submit = form.querySelector('button[type="submit"]');
  const cancel = document.getElementById("password-reset-cancel");
  const backdrop = modal.querySelector("[data-password-reset-dismiss]");
  let opener = null;
  let pending = false;
  let revision = 0;

  function message(key, tone) {
    errorBox.textContent = window.gkrAuthText(key);
    setMsgTone(errorBox, tone);
  }

  function closeModal() {
    revision += 1;
    modal.classList.add("hidden");
    modal.setAttribute("aria-hidden", "true");
    if (opener?.isConnected) opener.focus();
    opener = null;
  }

  for (const id of ["open-password-reset-modal", "login-modal-reset-trigger"]) {
    document.getElementById(id)?.addEventListener("click", (event) => {
      event.preventDefault();
      opener = event.currentTarget;
      revision += 1;
      modal.classList.remove("hidden");
      modal.setAttribute("aria-hidden", "false");
      const source = document.getElementById(id === "open-password-reset-modal" ? "login-email" : "login-modal-email");
      emailInput.value = source?.value.trim() || "";
      message("", null);
      emailInput.focus();
    });
  }
  cancel?.addEventListener("click", closeModal);
  backdrop?.addEventListener("click", closeModal);
  modal.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      closeModal();
    }
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (pending) return;
    const email = emailInput.value.trim();
    if (!email) {
      message("Please enter your email.", "danger");
      return;
    }
    pending = true;
    const current = revision;
    if (submit) submit.disabled = true;
    message("Sending...", "accent");
    try {
      const response = await fetch("/auth/password_reset_request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ email }),
      });
      if (current !== revision) return;
      if (!response.ok) {
        message(response.status === 429 ? "Too many requests" : "Request failed.", "danger");
        return;
      }
      const data = await response.json();
      if (current !== revision) return;
      message(data?.ok === true ? "If an eligible account exists, a password reset link will be sent." : "Request failed.", data?.ok === true ? "accent" : "danger");
    } catch {
      if (current === revision) message("Network error. Please try again.", "danger");
    } finally {
      pending = false;
      if (submit) submit.disabled = false;
    }
  });
}
function initPage() {
  setupAuthUi();
  initNavUser();
  setupAvatarUploadFromProfile();
  setupTempAccessLinks();
  setupPasswordResetModal();
}
"loading" === document.readyState
  ? document.addEventListener("DOMContentLoaded", initPage)
  : initPage();
