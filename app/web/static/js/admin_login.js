(() => {
function setAdminLoginError(text) {
  var box = document.getElementById("admin-login-error");
  if (!box) return;
  box.textContent = window.gkrAuthText(text, "Login failed.");
}

function setLoginError(text) {
  var box = document.getElementById("login-error");
  if (!box) return;
  box.textContent = window.gkrAuthText(text, "Login failed.");
}

function getNextRedirectUrl() {
  var search = window.location.search || "";
  if (!search || search.length < 2) return "/";

  var params = search.substring(1).split("&");

  for (var i = 0; i < params.length; i++) {
    var pair = params[i].split("=");

    if (pair[0] === "next") {
      try {
        return decodeURIComponent(pair[1] || "") || "/";
      } catch (e) {
        return "/";
      }
    }
  }

  return "/";
}

function performLogin(email, password, onSuccess, onError) {
  fetch("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ email: email, password: password }),
  })
    .then(function (res) {
      if (!res.ok) {
        return res
          .json()
          .catch(function () {
            return {};
          })
          .then(function (data) {
            var msg = "Login failed.";
            if (data && data.detail) msg = data.detail;
            throw new Error(msg);
          });
      }

      return res.json().catch(function () {
        return {};
      });
    })
    .then(function (data) {
      try {
        window.sessionStorage.removeItem("gkr_access_token");
      } catch (e) {}

      try {
        window.localStorage.setItem("gkr_has_session", "1");
      } catch (e) {}

      if (typeof onSuccess === "function") {
        onSuccess(data || {});
      }
    })
    .catch(function (err) {
      if (typeof onError === "function") {
        onError(err);
      }
    });
}

function setupAdminLoginForm() {
  var form = document.getElementById("admin-login-form");
  if (!form) return;

  form.addEventListener("submit", function (e) {
    e.preventDefault();

    var emailInput = document.getElementById("admin-login-email");
    var pwInput = document.getElementById("admin-login-password");

    var email = emailInput ? emailInput.value.trim() : "";
    var password = pwInput ? pwInput.value : "";

    setAdminLoginError("");

    if (!email || !password) {
      setAdminLoginError("Email and password are required.");
      return;
    }

    performLogin(
      email,
      password,
      function () {
        window.location.href = "/admin/console/users";
      },
      function (err) {
        setAdminLoginError(err && err.message ? err.message : "Login failed.");
      },
    );
  });
}

function setupUserLoginForm() {
  var form = document.getElementById("login-form");
  if (!form) return;

  form.addEventListener("submit", function (e) {
    e.preventDefault();

    var emailInput = document.getElementById("login-email");
    var pwInput = document.getElementById("login-password");

    var email = emailInput ? emailInput.value.trim() : "";
    var password = pwInput ? pwInput.value : "";

    setLoginError("");

    if (!email || !password) {
      setLoginError("Email and password are required.");
      return;
    }

    performLogin(
      email,
      password,
      function () {
        window.location.href = getNextRedirectUrl();
      },
      function (err) {
        setLoginError(err && err.message ? err.message : "Login failed.");
      },
    );
  });
}

function showLoginPasswordResetModal() {
  var modal = document.getElementById("login-password-reset-modal");
  if (!modal) return;

  modal.classList.remove("hidden");
  modal.setAttribute("aria-hidden", "false");
}

function hideLoginPasswordResetModal() {
  var modal = document.getElementById("login-password-reset-modal");
  if (!modal) return;

  modal.classList.add("hidden");
  modal.setAttribute("aria-hidden", "true");

  var emailInput = document.getElementById("login-password-reset-email");
  if (emailInput) emailInput.value = "";

  var errorBox = document.getElementById("login-password-reset-error");
  if (errorBox) errorBox.textContent = "";
}

function setupLoginPasswordResetModal() {
  var openButton = document.getElementById("open-password-reset-modal");
  var cancelButton = document.getElementById("login-password-reset-cancel");
  var modal = document.getElementById("login-password-reset-modal");
  var backdrop = null;

  if (modal) {
    backdrop = modal.querySelector("[data-password-reset-dismiss]");
  }

  if (openButton) {
    openButton.addEventListener("click", function () {
      showLoginPasswordResetModal();
    });
  }

  if (cancelButton) {
    cancelButton.addEventListener("click", function () {
      hideLoginPasswordResetModal();
    });
  }

  if (backdrop) {
    backdrop.addEventListener("click", function () {
      hideLoginPasswordResetModal();
    });
  }
}

function setupLoginCancelBack() {
  var cancelLink = document.querySelector(".login-cancel-link");
  if (!cancelLink) return;

  cancelLink.addEventListener("click", function (e) {
    e.preventDefault();

    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = "/";
    }
  });
}

function initLoginScripts() {
  setupAdminLoginForm();
  setupUserLoginForm();
  setupLoginPasswordResetModal();
  setupLoginCancelBack();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initLoginScripts);
} else {
  initLoginScripts();
}

})();
