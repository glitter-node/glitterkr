(function () {
  const button = document.getElementById("policy-drift-run");
  if (!button) return;
  const { t, render } = window.gkrInfraLocale;
  const empty = document.getElementById("policy-drift-empty");
  const loading = document.getElementById("policy-drift-loading");
  const error = document.getElementById("policy-drift-error");
  const result = document.getElementById("policy-drift-result");
  const checks = document.getElementById("policy-drift-checks");

  function show(element) {
    if (element) element.classList.remove("u-hidden");
  }

  function hide(element) {
    if (element) element.classList.add("u-hidden");
  }

  function statusLabel(status) {
    return status === "ok" ? "OK" : status === "warning" ? "Warning" : "Drift detected";
  }

  function renderChecks(items) {
    checks.textContent = "";
    if (!Array.isArray(items) || items.length === 0) {
      const row = document.createElement("li");
      row.className = "card-sub";
      row.textContent = t("No checks were returned");
      checks.appendChild(row);
      return;
    }
    items.forEach(function (item) {
      const row = document.createElement("li");
      row.className = "card-sub";
      [item && item.name || "Unknown policy", statusLabel(item && item.status || "drift"), item && item.message || "No details provided"].forEach(function (value, index) {
        if (index) row.appendChild(document.createTextNode(" · "));
        const span = document.createElement("span");
        render(span, value);
        row.appendChild(span);
      });
      checks.appendChild(row);
    });
  }

  async function run() {
    hide(error);
    hide(result);
    hide(empty);
    show(loading);
    button.disabled = true;
    try {
      const response = await fetch("/_ops/observability/drift-detector", {
        method: "GET",
        headers: { Accept: "application/json" }
      });
      const payload = await response.json();
      if (!response.ok || !payload.ok) throw new Error(payload && (payload.error || (typeof payload.detail === "string" && payload.detail)) || "Drift detection failed");
      renderChecks(payload.checks);
      show(result);
    } catch (exception) {
      render(error, exception instanceof Error ? exception.message : "Unexpected error");
      show(error);
      show(empty);
    } finally {
      hide(loading);
      button.disabled = false;
    }
  }

  button.addEventListener("click", run);
})();
