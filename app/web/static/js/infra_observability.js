(function () {
  const form = document.getElementById("trust-path-form");
  if (!form) {
    return;
  }

  const { t, render } = window.gkrInfraLocale;

  const targetInput = document.getElementById("trust-path-target");
  const emptyState = document.getElementById("trust-path-empty");
  const loadingState = document.getElementById("trust-path-loading");
  const errorState = document.getElementById("trust-path-error");
  const resultPanel = document.getElementById("trust-path-result");

  const normalizedTarget = document.getElementById("trust-path-normalized");
  const dnsA = document.getElementById("trust-path-dns-a");
  const dnsAAAA = document.getElementById("trust-path-dns-aaaa");
  const dnsErrors = document.getElementById("trust-path-dns-errors");
  const dnssecStatus = document.getElementById("trust-path-dnssec-status");
  const dnssecNote = document.getElementById("trust-path-dnssec-note");
  const tlsSubjectCn = document.getElementById("trust-path-tls-subject-cn");
  const tlsIssuer = document.getElementById("trust-path-tls-issuer");
  const tlsSanCount = document.getElementById("trust-path-tls-san-count");
  const tlsNotBefore = document.getElementById("trust-path-tls-not-before");
  const tlsNotAfter = document.getElementById("trust-path-tls-not-after");
  const tlsChainLength = document.getElementById("trust-path-tls-chain-length");
  const tlsError = document.getElementById("trust-path-tls-error");
  const proxyStatus = document.getElementById("trust-path-proxy-status");
  const proxyServer = document.getElementById("trust-path-proxy-server");
  const proxyVia = document.getElementById("trust-path-proxy-via");
  const proxyXff = document.getElementById("trust-path-proxy-xff");
  const proxyXRealIp = document.getElementById("trust-path-proxy-x-real-ip");
  const proxyCfRay = document.getElementById("trust-path-proxy-cf-ray");
  const proxyXCache = document.getElementById("trust-path-proxy-x-cache");
  const proxyXServedBy = document.getElementById("trust-path-proxy-x-served-by");
  const proxyError = document.getElementById("trust-path-proxy-error");
  const notesList = document.getElementById("trust-path-notes");

  function show(element) {
    if (element) {
      element.classList.remove("u-hidden");
    }
  }

  function hide(element) {
    if (element) {
      element.classList.add("u-hidden");
    }
  }

  function text(value) {
    if (value === null || value === undefined || value === "") {
      return t("None");
    }
    return String(value);
  }

  function listText(values) {
    if (!Array.isArray(values) || values.length === 0) {
      return t("None");
    }
    return values.join(", ");
  }

  function renderNotes(notes) {
    notesList.innerHTML = "";
    if (!Array.isArray(notes) || notes.length === 0) {
      const li = document.createElement("li");
      li.className = "card-sub";
      li.textContent = t("No additional notes");
      notesList.appendChild(li);
      return;
    }
    notes.forEach(function (note) {
      const li = document.createElement("li");
      li.className = "card-sub";
      render(li, note);
      notesList.appendChild(li);
    });
  }

  function renderResult(payload) {
    normalizedTarget.textContent = text(payload.normalized_target);

    const dns = payload.dns || {};
    dnsA.textContent = listText(dns.a);
    dnsAAAA.textContent = listText(dns.aaaa);
    dnsErrors.textContent = "";
    if (!Array.isArray(dns.errors) || dns.errors.length === 0) {
      dnsErrors.textContent = t("None");
    } else {
      dns.errors.forEach(function (message, index) {
        if (index) dnsErrors.appendChild(document.createTextNode(", "));
        const span = document.createElement("span");
        render(span, message);
        dnsErrors.appendChild(span);
      });
    }

    const dnssec = payload.dnssec || {};
    render(dnssecStatus, dnssec.status);
    render(dnssecNote, dnssec.note);

    const tls = payload.tls || {};
    tlsSubjectCn.textContent = text(tls.subject_common_name);
    tlsIssuer.textContent = text(tls.issuer);
    tlsSanCount.textContent = text(tls.san_count);
    tlsNotBefore.textContent = text(tls.not_before);
    tlsNotAfter.textContent = text(tls.not_after);
    tlsChainLength.textContent = text(tls.chain_length);
    render(tlsError, tls.error);

    const proxy = payload.proxy_hints || {};
    proxyStatus.textContent = text(proxy.status_code);
    proxyServer.textContent = text(proxy.server);
    proxyVia.textContent = text(proxy.via);
    proxyXff.textContent = text(proxy.x_forwarded_for);
    proxyXRealIp.textContent = text(proxy.x_real_ip);
    proxyCfRay.textContent = text(proxy.cf_ray);
    proxyXCache.textContent = text(proxy.x_cache);
    proxyXServedBy.textContent = text(proxy.x_served_by);
    render(proxyError, proxy.error);

    renderNotes(payload.notes);
  }

  async function submitVerification(event) {
    event.preventDefault();

    const target = targetInput.value.trim();
    hide(errorState);
    hide(resultPanel);
    hide(emptyState);

    if (!target) {
      render(errorState, "Target is required");
      show(errorState);
      show(emptyState);
      return;
    }

    show(loadingState);

    try {
      const response = await fetch(
        "/api/observability/trust-path?target=" + encodeURIComponent(target),
        {
          method: "GET",
          headers: {
            Accept: "application/json"
          }
        }
      );

      const payload = await response.json();
      if (!response.ok) {
        const detail = payload && payload.detail ? payload.detail : "Request failed";
        throw new Error(detail);
      }

      renderResult(payload);
      show(resultPanel);
    } catch (error) {
      render(errorState, error instanceof Error ? error.message : "Unexpected error");
      show(errorState);
    } finally {
      hide(loadingState);
    }
  }

  form.addEventListener("submit", submitVerification);
})();
