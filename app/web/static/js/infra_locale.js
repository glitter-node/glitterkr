(function () {
  const shell = document.querySelector(".infra-shell");
  let messages = {};
  if (shell) {
    try {
      messages = JSON.parse(shell.dataset.infraMessages || "{}");
    } catch (error) {
      messages = {};
    }
  }

  function has(message) {
    return Object.prototype.hasOwnProperty.call(messages, message);
  }

  function t(message) {
    return has(message) ? messages[message] : message;
  }

  function diagnostic(message) {
    const value = message === null || message === undefined || message === "" ? "None" : String(message);
    if (has(value)) return { value: t(value), original: false };
    const patterns = [
      [/^RRSIG observed on (A|AAAA|SOA) response$/, "RRSIG observed on {type} response", "{type}"],
      [/^DNSSEC check timed out on (A|AAAA|SOA)$/, "DNSSEC check timed out on {type}", "{type}"],
      [/^Certificate expires in (-?\d+) day\(s\)$/, "Certificate expires in {days} day(s)", "{days}"],
      [/^Health endpoint returned (\d{3})$/, "Health endpoint returned {status}", "{status}"]
    ];
    for (const [pattern, key, token] of patterns) {
      const match = value.match(pattern);
      if (match && has(key)) return { value: t(key).replace(token, match[1]), original: false };
    }
    return { value, original: true };
  }

  function render(element, message) {
    const result = diagnostic(message);
    element.textContent = result.value;
    if (result.original) element.setAttribute("lang", "en");
    else element.removeAttribute("lang");
  }

  window.gkrInfraLocale = { t, render };
})();
