(() => {
  const source = document.getElementById("auth-locale-data");
  let messages = {};
  try {
    messages = JSON.parse(source?.dataset.authMessages || "{}");
  } catch {}
  window.gkrAuthText = (message, fallback = "Request failed.") => {
    if (message === "" || message == null) return "";
    if (typeof message === "string" && Object.hasOwn(messages, message)) return messages[message];
    return Object.hasOwn(messages, fallback) ? messages[fallback] : fallback;
  };
})();
