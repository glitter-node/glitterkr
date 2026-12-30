(() => {
  const source = document.getElementById("admin-locale-data");
  let messages = {};
  try {
    messages = JSON.parse(source?.dataset.adminMessages || "{}");
  } catch {}
  const lookup = message => typeof message === "string" && Object.hasOwn(messages, message) ? messages[message] : message;
  window.gkrAdminText = (message, parameters = {}) => {
    const value = lookup(message);
    return typeof value === "string" ? value.replace(/\{([a-zA-Z_]+)\}/g, (match, key) => Object.hasOwn(parameters, key) ? String(parameters[key]) : match) : value;
  };
  window.gkrAdminEscape = value => String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
  window.gkrAdminHTML = (message, parameters) => gkrAdminEscape(gkrAdminText(message, parameters));
  const labels = Object.freeze({
    open: "Open", approved: "Approved", rejected: "Rejected", expired: "Expired", new: "New",
    OK: "OK", PARTIAL: "PARTIAL", DOWN: "DOWN", ERROR: "ERROR", NA: "NA",
    photo: "Photo", media: "Media", project: "Project", archive: "Archive", video: "Video", audio: "Audio", file: "File",
    public: "Public", private: "Private", unlisted: "Unlisted"
  });
  window.gkrAdminStatus = code => Object.hasOwn(labels, code) ? gkrAdminText(labels[code]) : code;
  window.gkrAdminError = (message, fallback) => {
    if (typeof message === "string" && Object.hasOwn(messages, message)) return messages[message];
    if (typeof message === "string" && Object.values(messages).includes(message)) return message;
    return gkrAdminText(fallback);
  };
})();
