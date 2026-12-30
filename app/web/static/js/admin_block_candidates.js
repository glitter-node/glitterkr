(function () {
  "use strict";

  function bindActions() {
    var forms = document.querySelectorAll(".block-candidate-action-form");
    forms.forEach(function (form) {
      form.addEventListener("submit", function (event) {
        var action = form.getAttribute("data-action") || "action";
        var ip = form.getAttribute("data-ip") || "";
        var text = action === "approve" ? gkrAdminText("Approve candidate for IP {ip}?", {ip: ip}) : gkrAdminText("Reject candidate for IP {ip}?", {ip: ip});
        if (!window.confirm(text)) {
          event.preventDefault();
        }
      });
    });
  }

  function init() {
    bindActions();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
    return;
  }
  init();
})();
