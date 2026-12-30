(function () {
  "use strict";

  function bindDetailToggles() {
    var buttons = document.querySelectorAll(".audit-detail-toggle");
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        var row = button.closest("tr");
        if (!row || !row.nextElementSibling) {
          return;
        }
        var detailRow = row.nextElementSibling;
        var isHidden = detailRow.classList.contains("u-hidden");
        if (isHidden) {
          detailRow.classList.remove("u-hidden");
          button.setAttribute("aria-expanded", "true");
          button.textContent = gkrAdminText("Hide");
          return;
        }
        detailRow.classList.add("u-hidden");
        button.setAttribute("aria-expanded", "false");
        button.textContent = gkrAdminText("View");
      });
    });
  }

  function init() {
    bindDetailToggles();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
    return;
  }
  init();
})();
