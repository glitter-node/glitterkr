(function () {
  var tabs = document.querySelectorAll("[role='tab']");
  var panes = document.querySelectorAll("[role='tabpanel']");

  function activate(tabName, pushHash) {
    panes.forEach(function (pane) {
      var isActive = pane.getAttribute("data-infra-pane") === tabName;
      pane.hidden = !isActive;
      if (isActive) {
        pane.removeAttribute("aria-hidden");
      } else {
        pane.setAttribute("aria-hidden", "true");
      }
    });

    tabs.forEach(function (tab) {
      var isActive = tab.getAttribute("data-infra-tab") === tabName;
      tab.classList.toggle("admin-nav-item-active", isActive);
      tab.setAttribute("aria-selected", isActive ? "true" : "false");
      tab.setAttribute("tabindex", isActive ? "0" : "-1");
    });

    if (pushHash) {
      var hash = "#infra-" + tabName;
      if (window.location.hash !== hash) {
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", hash);
        } else {
          window.location.hash = hash;
        }
      }
    }
  }

  function getInitialTab() {
    var hash = (window.location.hash || "").replace(/^#/, "");
    if (hash.indexOf("infra-") === 0) {
      return hash.slice(6);
    }
    return tabs.length ? tabs[0].getAttribute("data-infra-tab") : "";
  }

  tabs.forEach(function (tab, index) {
    tab.addEventListener("click", function (event) {
      event.preventDefault();
      activate(tab.getAttribute("data-infra-tab"), true);
    });

    tab.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        var step = event.key === "ArrowDown" ? 1 : -1;
        var nextIndex = (index + step + tabs.length) % tabs.length;
        var nextTab = tabs[nextIndex];
        nextTab.focus();
        activate(nextTab.getAttribute("data-infra-tab"), true);
      }
    });
  });

  if (tabs.length && panes.length) {
    activate(getInitialTab(), false);
  }
})();
