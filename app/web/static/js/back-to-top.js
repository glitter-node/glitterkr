(function () {
  "use strict";

  var button = document.querySelector("[data-back-to-top]");
  if (!button || button.dataset.backToTopReady) return;
  button.dataset.backToTopReady = "1";

  var root = document.scrollingElement || document.documentElement;
  var primarySelector = "main, .app-main, .admin-main";
  var visible = false;
  var scheduled = false;

  function isScrollable(element) {
    if (!element || element.scrollHeight <= element.clientHeight) return false;
    var overflow = window.getComputedStyle(element).overflowY;
    return overflow === "auto" || overflow === "scroll";
  }

  function primaryScroller() {
    var candidates = Array.prototype.slice.call(document.querySelectorAll(primarySelector));
    candidates.push(document.body);
    for (var i = 0; i < candidates.length; i++) {
      var candidate = candidates[i];
      if (candidate !== root && isScrollable(candidate) && candidate.scrollTop > 0) return candidate;
    }
    return root;
  }

  function update() {
    var scroller = primaryScroller();
    var next = scroller.scrollHeight > scroller.clientHeight && scroller.scrollTop > 0;
    if (next === visible) return;
    visible = next;
    if (next) {
      button.hidden = false;
      window.requestAnimationFrame(function () {
        if (visible) button.classList.add("is-visible");
      });
    } else {
      button.classList.remove("is-visible");
      button.hidden = true;
    }
  }

  function scheduleUpdate() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(function () {
      scheduled = false;
      update();
    });
  }

  function scrollToTop() {
    var scroller = primaryScroller();
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var options = { top: 0, behavior: reduced ? "instant" : "smooth" };
    if (scroller === root) window.scrollTo(options);
    else scroller.scrollTo(options);
  }

  button.addEventListener("click", scrollToTop);
  window.addEventListener("scroll", scheduleUpdate, { passive: true });
  document.addEventListener("scroll", scheduleUpdate, { capture: true, passive: true });
  window.addEventListener("resize", scheduleUpdate, { passive: true });
  window.addEventListener("orientationchange", scheduleUpdate, { passive: true });
  window.addEventListener("load", scheduleUpdate, { once: true });
  window.addEventListener("pageshow", scheduleUpdate);
  document.addEventListener("load", scheduleUpdate, true);

  var resizeObserver = window.ResizeObserver ? new window.ResizeObserver(scheduleUpdate) : null;
  if (resizeObserver) {
    resizeObserver.observe(root);
    if (document.body && document.body !== root) resizeObserver.observe(document.body);
    var primary = document.querySelector(primarySelector);
    if (primary && primary !== root && primary !== document.body) resizeObserver.observe(primary);
  }

  var mutationRoot = document.querySelector(primarySelector);
  if (window.MutationObserver) {
    var mutationObserver = new window.MutationObserver(scheduleUpdate);
    if (document.body) mutationObserver.observe(document.body, { childList: true, characterData: true, subtree: true });
    if (mutationRoot) mutationObserver.observe(mutationRoot, { attributes: true, subtree: true });
  }

  update();
})();
