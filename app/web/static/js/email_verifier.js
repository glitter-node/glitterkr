(() => {
    const form = document.querySelector("[data-ev-form]");
    const result = document.querySelector("[data-ev-result]");
    if (!form || !result) return;
    const button = form.querySelector('button[type="submit"]');
    let busy = false;

    function message(key, fallback) {
        result.textContent = result.dataset[key] || fallback;
        result.hidden = false;
    }

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (busy) return;
        busy = true;
        if (button) button.disabled = true;
        result.setAttribute("aria-busy", "true");
        message("loading", "Loading...");
        try {
            const response = await fetch(form.action, {
                method: "POST",
                body: new FormData(form),
                headers: {Accept: "text/html"}
            });
            const type = response.headers.get("content-type") || "";
            if (!type.includes("text/html") || response.redirected) {
                message("error", "Request failed.");
                return;
            }
            const html = await response.text();
            const parsed = new DOMParser().parseFromString(html, "text/html");
            const fragment = parsed.querySelector("[data-ev-fragment]");
            if (!fragment || fragment.lang !== document.documentElement.lang) {
                message("error", "Request failed.");
                return;
            }
            result.replaceChildren(fragment);
            result.scrollIntoView({behavior: "smooth", block: "start"});
        } catch {
            message("network", "Network error.");
        } finally {
            busy = false;
            if (button) button.disabled = false;
            result.removeAttribute("aria-busy");
        }
    });
})();
