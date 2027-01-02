(() => {
    const notice = document.getElementById("vlog-notice");
    if (!notice) return;
    const close = () => { notice.hidden = true; };
    document.getElementById("vlog-notice-close")?.addEventListener("click", close);
    document.addEventListener("keydown", event => {
        if (event.key === "Escape") close();
    });
    const url = new URL(window.location.href);
    if (url.searchParams.has("sent")) {
        url.searchParams.delete("sent");
        history.replaceState(history.state, "", url);
    }
})();
