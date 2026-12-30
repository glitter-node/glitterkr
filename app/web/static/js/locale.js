(() => {
    const select = document.getElementById("gkr-language");

    if (!select || select.disabled) {
        return;
    }

    select.addEventListener("change", () => {
        const url = new URL(window.location.href);
        url.searchParams.set("lang", select.value);
        window.location.assign(url.href);
    });
})();
