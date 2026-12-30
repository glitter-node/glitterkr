(() => {
    const status = document.getElementById("g7-copy-status");

    if (!status || !navigator.clipboard?.writeText) return;

    document.querySelectorAll("[data-g7-copy]").forEach((button) => {
        const source = document.getElementById(button.dataset.g7Copy);

        if (!source) return;

        button.hidden = false;

        button.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(source.textContent.trim());
                status.textContent = status.dataset.copied || "Copied.";
            } catch {
                status.textContent = status.dataset.copyFailed || "Copy failed. Select and copy the value manually.";
            }
        });
    });
})();
