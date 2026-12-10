(function () {
    // Mobile public navigation toggle
    const toggleBtn = document.getElementById("pub-mobile-toggle");
    const navEl = document.getElementById("pub-nav");
    if (toggleBtn && navEl) {
        toggleBtn.addEventListener("click", () => {
            const expanded = navEl.classList.toggle("open");
            toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
        });
    }

    // Interactive Demo Preview tab switcher
    const tabButtons = document.querySelectorAll(".demo-tab-btn");
    const panels = document.querySelectorAll(".demo-panel");
    tabButtons.forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-demo-target");
            tabButtons.forEach((b) => {
                b.classList.toggle("active", b === btn);
                b.setAttribute("aria-selected", b === btn ? "true" : "false");
            });
            panels.forEach((p) => {
                p.classList.toggle("active", p.id === targetId);
            });
        });
    });

    // Copy-to-clipboard buttons for installer PowerShell commands
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-copy-target");
            const el = id ? document.getElementById(id) : null;
            if (!el) return;
            const text = (el.textContent || "").trim();
            if (!text) return;
            try {
                await navigator.clipboard.writeText(text);
                const prev = btn.textContent;
                btn.textContent = "COPIED";
                setTimeout(() => {
                    btn.textContent = prev;
                }, 1500);
            } catch (_err) {
                btn.textContent = "SELECT & COPY";
            }
        });
    });
})();
