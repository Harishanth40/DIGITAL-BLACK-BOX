(async function () {
    const statusEl = document.getElementById("cb-status");
    const csrfToken = document.body.getAttribute("data-csrf") || "";
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
    const queryParams = new URLSearchParams(window.location.search);
    const accessToken = hashParams.get("access_token") || queryParams.get("access_token");
    const refreshToken = hashParams.get("refresh_token") || queryParams.get("refresh_token") || "";
    const type = hashParams.get("type") || queryParams.get("type") || "signup";
    const expiresIn = parseInt(hashParams.get("expires_in") || "3600", 10);

    if (!accessToken) {
        if (statusEl) {
            statusEl.innerText = "Email verified. Redirecting to Sign In...";
        }
        setTimeout(() => {
            window.location.href = "/auth/login";
        }, 1200);
        return;
    }

    try {
        const res = await fetch("/auth/session-from-callback", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrfToken
            },
            body: JSON.stringify({
                access_token: accessToken,
                refresh_token: refreshToken,
                type: type,
                expires_in: expiresIn
            })
        });
        const data = await res.json();
        if (!res.ok) {
            if (statusEl) {
                statusEl.innerText = data.error || "Token verification failed.";
            }
            return;
        }
        window.location.replace(data.redirect || "/cloud");
    } catch (err) {
        if (statusEl) {
            statusEl.innerText = "Unable to complete authentication callback.";
        }
    }
})();
