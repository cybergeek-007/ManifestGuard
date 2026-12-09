# ManifestGuard Companion

Use the companion to audit extensions installed in the current Chrome profile.

1. Open `chrome://extensions` and enable **Developer mode**.
2. Choose **Load unpacked** and select the folder that contains `manifest.json`. If you downloaded the full repository ZIP, open its extracted project folder and select the `extension/` subfolder.
3. On the dashboard, choose **Scan installed extensions** and **Share inventory and scan**.

Chrome's management permission supplies names, IDs, versions, enabled state, and permissions. The scan server receives that inventory and samples available Chrome Web Store packages. Hosted report links require a workspace key. Unpacked extensions and versions without matching store packages receive metadata-only findings.

For the toolbar workflow, open the companion, check the backend URL, and enter the workspace key if the server requires it. Choose **Audit my extensions**. The default backend is `http://localhost:8000`. The production API at `https://manifestguard-backend.onrender.com` opens the Vercel dashboard. Additional HTTPS backend hosts require permission when first used.

The dashboard bridge supports `https://manifest-guard.vercel.app`, `https://manifestguard.onrender.com`, and local dashboards on `localhost` or `127.0.0.1` at ports 5173 and 5181. For a custom deployment, add its frontend origin in `manifest.json`, `background.js`, and the API's `ALLOWED_ORIGINS`. Set `VITE_MANIFESTGUARD_COMPANION_ID` at frontend build time if the extension ID changes.
