import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Production builds get a strict Content-Security-Policy; dev needs inline scripts for hot reload.
const csp = {
  name: "agentgate-csp",
  apply: "build",
  transformIndexHtml: (html) =>
    html.replace(
      "<!--csp-->",
      `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'">`
    ),
};

export default defineConfig({
  plugins: [react(), csp],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Same-origin to the browser, so no CORS and the API never needs to be exposed beyond loopback.
    proxy: { "/api": { target: "http://127.0.0.1:8000", changeOrigin: false } },
  },
});
