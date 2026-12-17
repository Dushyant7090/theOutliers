import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const apiPort = process.env.PORTAL_API_PORT || '8005';
const uiPort = Number(process.env.PORTAL_UI_PORT || 5175);

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: uiPort,
    host: '127.0.0.1',
    proxy: {
      '/api': `http://127.0.0.1:${apiPort}`,
    },
  },
});
