import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/v1': 'http://localhost:4000' } },
  // La CSP no permite fuentes ni imágenes incrustadas como data:.
  build: { assetsInlineLimit: 0 },
});
