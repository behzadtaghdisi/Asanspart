import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In development the panel runs separately: ASP_PANEL=http://127.0.0.1:2053/basepath npm run dev
const panel = process.env.ASP_PANEL ?? 'http://127.0.0.1:2053';

export default defineConfig({
  base: './',
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom', 'react-router', '@tanstack/react-query'],
          mantine: ['@mantine/core', '@mantine/hooks', '@mantine/modals', '@mantine/notifications'],
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': { target: panel, changeOrigin: true, rewrite: (p) => new URL(panel).pathname.replace(/\/$/, '') + p },
    },
  },
});
