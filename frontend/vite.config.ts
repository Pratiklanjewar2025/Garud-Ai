import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    chunkSizeWarningLimit: 1200,
    rollupOptions: {
      output: {
        manualChunks: {
          'three-vendor': ['three', '@react-three/fiber', '@react-three/drei'],
          'gsap-vendor': ['gsap'],
        },
      },
    },
  },
  server: {
    port: 5173,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
      '/ready': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
    },
  },
  preview: {
    port: 5173,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
      '/ready': {
        target: 'http://127.0.0.1:4173',
        changeOrigin: true,
      },
    },
  },
});
