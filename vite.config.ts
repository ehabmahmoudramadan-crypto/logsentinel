import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Relative base: the site is served from a project path on GitHub Pages
// (https://<user>.github.io/logsentinel/) and from the root when previewing.
export default defineConfig({
  base: './',
  plugins: [react()],
  build: {
    target: 'es2022',
    assetsInlineLimit: 0,
  },
});
