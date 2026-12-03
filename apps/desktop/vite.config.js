import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  // Relative asset paths work both on GitHub Pages project sites and in Electron.
  base: './',
  build: { outDir: 'dist', emptyOutDir: true }
});
