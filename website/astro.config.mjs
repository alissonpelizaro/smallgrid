import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { createCssVariablesTheme } from 'shiki/core';
import { rehypeBaseLinks, remarkCallouts } from './src/lib/markdown.mjs';

const base = '/smallgrid';

export default defineConfig({
  site: 'https://alissonpelizaro.github.io',
  base,
  trailingSlash: 'always',
  integrations: [sitemap()],
  markdown: {
    shikiConfig: {
      // Code colors come from CSS variables, so code blocks follow the site palette in both themes.
      theme: createCssVariablesTheme({ name: 'smallgrid', variablePrefix: '--code-' }),
    },
    remarkPlugins: [remarkCallouts],
    rehypePlugins: [[rehypeBaseLinks, { base }]],
  },
});
