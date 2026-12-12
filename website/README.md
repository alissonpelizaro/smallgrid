# SmallGrid website

The project website and documentation, published at
https://alissonpelizaro.github.io/smallgrid/.

- [Astro](https://astro.build/) static site with a custom design (no theme): a utility drawing set.
- Docs are Markdown files in `src/content/docs`, listed in `DOCS_NAV` in `src/lib/site.ts`.
- Search ("Lookup") combines a catalog of codes (`src/lib/catalog.ts`) with a
  [Pagefind](https://pagefind.app/) full-text index built after the site.
- The incident replay, example reports and screenshots come from the real software:
  `scripts/lab_data.py` and `scripts/screens.sh`.

```bash
npm ci
npm run dev       # http://localhost:4321/smallgrid/ (search needs a build)
npm run build     # dist/ + Pagefind index
npm run preview
```

Requires Node.js 24+. If a change to `src/lib/markdown.mjs` does not show up, delete `.astro/`
and `node_modules/.astro/` (Astro caches rendered Markdown).

Deployed by `.github/workflows/pages.yml` on every push to `main` that touches `website/`.
See [Contributing](https://alissonpelizaro.github.io/smallgrid/docs/project/contributing/).
