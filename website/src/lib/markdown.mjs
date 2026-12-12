// Small markdown plugins, so the docs need no extra dependencies.

const CALLOUTS = { NOTE: 'Note', TIP: 'Tip', IMPORTANT: 'Important', WARNING: 'Warning', CAUTION: 'Caution' };

function walk(node, fn) {
  fn(node);
  for (const child of node.children ?? []) walk(child, fn);
}

/** GitHub-style alerts: a blockquote starting with [!NOTE], [!TIP], [!WARNING]... becomes an <aside>. */
export function remarkCallouts() {
  return (tree) =>
    walk(tree, (node) => {
      if (node.type !== 'blockquote') return;
      const first = node.children?.[0];
      const text = first?.type === 'paragraph' ? first.children?.[0] : null;
      const match = text?.type === 'text' && text.value.match(/^\[!(\w+)\]\s*/);
      if (!match || !CALLOUTS[match[1]]) return;
      const kind = match[1];
      text.value = text.value.slice(match[0].length);
      if (!text.value) first.children.shift();
      if (first.children[0]?.type === 'break') first.children.shift();
      if (!first.children.length) node.children.shift();
      node.data = { hName: 'aside', hProperties: { className: ['callout', `callout-${kind.toLowerCase()}`] } };
      node.children.unshift({
        type: 'paragraph',
        data: { hProperties: { className: ['callout-title'] } },
        children: [{ type: 'text', value: CALLOUTS[kind] }],
      });
    });
}

/** Prefix root-relative links and images with the site base, and mark external links. */
export function rehypeBaseLinks({ base }) {
  const fix = (value) =>
    typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') && !value.startsWith(base + '/')
      ? base + value
      : value;
  return (tree) =>
    walk(tree, (node) => {
      // HTML written inside the markdown (figures, definition lists) stays a raw string here.
      if (node.type === 'raw') {
        node.value = node.value.replace(/\s(href|src)="([^"]*)"/g, (m, attr, value) => ` ${attr}="${fix(value)}"`);
        return;
      }
      if (node.type !== 'element') return;
      const p = node.properties ?? {};
      if (node.tagName === 'a' && p.href) {
        p.href = fix(p.href);
        if (/^https?:\/\//.test(p.href)) p.rel = ['noopener'];
      }
      if (node.tagName === 'img' && p.src) {
        p.src = fix(p.src);
        p.loading ??= 'lazy';
      }
      if (node.tagName === 'table' && !node.data?.wrapped) {
        // Wide tables scroll on small screens instead of breaking the layout.
        const table = { ...node, data: { ...node.data, wrapped: true } };
        node.tagName = 'div';
        node.properties = { className: ['table-wrap'] };
        node.children = [table];
      }
    });
}
