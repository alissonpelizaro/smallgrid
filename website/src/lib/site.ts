export const SITE = {
  name: 'SmallGrid',
  tagline: 'Open-source cybersecurity for small water and wastewater utilities',
  description:
    'Free, open-source cybersecurity for small water and wastewater utilities: passive Modbus/DNP3 network monitoring with MITRE ATT&CK for ICS detections, plain-language alerts, and a no-hardware self-check based on the EPA/CISA/FBI Top Cyber Actions.',
  repo: 'https://github.com/alissonpelizaro/smallgrid',
  editBase: 'https://github.com/alissonpelizaro/smallgrid/edit/main/website/',
};

const BASE = import.meta.env.BASE_URL.replace(/\/$/, '');

/** A site path ("/docs/") with the deployment base in front. */
export const url = (path: string) => BASE + path;

/** Docs navigation: the single source of truth for the sidebar and previous/next links. */
export const DOCS_NAV: { section: string; items: { slug: string; code: string; label: string }[] }[] = [
  {
    section: 'Start here',
    items: [{ slug: 'getting-started', code: 'G-001', label: 'Get started' }],
  },
  {
    section: 'Engine',
    items: [
      { slug: 'engine/overview', code: 'E-101', label: 'Overview' },
      { slug: 'engine/capture', code: 'E-102', label: 'Capture network traffic' },
      { slug: 'engine/usage', code: 'E-103', label: 'Usage guide' },
      { slug: 'engine/cli', code: 'E-104', label: 'Command reference' },
      { slug: 'engine/configuration', code: 'E-105', label: 'Site configuration' },
      { slug: 'engine/detections', code: 'E-106', label: 'Detections' },
      { slug: 'engine/reports', code: 'E-107', label: 'Reports and file formats' },
      { slug: 'engine/lab', code: 'E-108', label: 'The lab' },
      { slug: 'engine/python-api', code: 'E-109', label: 'Python API' },
    ],
  },
  {
    section: 'Community',
    items: [
      { slug: 'community/overview', code: 'C-201', label: 'Overview' },
      { slug: 'community/self-check', code: 'C-202', label: 'Self-check and documents' },
      { slug: 'community/exposure', code: 'C-203', label: 'Internet exposure check' },
      { slug: 'community/self-hosting', code: 'C-204', label: 'Self-hosting' },
      { slug: 'community/privacy', code: 'C-205', label: 'Privacy and safety' },
    ],
  },
  {
    section: 'Reference',
    items: [
      { slug: 'reference/attack-mapping', code: 'R-301', label: 'MITRE ATT&CK for ICS' },
      { slug: 'reference/top-cyber-actions', code: 'R-302', label: 'Top Cyber Actions' },
      { slug: 'reference/protocols', code: 'R-303', label: 'Protocols and ports' },
      { slug: 'reference/glossary', code: 'R-304', label: 'Glossary' },
      { slug: 'reference/faq', code: 'R-305', label: 'FAQ' },
    ],
  },
  {
    section: 'Project',
    items: [
      { slug: 'project/roadmap', code: 'P-401', label: 'Roadmap' },
      { slug: 'project/contributing', code: 'P-402', label: 'Contributing' },
      { slug: 'project/security', code: 'P-403', label: 'Security policy' },
      { slug: 'project/license', code: 'P-404', label: 'License and credits' },
    ],
  },
];

export const DOCS_ORDER = DOCS_NAV.flatMap((s) => s.items.map((i) => ({ ...i, section: s.section })));
