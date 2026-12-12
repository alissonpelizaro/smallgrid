// Exact-code lookup for the search panel, like a parts catalog: type a detection id, an ATT&CK technique,
// a port, a sheet number, a command or a setting and jump straight to where it is documented.
import { DOCS_ORDER, url } from './site';

export type CatalogEntry = { key: string; aliases?: string[]; kind: string; label: string; href: string };

const d = (slug: string, anchor = '') => url(`/docs/${slug}/${anchor ? `#${anchor}` : ''}`);

const detections: CatalogEntry[] = [
  ['D1', 'New device or new connection to control equipment'],
  ['D2', 'Control command from an unexpected device'],
  ['D3', 'Process value set outside its safe limits or normal range'],
  ['D4', 'Control command at an unusual hour'],
  ['D5', 'Program download, restart or stop of a controller'],
  ['D6', 'Remote access software or remote sessions'],
  ['D7', 'Network scan or device identification requests'],
  ['D8', 'Control device reached from, or talking to, the internet'],
].map(([key, label]) => ({ key, kind: 'Detection', label, href: d('engine/detections', key.toLowerCase()) }));

const techniques: CatalogEntry[] = [
  ['T0855', 'Unauthorized Command Message — D2, D4'],
  ['T0836', 'Modify Parameter — D3'],
  ['T0843', 'Program Download — D5'],
  ['T0816', 'Device Restart/Shutdown — D5'],
  ['T0822', 'External Remote Services — D6'],
  ['T0886', 'Remote Services — D6'],
  ['T0846', 'Remote System Discovery — D7'],
  ['T0888', 'Remote System Information Discovery — D7'],
  ['T0883', 'Internet Accessible Device — D8'],
].map(([key, label]) => ({ key, kind: 'ATT&CK for ICS', label, href: d('reference/attack-mapping', key.toLowerCase()) }));

const ports: CatalogEntry[] = [
  ['502', 'Modbus/TCP — decoded in depth'],
  ['20000', 'DNP3 — decoded in depth'],
  ['102', 'Siemens S7 (s7comm)'],
  ['44818', 'EtherNet/IP'],
  ['2404', 'IEC 60870-5-104'],
  ['47808', 'BACnet'],
  ['4840', 'OPC UA'],
  ['1911', 'Niagara Fox'],
  ['4911', 'Niagara Fox (TLS)'],
  ['9600', 'Omron FINS'],
  ['18245', 'GE SRTP'],
  ['20256', 'Unitronics PCOM'],
  ['22', 'SSH — remote access'],
  ['23', 'Telnet — remote access'],
  ['3389', 'RDP — remote access'],
  ['5900', 'VNC — remote access (also 5901–5903)'],
  ['5938', 'TeamViewer — remote access'],
  ['6568', 'AnyDesk — remote access'],
].map(([key, label]) => ({
  key,
  aliases: [`PORT ${key}`, `${key}/TCP`, `${key}/UDP`],
  kind: 'Port',
  label,
  href: d('reference/protocols', Number(key) < 1000 || label.includes('remote') ? 'remote-access-ports' : 'industrial-ports'),
}));

const sheets: CatalogEntry[] = DOCS_ORDER.map((s) => ({
  key: s.code,
  aliases: [s.code.replace('-', '')],
  kind: `Sheet — ${s.section}`,
  label: s.label,
  href: d(s.slug),
}));

const commands: CatalogEntry[] = [
  { key: 'smallgrid learn', kind: 'Command', label: 'Learn a baseline from captures', href: d('engine/cli', 'smallgrid-learn') },
  { key: 'smallgrid analyze', kind: 'Command', label: 'Find unusual activity in captures', href: d('engine/cli', 'smallgrid-analyze') },
  { key: 'smallgrid inventory', kind: 'Command', label: 'List the devices seen in captures', href: d('engine/cli', 'smallgrid-inventory') },
  { key: 'smallgrid lab', kind: 'Command', label: 'Run the synthetic lab and print a scorecard', href: d('engine/cli', 'smallgrid-lab') },
  { key: 'smallgrid-community serve', kind: 'Command', label: 'Run the self-check web app', href: d('community/self-hosting', 'run-it') },
  { key: 'smallgrid-community recheck', kind: 'Command', label: 'Monthly re-check and email', href: d('community/self-hosting', 'schedule-the-monthly-re-check') },
  { key: 'smallgrid-community kev-update', kind: 'Command', label: 'Refresh the CISA KEV catalog', href: d('community/self-hosting', 'schedule-the-monthly-re-check') },
  { key: '--learn-hours', kind: 'Option', label: 'Learn from the start of the capture instead of a baseline', href: d('engine/cli', 'smallgrid-analyze') },
  { key: '--baseline', kind: 'Option', label: 'Baseline file for analyze', href: d('engine/cli', 'smallgrid-analyze') },
];

const settings: CatalogEntry[] = [
  ...[
    'SMALLGRID_DB',
    'SMALLGRID_DATA_DIR',
    'SMALLGRID_EXPOSURE_PROVIDER',
    'SHODAN_API_KEY',
    'SMALLGRID_TRUSTED_PROXY_HOPS',
    'SMALLGRID_BASE_URL',
    'SMALLGRID_CHECK_COOLDOWN',
    'SMTP_HOST',
    'SMTP_PORT',
    'SMTP_USER',
    'SMTP_PASSWORD',
    'SMTP_FROM',
  ].map((key) => ({ key, kind: 'Environment variable', label: 'Community setting', href: d('community/self-hosting', 'configuration') })),
  ...['timezone', 'internal_networks', 'scan_threshold', 'scan_window', 'tags'].map((key) => ({
    key,
    aliases: [key === 'tags' ? '[[tags]]' : key],
    kind: 'site.toml key',
    label: 'Engine site configuration',
    href: d('engine/configuration', `cfg-${key}`),
  })),
];

export const CATALOG: CatalogEntry[] = [...detections, ...techniques, ...ports, ...sheets, ...commands, ...settings];
