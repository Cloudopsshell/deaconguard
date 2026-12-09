/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
module.exports = {
  docs: [
    'index',
    'quick-start',
    {
      type: 'category',
      label: 'Installation',
      collapsed: false,
      items: [
        'installation/requirements',
        'installation/install-script',
        'installation/manual-install',
        'installation/docker',
        'installation/kubernetes',
        'installation/upgrade',
        'installation/uninstall',
      ],
    },
    {
      type: 'category',
      label: 'Upgrade notes',
      link: { type: 'doc', id: 'upgrade-notes/index' },
      items: [
        { type: 'category', label: '1.39', collapsed: true, items: ['upgrade-notes/v1-39/v1-39-0'] },
        { type: 'category', label: '1.38', collapsed: true, items: ['upgrade-notes/v1-38/v1-38-0'] },
        { type: 'category', label: '1.37', collapsed: true, items: ['upgrade-notes/v1-37/v1-37-0'] },
        { type: 'category', label: '1.36', collapsed: true, items: ['upgrade-notes/v1-36/v1-36-2', 'upgrade-notes/v1-36/v1-36-1', 'upgrade-notes/v1-36/v1-36-0'] },
        { type: 'category', label: '1.35', collapsed: true, items: ['upgrade-notes/v1-35/v1-35-0'] },
        { type: 'category', label: '1.34', collapsed: true, items: ['upgrade-notes/v1-34/v1-34-0'] },
        { type: 'category', label: '1.33', collapsed: true, items: ['upgrade-notes/v1-33/v1-33-1', 'upgrade-notes/v1-33/v1-33-0'] },
        { type: 'category', label: '1.32', collapsed: true, items: ['upgrade-notes/v1-32/v1-32-0'] },
        { type: 'category', label: '1.31', collapsed: true, items: ['upgrade-notes/v1-31/v1-31-0'] },
        { type: 'category', label: '1.30', collapsed: true, items: ['upgrade-notes/v1-30/v1-30-0'] },
      ],
    },
    {
      type: 'category',
      label: 'Using DeaconGuard',
      collapsed: false,
      items: ['usage/server', 'usage/agents', 'usage/vulnerabilities', 'usage/libraries-and-sbom', 'usage/containers', 'usage/images', 'usage/ci-cd', 'usage/config-checks', 'usage/host-changes', 'usage/attack-paths', 'usage/secrets', 'usage/quantum', 'usage/live-detection', 'usage/kubernetes', 'usage/network', 'usage/audits', 'usage/compliance', 'usage/policies', 'usage/reports', 'usage/notifications', 'usage/accounts', 'usage/single-sign-on', 'usage/local-mode', 'usage/dashboard', 'usage/backup-and-restore'],
    },
    'checks',
    'supported-distributions',
    'architecture',
    {
      type: 'category',
      label: 'Security',
      items: ['security/securing-the-dashboard', 'security/agent-network', 'security/verify-a-release', 'security/hardening', 'security/reporting'],
    },
    {
      type: 'category',
      label: 'Reference',
      items: ['reference/cli', 'reference/api', 'reference/environment', 'reference/files-and-ports'],
    },
    'versioning',
    'faq',
  ],
};
