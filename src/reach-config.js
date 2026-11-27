'use strict';
module.exports = {
  prefix: 'zovoDevcview',
  triesKey: 'zovoDevcview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDevcontainer', title: 'Audit devcontainer security', command: 'zovoDevcview.auditDevcontainer' },
    { id: 'diffDevcontainers', title: 'Compare two devcontainer files', command: 'zovoDevcview.diffDevcontainers' },
    { id: 'exportEnvSpec', title: 'Export feature and port inventory', command: 'zovoDevcview.exportEnvSpec' },
  ],
};
