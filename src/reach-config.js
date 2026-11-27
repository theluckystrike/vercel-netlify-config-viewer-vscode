'use strict';
module.exports = {
  prefix: 'zovoVercelview',
  triesKey: 'zovoVercelview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDeployConfig', title: 'Audit Vercel & Netlify security', command: 'zovoVercelview.auditDeployConfig' },
    { id: 'diffConfigs', title: 'Compare two edge configs', command: 'zovoVercelview.diffConfigs' },
    { id: 'exportRouteInventory', title: 'Export route & header inventory', command: 'zovoVercelview.exportRouteInventory' },
  ],
};
