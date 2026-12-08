// Self-hosted Renovate global config (STANDARD 10.4, 10.6). Secrets come only from env; none are in this file.
module.exports = {
  platform: 'github',
  username: 'd10scot-renovate[bot]',
  autodiscover: false,
  onboarding: false,
  requireConfig: 'required',
  platformCommit: 'enabled',
  allowedCommands: [],
  detectHostRulesFromEnv: false,
  useCloudMetadataServices: false,
  persistRepoData: false,
  repositoryCache: 'disabled',
  hostRules: [
    { hostType: 'docker', matchHost: 'dhi.io', username: process.env.DHI_USERNAME, password: process.env.DHI_TOKEN },
  ],
};
