/** cdk synth / diff / deploy entry. The human runs deploy (infra/CLAUDE.md). */
import { fileURLToPath } from 'node:url';
import { App } from 'aws-cdk-lib';
import { loadDeployConfig } from '../lib/config.js';
import { WafgapStack } from '../lib/stack.js';

const app = new App();
// WAFGAP_DEPLOY_CONFIG: another file (e.g. the example, to synth without real values).
const config = loadDeployConfig(process.env.WAFGAP_DEPLOY_CONFIG ?? fileURLToPath(new URL('../deploy.config.json', import.meta.url)));
new WafgapStack(app, 'Wafgap', {
  config,
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION ?? 'us-east-1' },
});
