import { test } from 'node:test';
import assert from 'node:assert/strict';
import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { DeployConfigSchema } from '../lib/config.js';
import { WafgapStack } from '../lib/stack.js';

const CONFIG = DeployConfigSchema.parse({
  alertEmail: 'alerts@example.com',
  apiDomain: 'api.example.com',
  clerk: { jwtKey: '-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----', issuer: 'https://x.clerk.accounts.dev', authorizedParties: ['https://app.example.com'] },
  github: { appClientId: 'Iv23liTEST', oauthRedirectUrl: 'https://app.example.com/github/callback' },
});

function synth(config = CONFIG, skipBundling = true) {
  const app = new App();
  const stack = new WafgapStack(app, 'Test', { config, skipBundling, env: { account: '111111111111', region: 'us-east-1' } });
  return Template.fromStack(stack);
}
const t = synth();
const resources = (type: string) => Object.values(t.findResources(type)) as Array<{ Properties: Record<string, any> }>;

test('cost: nothing billed by the hour, no VPC', () => {
  const types = new Set(Object.values(t.toJSON().Resources as Record<string, { Type: string }>).map((r) => r.Type));
  for (const banned of ['AWS::EC2::NatGateway', 'AWS::EC2::VPC', 'AWS::ElasticLoadBalancingV2::LoadBalancer', 'AWS::EC2::VPCEndpoint', 'AWS::RDS::DBProxy', 'AWS::ECS::Service']) {
    assert.ok(!types.has(banned), banned);
  }
  for (const f of resources('AWS::Lambda::Function')) {
    assert.equal(f.Properties.VpcConfig, undefined);
    assert.equal(f.Properties.ReservedConcurrentExecutions, undefined);
  }
  assert.equal(Object.keys(t.findResources('AWS::Lambda::Version')).length, 0, 'no provisioned concurrency');
  t.resourceCountIs('AWS::SecretsManager::Secret', 1);
  t.resourceCountIs('AWS::KMS::Key', 1);
});

test('functions: Node 24 on arm64, sizes and timeouts, production env without secret values', () => {
  const fns = resources('AWS::Lambda::Function');
  assert.equal(fns.length, 2);
  const byTimeout = Object.fromEntries(fns.map((f) => [f.Properties.Timeout, f.Properties]));
  assert.deepEqual([byTimeout[15]!.MemorySize, byTimeout[300]!.MemorySize], [512, 1024]);
  for (const f of fns) {
    assert.equal(f.Properties.Runtime, 'nodejs24.x');
    assert.deepEqual(f.Properties.Architectures, ['arm64']);
    const env = f.Properties.Environment.Variables;
    assert.equal(env.NODE_ENV, 'production');
    for (const k of ['DATABASE_URL', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_APP_WEBHOOK_SECRET', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_STATE_SECRET', 'LLM_API_KEY', 'DEV_TOKEN_KEY']) {
      assert.equal(env[k], undefined, `${k} must come from the secret`);
    }
    assert.ok(env.APP_SECRET_ID && env.QUEUE_URL && env.KMS_KEY_ARN);
  }
  assert.equal(byTimeout[300]!.Environment.Variables.APP_URL, 'https://app.example.com', 'issue links default to the first authorized party');
  // The worker enforces the daily limits and the API reports them: both must get the same values.
  const limits = (f: { Environment: { Variables: Record<string, string> } }) => [f.Environment.Variables.MAX_ANALYSES_PER_PROJECT_PER_DAY, f.Environment.Variables.MAX_ANALYSES_GLOBAL_PER_DAY];
  assert.ok(limits(byTimeout[300]!).every(Boolean));
  assert.deepEqual(limits(byTimeout[15]!), limits(byTimeout[300]!));
});

test('queue: worker gets batches of 5 with partial failures, at most 5 at once; DLQ after 5 receives', () => {
  t.hasResourceProperties('AWS::Lambda::EventSourceMapping', {
    BatchSize: 5,
    FunctionResponseTypes: ['ReportBatchItemFailures'],
    ScalingConfig: { MaximumConcurrency: 5 },
  });
  t.hasResourceProperties('AWS::SQS::Queue', { VisibilityTimeout: 1800, RedrivePolicy: { maxReceiveCount: 5, deadLetterTargetArn: Match.anyValue() }, SqsManagedSseEnabled: true });
  t.hasResourceProperties('AWS::CloudWatch::Alarm', { MetricName: 'ApproximateNumberOfMessagesVisible', Threshold: 0, ComparisonOperator: 'GreaterThanThreshold', AlarmActions: Match.anyValue() });
  t.hasResourceProperties('AWS::SNS::Subscription', { Protocol: 'email', Endpoint: 'alerts@example.com' });
});

test('schedules: tick every 15 minutes, a daily prune and a weekly digest, as SQS messages', () => {
  const s = resources('AWS::Scheduler::Schedule').map((r) => [r.Properties.ScheduleExpression, r.Properties.Target.Input]);
  assert.deepEqual(s.sort(), [['cron(0 14 ? * MON *)', '{"type":"digest"}'], ['cron(17 3 * * ? *)', '{"type":"prune"}'], ['rate(15 minutes)', '{"type":"tick"}']]);
});

test('logs: 14-day retention for both functions', () => {
  const groups = resources('AWS::Logs::LogGroup');
  assert.equal(groups.length, 2);
  for (const g of groups) assert.equal(g.Properties.RetentionInDays, 14);
});

test('SECURITY: least privilege: no wildcard actions or resources; KMS encrypt for the API only, decrypt for the worker only', () => {
  const statements = resources('AWS::IAM::Policy').flatMap((p) => p.Properties.PolicyDocument.Statement as Array<Record<string, any>>);
  for (const s of statements) {
    for (const a of [s.Action].flat()) assert.ok(!String(a).includes('*'), `wildcard action ${a}`);
    for (const r of [s.Resource].flat()) assert.notEqual(r, '*', `wildcard resource for ${s.Action}`);
  }
  const kmsStatements = statements.filter((s) => [s.Action].flat().some((a: string) => a.startsWith('kms:')));
  const actions = kmsStatements.map((s) => [s.Action].flat().join(',')).sort();
  assert.deepEqual(actions, ['kms:Decrypt', 'kms:Encrypt']);
  for (const s of kmsStatements) assert.deepEqual(s.Condition, { StringEquals: { 'kms:EncryptionContext:purpose': 'waf-credential' } });
  t.hasResource('AWS::KMS::Key', { DeletionPolicy: 'Retain', Properties: Match.objectLike({ EnableKeyRotation: true }) });
  t.hasResource('AWS::SecretsManager::Secret', { DeletionPolicy: 'Retain' });
});

test('SECURITY: with a custom domain the execute-api URL is off (no bypassing Cloudflare); throttled; no CORS', () => {
  t.hasResourceProperties('AWS::ApiGatewayV2::Api', { DisableExecuteApiEndpoint: true, ProtocolType: 'HTTP' });
  const api = resources('AWS::ApiGatewayV2::Api')[0]!;
  assert.equal(api.Properties.CorsConfiguration, undefined);
  t.hasResourceProperties('AWS::ApiGatewayV2::Stage', { StageName: '$default', AutoDeploy: true, DefaultRouteSettings: { ThrottlingRateLimit: 10, ThrottlingBurstLimit: 20 } });
  t.hasResourceProperties('AWS::CertificateManager::Certificate', { DomainName: 'api.example.com', ValidationMethod: 'DNS' });
  t.hasOutput('ApiDomainTarget', {});

  const noDomain = synth(DeployConfigSchema.parse({ ...CONFIG, apiDomain: undefined }));
  noDomain.hasResourceProperties('AWS::ApiGatewayV2::Api', { DisableExecuteApiEndpoint: false });
  noDomain.resourceCountIs('AWS::CertificateManager::Certificate', 0);
  noDomain.hasOutput('ApiUrl', {});
});

test('budget and tags', () => {
  t.hasResourceProperties('AWS::Budgets::Budget', { Budget: { BudgetLimit: { Amount: 20, Unit: 'USD' }, TimeUnit: 'MONTHLY', BudgetType: 'COST' } });
  for (const f of resources('AWS::Lambda::Function')) assert.ok((f.Properties.Tags as Array<{ Key: string; Value: string }>).some((x) => x.Key === 'project' && x.Value === 'wafgap'));
  for (const q of resources('AWS::SQS::Queue')) assert.ok((q.Properties.Tags as Array<{ Key: string; Value: string }>).some((x) => x.Key === 'project' && x.Value === 'wafgap'));
});

test('deploy config: strict, https only, region defaults to us-east-1', () => {
  assert.equal(CONFIG.region, 'us-east-1');
  assert.throws(() => DeployConfigSchema.parse({ ...CONFIG, region: 'us east 1' }));
  assert.throws(() => DeployConfigSchema.parse({ ...CONFIG, extra: 1 }));
  assert.throws(() => DeployConfigSchema.parse({ ...CONFIG, clerk: { ...CONFIG.clerk, issuer: 'http://x.clerk.accounts.dev' } }));
  assert.throws(() => DeployConfigSchema.parse({ ...CONFIG, github: { ...CONFIG.github, oauthRedirectUrl: 'http://app.example.com/cb' } }));
});

test('bundling: both handlers bundle with esbuild (ESM, Node 24)', { timeout: 180_000 }, () => {
  const bundled = synth(CONFIG, false);
  const fns = Object.values(bundled.findResources('AWS::Lambda::Function')) as Array<{ Properties: Record<string, any> }>;
  assert.equal(fns.length, 2);
  for (const f of fns) assert.equal(f.Properties.Handler, 'index.handler');
});
