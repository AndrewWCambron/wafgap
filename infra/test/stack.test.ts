import { test } from 'node:test';
import assert from 'node:assert/strict';
import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { DeployConfigSchema } from '../lib/config.js';
import { WafgapStack } from '../lib/stack.js';

type Fn = { Properties: Record<string, any> };
/** The API and the worker. The backup function is an image, tested on its own below. */
const zipFunctions = (tpl: Template) => (Object.values(tpl.findResources('AWS::Lambda::Function')) as Fn[]).filter((f) => f.Properties.PackageType !== 'Image');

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
  const fns = zipFunctions(t);
  assert.equal(fns.length, 2);
  const byTimeout = Object.fromEntries(fns.map((f) => [f.Properties.Timeout, f.Properties]));
  assert.deepEqual([byTimeout[15]!.MemorySize, byTimeout[300]!.MemorySize], [512, 1024]);
  for (const f of fns) {
    assert.equal(f.Properties.Runtime, 'nodejs24.x');
    assert.deepEqual(f.Properties.Architectures, ['arm64']);
    const env = f.Properties.Environment.Variables;
    assert.equal(env.NODE_ENV, 'production');
    for (const k of ['DATABASE_URL', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_APP_WEBHOOK_SECRET', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_STATE_SECRET', 'LLM_API_KEY', 'DEV_TOKEN_KEY', 'STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET']) {
      assert.equal(env[k], undefined, `${k} must come from the secret`);
    }
    assert.ok(env.APP_SECRET_ID && env.QUEUE_URL && env.KMS_KEY_ARN);
  }
  assert.equal(byTimeout[300]!.Environment.Variables.APP_URL, 'https://app.example.com', 'issue links default to the first authorized party');
  assert.equal(byTimeout[15]!.Environment.Variables.APP_URL, 'https://app.example.com', 'Stripe Checkout returns to the dashboard');
  // The worker enforces the daily limits and the API reports them: both must get the same values.
  const limits = (f: { Environment: { Variables: Record<string, string> } }) => [
    f.Environment.Variables.MAX_ANALYSES_PER_PROJECT_PER_DAY,
    f.Environment.Variables.MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO,
    f.Environment.Variables.MAX_ANALYSES_GLOBAL_PER_DAY,
    f.Environment.Variables.MAX_ANALYSES_FREE_PER_DAY,
  ];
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
  const s = resources('AWS::Scheduler::Schedule').filter((r) => String(r.Properties.Target.Input).includes('"type"')).map((r) => [r.Properties.ScheduleExpression, r.Properties.Target.Input]);
  assert.deepEqual(s.sort(), [['cron(0 14 ? * MON *)', '{"type":"digest"}'], ['cron(17 3 * * ? *)', '{"type":"prune"}'], ['rate(15 minutes)', '{"type":"tick"}']]);
});

test('logs: 14-day retention for every function', () => {
  const groups = resources('AWS::Logs::LogGroup');
  assert.equal(groups.length, 3);
  for (const g of groups) assert.equal(g.Properties.RetentionInDays, 14);
});

test('SECURITY: least privilege: no wildcard actions or resources; KMS encrypt for the API only, decrypt for the worker only', () => {
  const statements = resources('AWS::IAM::Policy').flatMap((p) => p.Properties.PolicyDocument.Statement as Array<Record<string, any>>);
  for (const s of statements) {
    for (const a of [s.Action].flat()) assert.ok(!String(a).includes('*'), `wildcard action ${a}`);
    for (const r of [s.Resource].flat()) assert.notEqual(r, '*', `wildcard resource for ${s.Action}`);
  }
  assert.ok(!statements.some((s) => [s.Action].flat().includes('sts:GetWebIdentityToken')), 'no STS token permission without anthropicFederation');
  const kmsStatements = statements.filter((s) => [s.Action].flat().some((a: string) => a.startsWith('kms:')));
  const actions = kmsStatements.map((s) => [s.Action].flat().join(',')).sort();
  assert.deepEqual(actions, ['kms:Decrypt', 'kms:Encrypt']);
  for (const s of kmsStatements) {
    assert.deepEqual(s.Condition, { StringEquals: { 'kms:EncryptionContext:purpose': ['waf-credential', 'slack-webhook'] } });
  }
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

test('bundling: the handlers bundle with esbuild (ESM, Node 24)', { timeout: 180_000 }, () => {
  const bundled = synth(CONFIG, false);
  const fns = zipFunctions(bundled);
  assert.equal(fns.length, 2);
  for (const f of fns) assert.equal(f.Properties.Handler, 'index.handler');
});

test('billing (M9): the Stripe Price goes to the API only; Stripe secrets never in the environment', () => {
  const b = synth(DeployConfigSchema.parse({ ...CONFIG, stripePriceId: 'price_1TestTest' }));
  const fns = zipFunctions(b);
  const worker = fns.find((f) => f.Properties.Timeout === 300)!.Properties.Environment.Variables;
  const api = fns.find((f) => f.Properties.Timeout === 15)!.Properties.Environment.Variables;
  assert.equal(api.STRIPE_PRICE_ID, 'price_1TestTest');
  assert.equal(worker.STRIPE_PRICE_ID, undefined, 'the worker never calls Stripe');
  assert.equal(worker.MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO, '100');
  assert.throws(() => DeployConfigSchema.parse({ ...CONFIG, stripePriceId: 'prod_123456' }));
});

test('email digest (M7): SES identity with DKIM and MAIL FROM, suppression, one scoped send permission', () => {
  const e = synth(DeployConfigSchema.parse({ ...CONFIG, emailDomain: 'example.com' }));
  e.hasResourceProperties('AWS::SES::EmailIdentity', {
    EmailIdentity: 'example.com',
    MailFromAttributes: { MailFromDomain: 'mail.example.com' },
    ConfigurationSetAttributes: { ConfigurationSetName: Match.anyValue() },
  });
  e.hasResourceProperties('AWS::SES::ConfigurationSet', { SuppressionOptions: { SuppressedReasons: ['BOUNCE', 'COMPLAINT'] } });
  const fns = zipFunctions(e);
  const worker = fns.find((f) => f.Properties.Timeout === 300)!.Properties.Environment.Variables;
  const api = fns.find((f) => f.Properties.Timeout === 15)!.Properties.Environment.Variables;
  assert.equal(worker.EMAIL_FROM, 'WAFGap <digest@example.com>');
  assert.equal(worker.API_URL, 'https://api.example.com');
  assert.ok(worker.SES_CONFIGURATION_SET);
  assert.equal(api.SES_CONFIGURATION_SET, undefined, 'only the worker sends');
  for (const k of ['CLERK_SECRET_KEY', 'EMAIL_UNSUBSCRIBE_SECRET']) assert.equal(worker[k] ?? api[k], undefined, `${k} must come from the secret`);

  // ses:* only in the worker's policy, and only SendEmail on our identity + configuration set.
  const statements = Object.entries(e.findResources('AWS::IAM::Policy')).flatMap(([id, p]) =>
    (p as { Properties: { PolicyDocument: { Statement: Array<{ Action: string | string[]; Resource: unknown }> } } }).Properties.PolicyDocument.Statement.map((s) => ({ id, ...s })),
  );
  const sesStatements = statements.filter((s) => [s.Action].flat().some((a) => a.startsWith('ses:')));
  assert.equal(sesStatements.length, 1);
  assert.deepEqual(sesStatements[0]!.Action, 'ses:SendEmail');
  assert.match(sesStatements[0]!.id, /Worker/);
  assert.equal((sesStatements[0]!.Resource as unknown[]).length, 2);
  assert.ok(!JSON.stringify(sesStatements[0]!.Resource).includes('"*"'));

  const outputs = Object.keys(e.toJSON().Outputs);
  for (const o of ['EmailDkim1', 'EmailDkim2', 'EmailDkim3', 'EmailMailFromMx', 'EmailMailFromSpf']) assert.ok(outputs.includes(o), o);
});

test('email digest off without emailDomain: no SES resources or permissions', () => {
  t.resourceCountIs('AWS::SES::EmailIdentity', 0);
  t.resourceCountIs('AWS::SES::ConfigurationSet', 0);
  assert.ok(!JSON.stringify(t.toJSON()).includes('ses:SendEmail'));
});

test('SECURITY: keyless LLM: the worker role has a fixed name; STS tokens only for the Anthropic audience, at most 300 s', () => {
  const fed = synth(DeployConfigSchema.parse({ ...CONFIG, anthropicFederation: { ruleId: 'fdrl_01TESTTESTTEST', organizationId: '00000000-0000-4000-8000-000000000000', serviceAccountId: 'svac_01TESTTESTTEST', workspaceId: 'wrkspc_01TESTTESTTEST' } }));
  const roles = Object.values(fed.findResources('AWS::IAM::Role')) as Array<{ Properties: Record<string, any> }>;
  assert.ok(roles.some((r) => r.Properties.RoleName === 'wafgap-worker'), 'worker role named wafgap-worker');
  const statements = (Object.values(fed.findResources('AWS::IAM::Policy')) as Array<{ Properties: Record<string, any> }>).flatMap((p) => p.Properties.PolicyDocument.Statement as Array<Record<string, any>>);
  for (const s of statements) {
    for (const a of [s.Action].flat()) assert.ok(!String(a).includes('*'), `wildcard action ${a}`);
    // The one allowed "*": GetWebIdentityToken has no resource type. Its conditions must pin it.
    if ([s.Resource].flat().includes('*')) assert.deepEqual(s.Action, 'sts:GetWebIdentityToken', `wildcard resource for ${s.Action}`);
  }
  const sts = statements.filter((s) => [s.Action].flat().some((a: string) => a.startsWith('sts:')));
  assert.equal(sts.length, 1);
  assert.deepEqual(sts[0]!.Condition, {
    'ForAllValues:StringEquals': { 'sts:IdentityTokenAudience': 'https://api.anthropic.com' },
    Null: { 'sts:IdentityTokenAudience': 'false' },
    NumericLessThanEquals: { 'sts:DurationSeconds': 300 },
  });
  const fns = zipFunctions(fed);
  const worker = fns.find((f) => f.Properties.Timeout === 300)!.Properties.Environment.Variables;
  const api = fns.find((f) => f.Properties.Timeout === 15)!.Properties.Environment.Variables;
  assert.equal(worker.ANTHROPIC_FEDERATION_RULE_ID, 'fdrl_01TESTTESTTEST');
  assert.equal(worker.ANTHROPIC_ORGANIZATION_ID, '00000000-0000-4000-8000-000000000000');
  assert.equal(worker.ANTHROPIC_SERVICE_ACCOUNT_ID, 'svac_01TESTTESTTEST');
  assert.equal(worker.ANTHROPIC_WORKSPACE_ID, 'wrkspc_01TESTTESTTEST');
  assert.equal(api.ANTHROPIC_FEDERATION_RULE_ID, undefined, 'only the worker calls the LLM');
  // Only the worker role may get the STS permission: it is attached to the worker's policy.
  const stsPolicy = Object.values(fed.findResources('AWS::IAM::Policy')).find((p: any) => p.Properties.PolicyDocument.Statement.some((s: any) => s.Action === 'sts:GetWebIdentityToken')) as any;
  assert.deepEqual(stsPolicy.Properties.Roles, [{ Ref: Object.keys(fed.findResources('AWS::IAM::Role', { Properties: { RoleName: 'wafgap-worker' } }))[0] }]);
});

test('backup: nightly image function with a private, versioned, retained bucket and about 14 days of backups', () => {
  t.resourceCountIs('AWS::S3::Bucket', 1);
  t.hasResource('AWS::S3::Bucket', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: Match.objectLike({
      PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
      VersioningConfiguration: { Status: 'Enabled' },
      BucketEncryption: { ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
      LifecycleConfiguration: {
        Rules: Match.arrayWith([Match.objectLike({ Status: 'Enabled', ExpirationInDays: 12, NoncurrentVersionExpiration: { NoncurrentDays: 1 } })]),
      },
    }),
  });
  t.hasResourceProperties('AWS::S3::BucketPolicy', { PolicyDocument: { Statement: Match.arrayWith([Match.objectLike({ Effect: 'Deny', Condition: { Bool: { 'aws:SecureTransport': 'false' } } })]) } });
  t.hasResourceProperties('AWS::Lambda::Function', { PackageType: 'Image', Architectures: ['x86_64'], Timeout: 600 });
  t.hasResourceProperties('AWS::Scheduler::Schedule', { ScheduleExpression: 'cron(37 4 * * ? *)' });
});

test('SECURITY: the backup role can read the app secret and add backups, nothing else; no secret in its environment', () => {
  const [id, fn] = Object.entries(t.findResources('AWS::Lambda::Function', { Properties: { PackageType: 'Image' } }))[0]! as [string, Fn];
  assert.deepEqual(Object.keys(fn.Properties.Environment.Variables).sort(), ['APP_SECRET_ID', 'BACKUP_BUCKET', 'NODE_ENV']);
  const role = fn.Properties.Role['Fn::GetAtt'][0];
  const policies = resources('AWS::IAM::Policy');
  const actions = policies.filter((p) => p.Properties.Roles.some((r: { Ref: string }) => r.Ref === role)).flatMap((p) => p.Properties.PolicyDocument.Statement.flatMap((s: { Action: string | string[] }) => s.Action));
  assert.deepEqual(actions.sort(), ['s3:PutObject', 'secretsmanager:DescribeSecret', 'secretsmanager:GetSecretValue']);
  // Nobody else in the stack touches the bucket.
  const s3Policies = policies.filter((p) => JSON.stringify(p.Properties.PolicyDocument).includes('"s3:'));
  assert.equal(s3Policies.length, 1);
  const invoke = policies.filter((p) => JSON.stringify(p.Properties.PolicyDocument).includes('lambda:InvokeFunction'));
  assert.equal(invoke.length, 1);
  assert.ok(JSON.stringify(invoke).includes(id));
});

test('backup alarms: one on a failure, one when no backup succeeded, counting missing data as none', () => {
  t.hasResourceProperties('AWS::CloudWatch::Alarm', { MetricName: 'Errors', Namespace: 'AWS/Lambda', Threshold: 0, ComparisonOperator: 'GreaterThanThreshold', AlarmActions: Match.anyValue() });
  t.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Metrics: Match.arrayWith([Match.objectLike({ Expression: 'invocations - errors' })]),
    Threshold: 1,
    ComparisonOperator: 'LessThanThreshold',
    EvaluationPeriods: 5,
    TreatMissingData: 'breaching',
    AlarmActions: Match.anyValue(),
  });
});
