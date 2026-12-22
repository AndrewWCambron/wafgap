/**
 * WAFGap on AWS (infra/CLAUDE.md, DECISIONS #13/#14): near-zero idle cost, no VPC, nothing billed
 * by the hour. Least-privilege IAM: exact actions on exact resources.
 */
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CfnOutput, Duration, RemovalPolicy, Size, Stack, Tags, type StackProps } from 'aws-cdk-lib';
import * as apigw from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as budgets from 'aws-cdk-lib/aws-budgets';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { SqsEventSource } from 'aws-cdk-lib/aws-lambda-event-sources';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as scheduler from 'aws-cdk-lib/aws-scheduler';
import * as schedulerTargets from 'aws-cdk-lib/aws-scheduler-targets';
import * as secrets from 'aws-cdk-lib/aws-secretsmanager';
import * as ses from 'aws-cdk-lib/aws-ses';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subs from 'aws-cdk-lib/aws-sns-subscriptions';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import type { Construct } from 'constructs';
import { buildSync } from 'esbuild';
import type { DeployConfig } from './config.js';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const BACKEND = `${REPO_ROOT}services/backend/src`;

/** The worker's IAM role name; the Anthropic federation rule matches its ARN. */
export const WORKER_ROLE_NAME = 'wafgap-worker';
/** The worker's concurrency cap: parallel jobs, DB connections and LLM spend rate (CLAUDE.md). */
export const WORKER_MAX_CONCURRENCY = 5;
export const WORKER_TIMEOUT = Duration.minutes(5);

/** Backups live 12 days, then 1 more as a deleted version. S3 rounds each up to midnight UTC: about 14 in all. */
export const BACKUP_DAYS = 12;

/** The backup image's build folder: the Dockerfile and the bundled handler. */
function backupImageDir(skipBundling: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), 'wafgap-backup-image-'));
  copyFileSync(`${REPO_ROOT}infra/backup/Dockerfile`, join(dir, 'Dockerfile'));
  const outfile = join(dir, 'index.mjs');
  if (skipBundling) writeFileSync(outfile, 'export const handler = async () => {}');
  // The base image provides @aws-sdk, like the zip functions' runtime.
  else buildSync({ entryPoints: [`${BACKEND}/backup/lambda.ts`], outfile, bundle: true, platform: 'node', format: 'esm', target: 'node24', external: ['@aws-sdk/*'], logLevel: 'error' });
  return dir;
}

export interface WafgapStackProps extends StackProps {
  config: DeployConfig;
  /** Tests: skip esbuild and use inline code. */
  skipBundling?: boolean;
}

export class WafgapStack extends Stack {
  constructor(scope: Construct, id: string, props: WafgapStackProps) {
    super(scope, id, props);
    const { config } = props;
    Tags.of(this).add('project', 'wafgap');

    // --- token encryption + secrets --------------------------------------------------------
    const key = new kms.Key(this, 'CredentialKey', {
      description: 'WAFGap: encrypts WAF API credentials (DECISIONS #31)',
      enableKeyRotation: true,
      // Deleting the key makes every stored credential unrecoverable.
      removalPolicy: RemovalPolicy.RETAIN,
    });
    const secret = new secrets.Secret(this, 'AppSecret', {
      description: 'WAFGap: JSON object with DATABASE_URL, GITHUB_APP_PRIVATE_KEY, GITHUB_APP_WEBHOOK_SECRET, GITHUB_APP_CLIENT_SECRET, GITHUB_STATE_SECRET, CLERK_SECRET_KEY, EMAIL_UNSUBSCRIBE_SECRET, STRIPE_SECRET_KEY + STRIPE_WEBHOOK_SECRET (billing), LLM_API_KEY (not needed when keyless) (DECISIONS #41, #50, #58). Set by hand.',
      removalPolicy: RemovalPolicy.RETAIN,
    });

    // --- queue --------------------------------------------------------------------------------
    const dlq = new sqs.Queue(this, 'JobsDlq', {
      retentionPeriod: Duration.days(14),
      encryption: sqs.QueueEncryption.SQS_MANAGED,
      enforceSSL: true,
    });
    const queue = new sqs.Queue(this, 'Jobs', {
      // AWS recommends at least 6× the function timeout.
      visibilityTimeout: Duration.minutes(30),
      retentionPeriod: Duration.days(4),
      encryption: sqs.QueueEncryption.SQS_MANAGED,
      enforceSSL: true,
      deadLetterQueue: { queue: dlq, maxReceiveCount: 5 },
    });

    // --- functions ----------------------------------------------------------------------------
    const fn = (id: string, entry: string, opts: { memorySize: number; timeout: Duration; environment: Record<string, string>; role?: iam.IRole }) => {
      const logGroup = new logs.LogGroup(this, `${id}Logs`, { retention: logs.RetentionDays.TWO_WEEKS, removalPolicy: RemovalPolicy.DESTROY });
      const common = {
        runtime: lambda.Runtime.NODEJS_24_X,
        architecture: lambda.Architecture.ARM_64,
        memorySize: opts.memorySize,
        timeout: opts.timeout,
        logGroup,
        role: opts.role,
        environment: { NODE_ENV: 'production', NODE_OPTIONS: '--enable-source-maps', ...opts.environment },
      };
      if (props.skipBundling) {
        return new lambda.Function(this, id, { ...common, handler: 'index.handler', code: lambda.Code.fromInline('export const handler = async () => {}') });
      }
      return new nodejs.NodejsFunction(this, id, {
        ...common,
        entry,
        handler: 'handler',
        projectRoot: REPO_ROOT,
        depsLockFilePath: `${REPO_ROOT}pnpm-lock.yaml`,
        bundling: {
          format: nodejs.OutputFormat.ESM,
          target: 'node24',
          mainFields: ['module', 'main'],
          sourceMap: true,
          // ESM bundles of CommonJS dependencies still call require().
          banner: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);",
          // pg's optional native binding is never used.
          externalModules: ['@aws-sdk/*', 'pg-native'],
        },
      });
    };

    const shared = {
      APP_SECRET_ID: secret.secretArn,
      QUEUE_URL: queue.queueUrl,
      KMS_KEY_ARN: key.keyArn,
      GITHUB_APP_CLIENT_ID: config.github.appClientId,
      // The worker enforces these and the API reports them (GET /projects/:id/usage): one source.
      MAX_ANALYSES_PER_PROJECT_PER_DAY: String(config.maxAnalysesPerProjectPerDay),
      MAX_ANALYSES_PER_PROJECT_PER_DAY_PRO: String(config.maxAnalysesPerProjectPerDayPro),
      // Issue links (worker) and Stripe Checkout return URLs (API).
      APP_URL: config.appUrl ?? config.clerk.authorizedParties[0]!,
      MAX_ANALYSES_GLOBAL_PER_DAY: String(config.maxAnalysesGlobalPerDay),
      MAX_ANALYSES_FREE_PER_DAY: String(config.maxAnalysesFreePerDay),
    };
    const api = fn('Api', `${BACKEND}/api/lambda.ts`, {
      memorySize: 512,
      timeout: Duration.seconds(15),
      environment: {
        ...shared,
        CLERK_JWT_KEY: config.clerk.jwtKey,
        CLERK_ISSUER: config.clerk.issuer,
        CLERK_AUTHORIZED_PARTIES: config.clerk.authorizedParties.join(','),
        GITHUB_OAUTH_REDIRECT_URL: config.github.oauthRedirectUrl,
        ...(config.stripePriceId ? { STRIPE_PRICE_ID: config.stripePriceId } : {}),
        LOG_LEVEL: 'info',
      },
    });
    // A fixed name: Anthropic's federation rule matches this exact role ARN (DECISIONS #50).
    const workerRole = new iam.Role(this, 'WorkerRole', {
      roleName: WORKER_ROLE_NAME,
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')],
    });
    const fed = config.anthropicFederation;
    const worker = fn('Worker', `${BACKEND}/worker/lambda.ts`, {
      memorySize: 1024,
      timeout: WORKER_TIMEOUT,
      role: workerRole,
      environment: {
        ...shared,
        ...(config.llmModel ? { LLM_MODEL: config.llmModel } : {}),
        ...(fed
          ? {
              ANTHROPIC_FEDERATION_RULE_ID: fed.ruleId,
              ANTHROPIC_ORGANIZATION_ID: fed.organizationId,
              ...(fed.serviceAccountId ? { ANTHROPIC_SERVICE_ACCOUNT_ID: fed.serviceAccountId } : {}),
              ...(fed.workspaceId ? { ANTHROPIC_WORKSPACE_ID: fed.workspaceId } : {}),
            }
          : {}),
      },
    });

    // --- IAM: exact actions on exact resources ------------------------------------------------
    secret.grantRead(api);
    secret.grantRead(worker);
    queue.grantSendMessages(api);
    queue.grantSendMessages(worker);
    // Secrets are bound to { purpose, projectId } (DECISIONS #31/#53): Cloudflare tokens
    // ('waf-credential') and Slack webhook URLs ('slack-webhook'). The API only encrypts
    // (POST /projects, PATCH /projects/:id), only the worker decrypts (poll_project, notify_finding).
    // A list in StringEquals matches any one of the values.
    const purpose = { StringEquals: { 'kms:EncryptionContext:purpose': ['waf-credential', 'slack-webhook'] } };
    api.addToRolePolicy(new iam.PolicyStatement({ actions: ['kms:Encrypt'], resources: [key.keyArn], conditions: purpose }));
    worker.addToRolePolicy(new iam.PolicyStatement({ actions: ['kms:Decrypt'], resources: [key.keyArn], conditions: purpose }));

    if (fed) {
      // Keyless LLM access (DECISIONS #50). GetWebIdentityToken has no resource type, so the
      // resource is "*" (the only one in the stack); the conditions pin the audience and lifetime.
      worker.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ['sts:GetWebIdentityToken'],
          resources: ['*'],
          conditions: {
            'ForAllValues:StringEquals': { 'sts:IdentityTokenAudience': 'https://api.anthropic.com' },
            Null: { 'sts:IdentityTokenAudience': 'false' },
            NumericLessThanEquals: { 'sts:DurationSeconds': 300 },
          },
        }),
      );
    }

    worker.addEventSource(
      new SqsEventSource(queue, { batchSize: 5, reportBatchItemFailures: true, maxConcurrency: WORKER_MAX_CONCURRENCY }),
    );

    // --- schedules ----------------------------------------------------------------------------
    new scheduler.Schedule(this, 'Tick', {
      description: 'WAFGap: queue polls for due projects',
      schedule: scheduler.ScheduleExpression.rate(Duration.minutes(15)),
      target: new schedulerTargets.SqsSendMessage(queue, { input: scheduler.ScheduleTargetInput.fromObject({ type: 'tick' }) }),
    });
    new scheduler.Schedule(this, 'Prune', {
      description: 'WAFGap: delete events past retention',
      schedule: scheduler.ScheduleExpression.cron({ minute: '17', hour: '3' }),
      target: new schedulerTargets.SqsSendMessage(queue, { input: scheduler.ScheduleTargetInput.fromObject({ type: 'prune' }) }),
    });
    new scheduler.Schedule(this, 'Digest', {
      description: 'WAFGap: weekly digest comments (M6), Mondays 14:00 UTC',
      schedule: scheduler.ScheduleExpression.cron({ minute: '0', hour: '14', weekDay: 'MON' }),
      target: new schedulerTargets.SqsSendMessage(queue, { input: scheduler.ScheduleTargetInput.fromObject({ type: 'digest' }) }),
    });

    // --- nightly database backup (DECISIONS #63) ------------------------------------------------
    const backups = new s3.Bucket(this, 'Backups', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
      versioned: true,
      removalPolicy: RemovalPolicy.RETAIN,
      lifecycleRules: [
        { id: 'expire', expiration: Duration.days(BACKUP_DAYS), noncurrentVersionExpiration: Duration.days(1), abortIncompleteMultipartUploadAfter: Duration.days(1) },
        { id: 'delete-markers', expiredObjectDeleteMarker: true },
      ],
    });
    const imageDir = backupImageDir(props.skipBundling ?? false);
    const backup = new lambda.DockerImageFunction(this, 'Backup', {
      description: 'WAFGap: nightly pg_dump to S3',
      code: lambda.DockerImageCode.fromImageAsset(imageDir),
      // x86, unlike the others: the image is built on the deploying machine, without emulation.
      architecture: lambda.Architecture.X86_64,
      memorySize: 512,
      ephemeralStorageSize: Size.gibibytes(2),
      timeout: Duration.minutes(10),
      logGroup: new logs.LogGroup(this, 'BackupLogs', { retention: logs.RetentionDays.TWO_WEEKS, removalPolicy: RemovalPolicy.DESTROY }),
      environment: { NODE_ENV: 'production', APP_SECRET_ID: secret.secretArn, BACKUP_BUCKET: backups.bucketName },
    });
    rmSync(imageDir, { recursive: true }); // CDK has copied it into cdk.out
    secret.grantRead(backup);
    // Add only: it can't read, list or delete backups.
    backup.addToRolePolicy(new iam.PolicyStatement({ actions: ['s3:PutObject'], resources: [backups.arnForObjects('db/*')] }));
    new scheduler.Schedule(this, 'BackupNightly', {
      description: 'WAFGap: nightly database backup',
      schedule: scheduler.ScheduleExpression.cron({ minute: '37', hour: '4' }),
      target: new schedulerTargets.LambdaInvoke(backup, {}),
    });

    // --- HTTP API -----------------------------------------------------------------------------
    const domain = config.apiDomain
      ? new apigw.DomainName(this, 'ApiDomain', {
          domainName: config.apiDomain,
          // DNS validation without Route 53: deploy waits until the CNAME ACM shows is added in Cloudflare.
          certificate: new acm.Certificate(this, 'ApiCert', { domainName: config.apiDomain, validation: acm.CertificateValidation.fromDns() }),
        })
      : undefined;
    const httpApi = new apigw.HttpApi(this, 'HttpApi', {
      description: 'WAFGap API',
      defaultIntegration: new HttpLambdaIntegration('ApiIntegration', api),
      createDefaultStage: false,
      // With a custom domain behind Cloudflare, the execute-api URL would bypass Cloudflare's WAF.
      disableExecuteApiEndpoint: domain !== undefined,
      // No CORS: the browser never calls the API (DECISIONS #36).
    });
    httpApi.addStage('Stage', {
      stageName: '$default',
      autoDeploy: true,
      throttle: { rateLimit: 10, burstLimit: 20 },
      ...(domain ? { domainMapping: { domainName: domain } } : {}),
    });

    // --- email digest (M7) --------------------------------------------------------------------
    // No fixed cost: SES bills per email. DNS records are added in Cloudflare by hand (outputs);
    // without them the identity stays unverified and SES refuses to send (the job records it).
    let email: { identity: ses.EmailIdentity; mailFrom: string } | undefined;
    if (config.emailDomain) {
      const configurationSet = new ses.ConfigurationSet(this, 'EmailConfig', {
        // Stop sending to addresses that bounced or complained, whatever the account setting.
        suppressionReasons: ses.SuppressionReasons.BOUNCES_AND_COMPLAINTS,
      });
      const mailFrom = `mail.${config.emailDomain}`;
      const identity = new ses.EmailIdentity(this, 'EmailIdentity', {
        identity: ses.Identity.domain(config.emailDomain),
        mailFromDomain: mailFrom,
        configurationSet,
      });
      email = { identity, mailFrom };
      worker.addEnvironment('SES_CONFIGURATION_SET', configurationSet.configurationSetName);
      worker.addEnvironment('EMAIL_FROM', `WAFGap <digest@${config.emailDomain}>`);
      // One-click unsubscribe links point at the public API (behind Cloudflare when a domain is set).
      worker.addEnvironment('API_URL', domain ? `https://${config.apiDomain}` : httpApi.apiEndpoint);
      // Exactly one action, on this identity and configuration set only.
      worker.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ['ses:SendEmail'],
          resources: [
            identity.emailIdentityArn,
            this.formatArn({ service: 'ses', resource: 'configuration-set', resourceName: configurationSet.configurationSetName }),
          ],
        }),
      );
    }

    // --- alarms and budget ----------------------------------------------------------------------
    const alerts = new sns.Topic(this, 'Alerts', { displayName: 'WAFGap alerts', enforceSSL: true });
    alerts.addSubscription(new subs.EmailSubscription(config.alertEmail));
    const dlqAlarm = new cloudwatch.Alarm(this, 'DlqNotEmpty', {
      alarmDescription: 'WAFGap: jobs failed 5 times and landed in the DLQ',
      metric: dlq.metricApproximateNumberOfMessagesVisible({ period: Duration.minutes(5), statistic: 'Maximum' }),
      threshold: 0,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    dlqAlarm.addAlarmAction(new cwActions.SnsAction(alerts));

    const backupErrors = new cloudwatch.Alarm(this, 'BackupFailed', {
      alarmDescription: 'WAFGap: a database backup attempt failed (Lambda retries twice). See SETUP, Backups',
      metric: backup.metricErrors({ period: Duration.minutes(5) }),
      threshold: 0,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    // Also catches a schedule that never ran: no data counts as no backup. 5 × 6 h, so one normal
    // day between runs never trips it. In alarm from the first deploy until the first backup.
    const backupMissing = new cloudwatch.Alarm(this, 'BackupMissing', {
      alarmDescription: 'WAFGap: no successful database backup for about 30 hours. See SETUP, Backups',
      metric: new cloudwatch.MathExpression({
        expression: 'invocations - errors',
        label: 'Successful backups',
        period: Duration.hours(6),
        usingMetrics: { invocations: backup.metricInvocations({ period: Duration.hours(6) }), errors: backup.metricErrors({ period: Duration.hours(6) }) },
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
      evaluationPeriods: 5,
      treatMissingData: cloudwatch.TreatMissingData.BREACHING,
    });
    for (const alarm of [backupErrors, backupMissing]) alarm.addAlarmAction(new cwActions.SnsAction(alerts));

    const notify = (threshold: number, type: 'ACTUAL' | 'FORECASTED') => ({
      notification: { comparisonOperator: 'GREATER_THAN', notificationType: type, threshold, thresholdType: 'PERCENTAGE' },
      subscribers: [{ subscriptionType: 'EMAIL', address: config.alertEmail }],
    });
    new budgets.CfnBudget(this, 'Budget', {
      budget: {
        budgetName: 'wafgap-monthly',
        budgetType: 'COST',
        timeUnit: 'MONTHLY',
        // Whole account: a tag filter needs the cost allocation tag activated first (up to 24 h).
        budgetLimit: { amount: config.monthlyBudgetUsd, unit: 'USD' },
      },
      notificationsWithSubscribers: [notify(80, 'ACTUAL'), notify(100, 'FORECASTED')],
    });

    // --- outputs --------------------------------------------------------------------------------
    new CfnOutput(this, 'SecretArn', { value: secret.secretArn, description: 'Set its JSON value in the console (SETUP §7)' });
    new CfnOutput(this, 'QueueUrl', { value: queue.queueUrl });
    new CfnOutput(this, 'BackupBucket', { value: backups.bucketName });
    new CfnOutput(this, 'BackupFunction', { value: backup.functionName, description: 'Invoke by hand for a backup now (SETUP, Backups)' });
    if (email) {
      email.identity.dkimRecords.forEach((r, i) => {
        new CfnOutput(this, `EmailDkim${i + 1}`, { value: `${r.name} CNAME ${r.value}`, description: 'Cloudflare DNS: add as CNAME, DNS only (not proxied)' });
      });
      new CfnOutput(this, 'EmailMailFromMx', { value: `${email.mailFrom} MX 10 feedback-smtp.${this.region}.amazonses.com`, description: 'Cloudflare DNS: MX record' });
      new CfnOutput(this, 'EmailMailFromSpf', { value: `${email.mailFrom} TXT "v=spf1 include:amazonses.com ~all"`, description: 'Cloudflare DNS: TXT record' });
    }
    if (domain) {
      new CfnOutput(this, 'ApiDomainTarget', { value: domain.regionalDomainName, description: `Cloudflare CNAME target for ${config.apiDomain} (proxied)` });
    } else {
      new CfnOutput(this, 'ApiUrl', { value: httpApi.apiEndpoint });
    }
  }
}
