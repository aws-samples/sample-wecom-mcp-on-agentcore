import * as cdk from 'aws-cdk-lib';
import { Construct } from 'constructs';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as apigwv2Int from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as codebuild from 'aws-cdk-lib/aws-codebuild';
import * as ecr from 'aws-cdk-lib/aws-ecr';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as ddb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as cw from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as sns from 'aws-cdk-lib/aws-sns';

export interface WecomMcpStackProps extends cdk.StackProps {
  /** Isolates multiple apps in one account. An empty string keeps the default names. */
  readonly slug?: string;
  /** Allowlist of OAuth redirect_uri hosts (exact match). Loopback is not listed here because it is always allowed. */
  readonly allowedRedirectHosts?: string[];
  /** Optional: WAFv2 WebACL ARN. The WebACL is not created by this stack; it is only attached by ARN. */
  readonly webAclArn?: string;
  /**
   * Optional: execution role ARN of the AgentCore Runtime.
   * The Runtime is created by the deploy script with boto3 (CDK has no mature construct for it), so the role
   * may not exist yet on the first synth. That is why this is optional. If it is not passed, the CMK and secret
   * permissions must be granted separately after the role is created.
   */
  readonly runtimeRoleArn?: string;
}

/**
 * Remote MCP service hosted for WeCom: infrastructure stack.
 *
 * Design choices:
 *
 *  - No EventBridge refresh rule. wecom-cli refreshes the access token by itself on every real call,
 *    and the container detects the change by the mtime of credentials.enc and writes it back. A central
 *    refresh cron would have nothing to do.
 *    (Open risk: whether the credentials of users who stay inactive for a long time expire has not been
 *    verified; see the comments in lambda/oauth/index.js.)
 *
 *  - No table mapping OAuth identities to users. userId is an opaque identifier we generate ourselves
 *    (WeCom authorizes by QR scan, so a key must exist before authorization), and the WeCom identity is
 *    carried by the credential itself.
 *
 *  - An AuthFlows table. The QR scan is asynchronous: after /authorize starts a session, the
 *    userId / redirect_uri / code_challenge / container sessionId must be stored until polling completes
 *    and the code can be issued. The TTL matches the CLI's internal 300s QR scan timeout.
 *
 *  - The middleware needs no KMS Decrypt. The WeCom credential is a directory blob that only the container
 *    can materialize, so the middleware only passes the userId. This keeps the attack surface smaller.
 *
 * The AgentCore Runtime is **not in this stack**: CDK had no mature construct for it at the time, so the
 * deploy script creates it with inline boto3 (create, update-on-conflict, and the endpoint lifecycle).
 * As a result RUNTIME_ARN is unknown during CDK, and the deploy script must backfill the Lambda environment
 * variable once AgentCore is ready.
 * ⚠️ update-function-configuration **replaces the whole env**, so the backfill must resend all other variables too.
 */
export class WecomMcpStack extends cdk.Stack {
  public readonly endpoint: string;

  constructor(scope: Construct, id: string, props: WecomMcpStackProps = {}) {
    super(scope, id, props);

    const slug = props.slug ?? '';
    const sfx = slug ? `-${slug}` : '';
    const prefix = slug ? `wecom-mcp-on-agentcore/${slug}` : 'wecom-mcp-on-agentcore';

    // ---------- KMS ----------
    // One CMK per app. RETAIN: destroying the key with the stack would make stored credentials permanently
    // undecryptable, and re-authorizing may create a new WeCom bot that loses write access to objects created
    // by the old bot. That costs far more than an orphaned key.
    const cmk = new kms.Key(this, 'UserSecretKey', {
      description: `WeCom MCP per-user credential blobs${sfx}`,
      enableKeyRotation: true,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // ---------- DynamoDB ----------
    // Local authorization_code. Single use is enforced by an atomic claim with DeleteItem + ReturnValues=ALL_OLD.
    const codes = new ddb.Table(this, 'OAuthCodes', {
      tableName: `wecom-mcp-oauth-codes${sfx}`,
      partitionKey: { name: 'code', type: ddb.AttributeType.STRING },
      timeToLiveAttribute: 'ttl',
      billingMode: ddb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,   // short-lived data, can be recreated
    });

    // QR scan flow state. The TTL matches the CLI's hard-coded 300s QR scan timeout.
    const flows = new ddb.Table(this, 'AuthFlows', {
      tableName: `wecom-mcp-auth-flows${sfx}`,
      partitionKey: { name: 'flowId', type: ddb.AttributeType.STRING },
      timeToLiveAttribute: 'ttl',
      billingMode: ddb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // Current jti of the refresh token. **One item per user**, so rotation is a PutItem overwrite,
    // and presenting an old jti is detected as replay. The access token is a stateless HMAC and is not stored,
    // but the refresh token must be stored so it can be rotated and revoked. See the notes in shared/tokens.js.
    const refreshTokens = new ddb.Table(this, 'RefreshTokens', {
      tableName: `wecom-mcp-refresh-tokens${sfx}`,
      // Point-in-time recovery: losing this table forces users to sign in again, so it is worth
      // being able to restore. The two short-lived tables (codes, flows) expire within minutes and
      // do not need it.
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      partitionKey: { name: 'userId', type: ddb.AttributeType.STRING },
      timeToLiveAttribute: 'ttl',
      billingMode: ddb.BillingMode.PAY_PER_REQUEST,
      // Deleting the table = everyone's next renewal fails and they must scan again (each getting an extra bot),
      // but the WeCom credentials themselves are not lost (they are in Secrets Manager, which is RETAIN).
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Real WeCom identity → credential slot currently in use.
    // Each time the same person goes through authorization they get a new random userId (there is no way to
    // know who they are before the scan). This table collapses those into one entry, so the credential list
    // becomes a real roster, revoking a person deletes one entry, and re-authorization can reuse the old slot
    // and so **keeps write access to objects created by the old bot**.
    const identities = new ddb.Table(this, 'Identities', {
      tableName: `wecom-mcp-identities${sfx}`,
      // Point-in-time recovery: losing this table forces users to sign in again, so it is worth
      // being able to restore. The two short-lived tables (codes, flows) expire within minutes and
      // do not need it.
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      partitionKey: { name: 'wecomUserId', type: ddb.AttributeType.STRING },
      billingMode: ddb.BillingMode.PAY_PER_REQUEST,
      // No TTL: this is a long-lived roster, not short-lived data.
      // Deleting the table = losing the person-to-slot mapping; the next authorization is treated as a new
      // person with a new slot (the old credential becomes an orphan).
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // ---------- SSM root secret (created outside this stack) ----------
    // The signing root secret is written to a SecureString by the deploy script; CDK only grants read access.
    // It is not created by CDK: recreating the stack would replace the root secret and immediately invalidate
    // every MCP token already issued.
    const stateSecretParam = `/${prefix}/state-secret`;
    const stateSecretArn = cdk.Arn.format(
      { service: 'ssm', resource: 'parameter', resourceName: stateSecretParam.slice(1) }, this,
    );

    // ---------- Lambda ----------
    const commonEnv: Record<string, string> = {
      DEPLOY_REGION: this.region,
      STATE_SECRET_PARAM: stateSecretParam,
      SECRET_PREFIX: `${prefix}/users`,
      USER_SECRET_KMS_KEY_ARN: cmk.keyArn,
      // AUTHORIZE_BASE / RUNTIME_ARN are backfilled by the deploy script once CloudFront and AgentCore are ready
      AUTHORIZE_BASE: '',
      RUNTIME_ARN: '',
    };

    // The Lambda asset's dependencies are trimmed to the minimum.
    //
    // The runtime includes AWS SDK v3 (lambda/latest/dg/nodejs-package.html → Runtime dependencies),
    // so @aws-sdk/client-ssm / client-dynamodb are not bundled.
    // **But in testing the runtime only exposes @aws-sdk/client-***: `@smithy/*` and `@aws-crypto/*` cannot be
    // required directly, and leaving them out fails at cold start with
    //   Runtime.ImportModuleError: Cannot find module '@smithy/signature-v4'
    // so these three (signature-v4 / protocol-http / sha256-js) must be uploaded with the package.
    //
    // Why size matters: **every one-line change to Lambda code re-uploads the whole asset** (the content hash changes).
    // With the full SDK the asset was 22MB; in testing it had not finished uploading after 30 minutes over a
    // cross-border link and a deployment simply hung. Trimmed to these three it is about 7.6MB (1-2MB compressed),
    // and deployment takes seconds.
    //
    // Trade-off (accepted explicitly under the shared responsibility model): the runtime SDK version is decided
    // by AWS and will drift. If a future change needs an @aws-sdk package the runtime does not have, either add it
    // to dependencies or switch to esbuild bundling / a Lambda layer.
    const lambdaCode = lambda.Code.fromAsset('../lambda', {
      exclude: ['package-lock.json', '*.md', 'node_modules/**/*.ts', 'node_modules/**/*.map'],
    });

    const oauthFn = new lambda.Function(this, 'OAuthFunction', {
      functionName: `${this.stackName}-oauth`,
      // nodejs20.x was deprecated on 2026-04-30; **creating functions is blocked from 2027-02-01** and updating
      // from 2027-03-03 (lambda/latest/dg/lambda-runtimes.html → Deprecated runtimes).
      // 24 rather than 22: 22 is deprecated on 2027-04-30, 24 on 2028-04-30, which gives one more year.
      // The version is pinned on purpose instead of Runtime.NODEJS_LATEST, because the latter **silently changes**
      // the runtime when CDK is upgraded. This project relies on the runtime bundling AWS SDK v3, and that
      // assumption should not move without anyone noticing.
      runtime: lambda.Runtime.NODEJS_24_X,
      architecture: lambda.Architecture.ARM_64,
      handler: 'oauth/index.handler',
      code: lambdaCode,
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      logGroup: new logs.LogGroup(this, 'OAuthLogGroup', {
        retention: logs.RetentionDays.ONE_MONTH,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: {
        ...commonEnv,
        OAUTH_CODES_TABLE: codes.tableName,
        AUTH_FLOWS_TABLE: flows.tableName,
        REFRESH_TOKENS_TABLE: refreshTokens.tableName,
        IDENTITIES_TABLE: identities.tableName,
        ALLOWED_REDIRECT_HOSTS: (props.allowedRedirectHosts ?? []).join(','),
      },
    });

    const middlewareFn = new lambda.Function(this, 'MiddlewareFunction', {
      functionName: `${this.stackName}-middleware`,
      runtime: lambda.Runtime.NODEJS_24_X,      // same as oauth, see the reason above
      architecture: lambda.Architecture.ARM_64,
      handler: 'mcp-middleware/index.handler',
      code: lambdaCode,
      timeout: cdk.Duration.seconds(29),          // just under the API Gateway limit
      memorySize: 512,
      reservedConcurrentExecutions: 50,           // keeps a single user from exhausting the account's concurrency
      logGroup: new logs.LogGroup(this, 'MiddlewareLogGroup', {
        retention: logs.RetentionDays.ONE_MONTH,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: commonEnv,
    });

    // ---------- IAM ----------
    codes.grantReadWriteData(oauthFn);
    flows.grantReadWriteData(oauthFn);
    refreshTokens.grantReadWriteData(oauthFn);
    identities.grantReadWriteData(oauthFn);
    oauthFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ssm:GetParameter'], resources: [stateSecretArn],
    }));
    // Only DescribeSecret, **not GetSecretValue**.
    // The oauth Lambda needs to know whether the user's credential has been stored to confirm that
    // authorization completed. The container keeps the authorization session in process memory, and AgentCore
    // spreads requests across instances, so a status query can land on an instance without that session and
    // return unknown, leaving the page waiting forever (we hit this in testing). The secret is a durable signal
    // across instances. The Lambda never needs the credential **content**, so it is not granted read access and
    // cannot get it.
    oauthFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['secretsmanager:DescribeSecret'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:${prefix}/users/*`],
    }));
    middlewareFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ssm:GetParameter'], resources: [stateSecretArn],
    }));

    // Both Lambdas must be able to invoke the AgentCore Runtime (oauth uses the wecom/auth.* control-plane methods).
    // The runtime ARN is not known here (scripts/agentcore.py creates the runtime later), but its name
    // is fixed: scripts/deploy.sh names it wecom_mcp_on_agentcore[_<slug>] and AgentCore appends
    // "-<random id>". Granting on that name prefix limits both Lambdas to this service's runtime.
    // Keep this in sync with RUNTIME_NAME in scripts/deploy.sh.
    const runtimeName = `wecom_mcp_on_agentcore${slug ? `_${slug.replace(/-/g, '_')}` : ''}`;
    const runtimeArnPattern = cdk.Arn.format(
      { service: 'bedrock-agentcore', resource: 'runtime', resourceName: `${runtimeName}-*` }, this,
    );
    for (const fn of [oauthFn, middlewareFn]) {
      fn.addToRolePolicy(new iam.PolicyStatement({
        actions: ['bedrock-agentcore:InvokeAgentRuntime'],
        resources: [runtimeArnPattern, `${runtimeArnPattern}/*`],
      }));
    }

    // The container role needs to read and write the per-user secrets and encrypt/decrypt with the CMK.
    // Note: the middleware **does not need** KMS permissions (it never touches credentials).
    //
    // The AgentCore Runtime and its execution role are created by the deploy script with boto3 (not in this stack),
    // so the role ARN may not exist yet during CDK. If it is passed, access is granted here; if not, the deploy
    // script must grant it after creating the role.
    if (props.runtimeRoleArn) {
      cmk.grantEncryptDecrypt(new iam.ArnPrincipal(props.runtimeRoleArn));
    } else {
      new cdk.CfnOutput(this, 'RuntimeRoleGrantPending', {
        value: 'The AgentCore execution role gets CMK and secret permissions from the inline policy that scripts/deploy.sh attaches. Only a manual deployment without deploy.sh must grant them separately.',
      });
    }

    // ---------- API Gateway (HTTP API; REST API cannot be used) ----------
    //
    // ⚠️ This must be an HTTP API. REST API renames the response header `WWW-Authenticate` to
    // `X-Amzn-Remapped-WWW-Authenticate` (listed explicitly in the REST API notes table of the official doc
    // api-gateway-known-issues.html: Response = Remapped), while MCP clients look for `WWW-Authenticate`
    // per RFC 9728. After the rename the whole discovery flow breaks.
    // Confirmed in testing: with REST API the 401 response only contains x-amzn-remapped-www-authenticate.
    // The HTTP API notes list no response header renaming.
    //
    // Side benefits: HTTP API uses payload v2, so event.rawPath / event.requestContext.http.method on the
    // Lambda side are simpler, and it costs less.
    // The construct id is HttpApi rather than Api on purpose: CloudFormation does not allow changing the resource
    // type of the same logical ID in place (RestApi → HttpApi fails with "Update of resource type is not
    // permitted"), so a new id is needed to get create-new + delete-old.
    const api = new apigwv2.HttpApi(this, 'HttpApi', {
      apiName: `${this.stackName}-api`,
      description: 'WeCom MCP: OAuth authorization server + MCP data plane',
    });

    const oauthI = new apigwv2Int.HttpLambdaIntegration('OAuthInt', oauthFn);
    const mwI = new apigwv2Int.HttpLambdaIntegration('MwInt', middlewareFn);

    api.addRoutes({ path: '/authorize', methods: [apigwv2.HttpMethod.GET], integration: oauthI });
    api.addRoutes({ path: '/authorize/status', methods: [apigwv2.HttpMethod.GET], integration: oauthI });
    api.addRoutes({ path: '/token', methods: [apigwv2.HttpMethod.POST], integration: oauthI });
    api.addRoutes({ path: '/register', methods: [apigwv2.HttpMethod.POST], integration: oauthI });
    api.addRoutes({
      path: '/.well-known/{proxy+}',
      methods: [apigwv2.HttpMethod.GET],
      integration: oauthI,
    });
    api.addRoutes({
      path: '/mcp',
      methods: [apigwv2.HttpMethod.POST, apigwv2.HttpMethod.GET, apigwv2.HttpMethod.DELETE],
      integration: mwI,
    });

    // Stage-level throttling. It applies even if WAF is not enabled or is bypassed.
    const stage = api.defaultStage!.node.defaultChild as apigwv2.CfnStage;

    // Access logs: one JSON line per request. Deliberately no query string, headers or bodies:
    // the OAuth endpoints carry authorization codes, flow IDs and tokens in those places.
    const accessLogs = new logs.LogGroup(this, 'ApiAccessLogGroup', {
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });
    stage.accessLogSettings = {
      destinationArn: accessLogs.logGroupArn,
      format: JSON.stringify({
        requestId: '$context.requestId',
        ip: '$context.identity.sourceIp',
        time: '$context.requestTime',
        routeKey: '$context.routeKey',
        status: '$context.status',
        responseLength: '$context.responseLength',
        latencyMs: '$context.integrationLatency',
        integrationError: '$context.integrationErrorMessage',
      }),
    };
    stage.defaultRouteSettings = { throttlingRateLimit: 50, throttlingBurstLimit: 100 };

    const apiDomain = `${api.apiId}.execute-api.${this.region}.${this.urlSuffix}`;

    // ---------- CloudFront ----------
    const dist = new cloudfront.Distribution(this, 'Cf', {
      defaultBehavior: {
        origin: new origins.HttpOrigin(apiDomain, {
          protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
        }),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
        originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
      },
      priceClass: cloudfront.PriceClass.PRICE_CLASS_200,
      webAclId: props.webAclArn,
      comment: `WeCom MCP${sfx}`,
    });
    this.endpoint = `https://${dist.distributionDomainName}`;

    // ---------- Alarms (minimal set) ----------
    const topic = new sns.Topic(this, 'AlarmTopic', {
      displayName: `WeCom MCP alarms${sfx}`,
      enforceSSL: true,   // topic policy denies publish/subscribe requests without TLS
    });
    const action = new cwActions.SnsAction(topic);

    // Credential write-back failure: the container logs CRITICAL credential_writeback_failed / auth_writeback_failed.
    // This is the most important alarm. If the credential is lost the user must re-authorize, and re-authorizing
    // may create a new WeCom bot that **permanently loses write access to objects created by the old bot**.
    //
    // ⚠️ The MetricFilter cannot be created here: these two log lines are written by the **container** to
    // /aws/bedrock-agentcore/runtimes/<runtimeId>-{DEFAULT,ep}, and the runtimeId does not exist yet during CDK
    // (the Runtime is created by scripts/agentcore.py with boto3).
    // An early version attached the filter to the middleware's log group. The syntax was valid and the deploy
    // succeeded, **but the alarm could never fire**, which is the worst kind of bug.
    // The filter is now created by scripts/deploy.sh with put-metric-filter after the Runtime is READY, and the
    // alarm references only namespace/metricName. NOT_BREACHING prevents false alarms before the filter exists.
    const writebackMetric = new cw.Metric({
      namespace: 'WecomMcp',
      metricName: 'CredentialWritebackLost',
      statistic: 'Sum',
      period: cdk.Duration.minutes(5),
    });

    new cw.Alarm(this, 'WritebackLostAlarm', {
      metric: writebackMetric,
      threshold: 1,
      evaluationPeriods: 1,
      treatMissingData: cw.TreatMissingData.NOT_BREACHING,
      alarmDescription: 'Credential write-back failed: the user will believe authorization succeeded, but the credential was not stored',
    }).addAlarmAction(action);

    for (const [name, fn] of [['OAuth', oauthFn], ['Middleware', middlewareFn]] as const) {
      new cw.Alarm(this, `${name}ErrorAlarm`, {
        metric: fn.metricErrors({ period: cdk.Duration.minutes(5) }),
        threshold: 5,
        evaluationPeriods: 1,
        treatMissingData: cw.TreatMissingData.NOT_BREACHING,
      }).addAlarmAction(action);
    }

    // TODO: only the three most important alarms are implemented. Still missing: AgentCore 5xx, MCP p95 latency,
    // concurrency, throttling, API 5xx, slow WeCom-side calls, plus the log MetricFilters and a dashboard.

    // ---------- Remote ARM build (for deployers without an ARM64 machine) ----------
    //
    // AgentCore Runtime **runs only ARM64** (bedrock-agentcore/latest/devguide →
    // "AgentCore Runtime runs on ARM64 (AWS Graviton)... only images built for ARM64 will work").
    // A plain docker build on an x86 machine fails with `exec /bin/sh: exec format error`.
    // The documented options are buildx cross-building or CodeBuild; CodeBuild is used here, so the deployer
    // needs **no container runtime at all** locally, and Windows / Intel Mac can deploy too.
    //
    // ⚠️ ARM_CONTAINER is not available in every region. Of the 7 Quick Suite regions, the only one without it
    // is eu-west-2 (London); in that region you must bring your own ARM64 machine.
    const buildSource = new s3.Bucket(this, 'BuildSource', {
      encryption: s3.BucketEncryption.S3_MANAGED,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      // the source zip is an intermediate artifact; keeping it only piles up garbage
      lifecycleRules: [{ expiration: cdk.Duration.days(7) }],
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    // The ECR repository is created by deploy.sh step ④ (CDK runs before it); it is referenced by name here only to grant access.
    // fromRepositoryName is a pure token reference and does not look up the real resource at synth time, so it works even before the repository exists.
    const imageRepo = ecr.Repository.fromRepositoryName(
      this, 'ImageRepo', `wecom-mcp${sfx}`,
    );

    const imageBuild = new codebuild.Project(this, 'ImageBuild', {
      projectName: `${this.stackName}-image-build`,
      source: codebuild.Source.s3({ bucket: buildSource, path: 'source.zip' }),
      environment: {
        // aws/codebuild/amazonlinux-aarch64-standard:3.0，environmentType = ARM_CONTAINER
        buildImage: codebuild.LinuxArmBuildImage.AMAZON_LINUX_2023_STANDARD_3_0,
        computeType: codebuild.ComputeType.SMALL,
        // running docker inside the container requires privileged mode, otherwise the docker daemon cannot start
        privileged: true,
      },
      timeout: cdk.Duration.minutes(30),
      buildSpec: codebuild.BuildSpec.fromObject({
        version: '0.2',
        phases: {
          pre_build: {
            commands: [
              'echo "Building $IMAGE_URI"',
              'aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin "${IMAGE_URI%%/*}"',
            ],
          },
          build: {
            // the build context is the repository root and the Dockerfile is under docker/, same as the local build
            commands: ['docker build --platform linux/arm64 -f docker/Dockerfile -t "$IMAGE_URI" .'],
          },
          post_build: {
            commands: ['docker push "$IMAGE_URI"'],
          },
        },
      }),
    });
    imageRepo.grantPullPush(imageBuild);

    new cdk.CfnOutput(this, 'BuildSourceBucket', { value: buildSource.bucketName });
    new cdk.CfnOutput(this, 'ImageBuildProject', { value: imageBuild.projectName });

    // ---------- Outputs ----------
    new cdk.CfnOutput(this, 'Endpoint', { value: this.endpoint });
    new cdk.CfnOutput(this, 'McpUrl', { value: `${this.endpoint}/mcp` });
    new cdk.CfnOutput(this, 'OAuthFunctionName', { value: oauthFn.functionName });
    new cdk.CfnOutput(this, 'MiddlewareFunctionName', { value: middlewareFn.functionName });
    new cdk.CfnOutput(this, 'UserSecretKmsKeyArn', { value: cmk.keyArn });
    new cdk.CfnOutput(this, 'StateSecretParam', { value: stateSecretParam });
    new cdk.CfnOutput(this, 'SecretPrefix', { value: `${prefix}/users` });
  }
}
