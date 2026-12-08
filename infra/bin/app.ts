#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { WecomMcpStack } from '../lib/wecom-mcp-stack';

const app = new cdk.App();

// Multi-app isolation: -c slug=<name> derives all physical resource names
const slug = app.node.tryGetContext('slug') || '';
const sfx = slug ? `-${slug}` : '';

new WecomMcpStack(app, `WecomMcpOnAgentCore${sfx}`, {
  slug,
  // Quick Desktop redirects to loopback (always allowed in the code). The Quick cloud callback is
  // https://{region}.quicksight.aws.amazon.com/sn/oauthcallback, **with a region prefix**;
  // see quick/latest/userguide/zapier-integration.html. Hosts are compared exactly, so a bare domain is rejected.
  // After CDK, deploy.sh overwrites this value again with update-function-configuration, so keep the two consistent.
  allowedRedirectHosts: (app.node.tryGetContext('redirectHosts')
    || `${process.env.CDK_DEFAULT_REGION || 'us-east-1'}.quicksight.aws.amazon.com,quicksight.aws.amazon.com`)
    .split(',').map((s: string) => s.trim()).filter(Boolean),
  webAclArn: app.node.tryGetContext('webAclArn') || undefined,
  runtimeRoleArn: app.node.tryGetContext('runtimeRoleArn') || undefined,
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION,
  },
  tags: { project: 'wecom-mcp-on-agentcore', app: slug || 'default' },
});
