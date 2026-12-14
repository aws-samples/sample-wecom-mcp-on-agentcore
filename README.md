# WeCom MCP on Amazon Bedrock AgentCore

English | [中文](README_zh.md)

[![License: MIT-0](https://img.shields.io/badge/License-MIT--0-green.svg)](LICENSE)
[![wecom-cli](https://img.shields.io/badge/wecom--cli-1.3.4%20pinned-blue)](https://www.npmjs.com/package/@wecom/cli)
[![AgentCore](https://img.shields.io/badge/Amazon-Bedrock%20AgentCore-orange)](https://aws.amazon.com/bedrock/agentcore/)

A hosted remote [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that lets AI agents work with WeCom (企业微信) calendars, meetings, documents, sheets, contacts, to-dos, drive and mail. Every call runs under the WeCom identity of the user who made it.

The server wraps the official [`@wecom/cli`](https://www.npmjs.com/package/@wecom/cli), and exposes about 100 of its methods across 13 business domains (100 when this version was built in December 2026; the method catalog comes from WeCom's server at image build time). It runs on Amazon Bedrock AgentCore Runtime and works with any client that supports remote MCP with OAuth, including [Amazon Quick](https://aws.amazon.com/quick/), [Kiro](https://kiro.dev/), [Claude Code](https://docs.anthropic.com/en/docs/claude-code) and [Codex](https://openai.com/index/introducing-codex/).

> [!IMPORTANT]
> This is sample code for demonstration and learning. It is not intended for production use as is. Before you use it with real users or data, review it against your organization's security, compliance and data residency requirements, test it, and harden it. You are responsible for any AWS charges and for the data you process with it.

## Why this sample

WeCom's built-in MCP URL is issued per bot and permission group, so every user shares one bot identity. In a team setting that means audit logs cannot attribute actions to a person, and data visibility is either too broad or too narrow.

This sample adds a per-user identity layer:

| | WeCom built-in MCP URL | This sample |
|---|---|---|
| Who executes the call | A shared bot | The calling user |
| Audit attribution | Bot only | Per user |
| Data visibility | One shared scope | Each user's own WeCom permissions, enforced by WeCom |
| Credential | One token shared by everyone | One credential per user, encrypted with a dedicated KMS key |

Users authorize once by scanning a QR code in the browser. IT deploys once into its own AWS account, and credentials never leave that account.

## Architecture

![WeCom MCP request and sign-in flow on Amazon Bedrock AgentCore](guide/images/architecture.drawio.png)

The OAuth Lambda has `secretsmanager:DescribeSecret` but not `GetSecretValue`. It can check whether a credential exists, but it cannot read one.

The AgentCore Runtime trusts the `X-Runtime-User-Id` header that the middleware Lambda injects. Any IAM principal allowed to call `bedrock-agentcore:InvokeAgentRuntime` on this runtime can act as any authorized user. Both Lambda functions have that permission, limited to this service's runtime (ARN name prefix `runtime/wecom_mcp_on_agentcore-*`, or `runtime/wecom_mcp_on_agentcore_<slug>-*` for an `--app` instance). The runtime's own execution role can pull images only from this project's ECR repository and write logs only to this runtime's log groups.

## Tools

The tool catalog is generated at build time from `wecom-cli --schema`. The CLI fetches the method catalog from WeCom, so a rebuild picks up methods WeCom has added since the last build, except methods whose schema is only returned to a signed-in CLI (see [Limitations](#limitations)).

- **35 Tier 1 tools** are registered directly: common calendar, meeting, to-do, message, document, smart sheet, smart page, sheet, drive, mail, chat, contact and media actions. The list is in [`schemas/tier1.txt`](schemas/tier1.txt).
- **2 meta tools** reach the remaining methods (65 at the last build) on demand: `wecom_discover` searches methods and returns their schemas, and `wecom_invoke` runs them.

To expose only read methods, deploy with `--read-only` (or set `WECOM_READ_ONLY` to `1`, `true` or `yes`), for example `bash scripts/run-deploy.sh --region <region> --read-only`. In read-only mode the server keeps only methods whose last name segment is `get`, `list`, `search`, `query` or `download`. Every method that sends, creates, changes or deletes (for example `message.send`, `mail.send`, and create, update, delete, append and upload methods) is removed from `tools/list`, `wecom_discover` and `wecom_invoke`. Methods that WeCom adds later and that do not match these names are hidden too. Read-only mode is off by default and is applied on every deploy run: pass `--read-only` on every run, including `--skip-image` runs, or the next run switches it off. The deploy output always prints `Read-only mode: on` or `off`. To switch it on or off, run the deploy again. MCP clients may then need to refresh their tool list. Amazon Quick connectors keep a static tool list, so recreate the connector to pick up the change.

## Prerequisites

- An AWS account and a Region where Amazon Bedrock AgentCore is available. If you use Amazon Quick, pick a Region where Quick is also available and use a Quick Enterprise subscription.
- AWS CLI v2, Node.js 20 or later, Python 3, and the `zip` command (used by the CodeBuild build path).
- An IAM identity that can create IAM roles, Lambda, API Gateway, CloudFront, DynamoDB, KMS, Secrets Manager, SSM, ECR, CodeBuild, CloudWatch, SNS and AgentCore resources.
- A WeCom administrator who can grant the service read permissions without per-request approval.

No local container runtime is required. If the deploying machine is not ARM64 (macOS arm64 or Linux aarch64) or has no working container runtime, the image is built with AWS CodeBuild on ARM. CodeBuild has no ARM build environment in eu-west-2 (London), so deploy from an ARM64 machine in that Region.

## Deployment

```bash
cd infra   && npm install            && cd ..
cd lambda  && npm install --omit=dev && cd ..
cd scripts && npm install            && cd ..
python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt

export AWS_REGION=<region>
cd infra && npx cdk bootstrap && cd ..
bash scripts/run-deploy.sh --region <region>
```

The deploy script is idempotent and prints the MCP endpoint when it finishes.

See the **[deployment guide](guide/deployment-guide.html)** for prerequisites, verification, alarm setup, client configuration (including Amazon Quick), operations and troubleshooting. Download the repository and open the file in a browser.

## Connecting a client

Clients that support MCP OAuth with dynamic client registration (Kiro, Claude Code, Codex) need only the endpoint. Kiro and Claude Code accept this `mcpServers` JSON:

```json
{
  "mcpServers": {
    "wecom": { "type": "http", "url": "https://<endpoint>/mcp" }
  }
}
```

Codex reads MCP servers from `~/.codex/config.toml`:

```toml
[mcp_servers.wecom]
url = "https://<endpoint>/mcp"
```

Amazon Quick also registers itself through dynamic client registration. An administrator creates one MCP connector, keeps the **default OAuth app** and enters no credentials. The connector appears in Quick Desktop as well. The deployment guide covers the Quick setup.

## Limitations

- **WeCom bot ownership.** Each authorization binds a WeCom bot, and edits to existing documents, sheets and events are allowed only for objects created by the same bot. When re-authorizing, users must choose **bind existing bot**. If a user chooses a new bot and the old credential still works, the service keeps using the old credential and stores the new one unused as a separate secret, which is not deleted automatically (about USD 0.40 per month). If the old credential no longer works, the service uses the new bot, and the user permanently loses edit access to objects created by the old one. The service refreshes tokens automatically, so re-authorization is rarely needed.
- **One client per user.** The service keeps one refresh token record per user. If the same person signs in from a second client (for example Amazon Quick and Kiro), the first client's next refresh is detected as token reuse, the user's refresh token is revoked, and both clients must sign in again.
- **Advanced sheet methods are not available.** WeCom's catalog listed 163 methods at the last build, and this service exposes 100. The other 63 are advanced `sheet.*` methods (cell read and write, find and replace, styles, filters, merged cells, versions). WeCom returns their schema only to a signed-in CLI, so the unauthenticated image build skips them and `wecom_invoke` rejects them.
- **Smart sheet writes fail when the sheet is visible to more than 10 people** (WeCom error `851003`).
- **Messages.** `message.send` sends text to any user or group chat as the authorizing user. `message.aibot.send` sends as the bot and only reaches conversations the bot has recently interacted with. Only text messages are supported.
- **Methods that take a local file path** (`media.upload`, `disk.files.upload`, smart page import, mail attachments) do not work over remote MCP. Tool descriptions mark them and point to alternatives.
- **No skill engine.** The service provides tools only, without multi-step orchestration guidance.

## Cost

Cost is driven by the number of users, not by call volume. At list prices, about **USD 7 per month for 10 users** and **USD 43 per month for 100 users**, mostly Secrets Manager (USD 0.40 per user credential) and one KMS key. AgentCore Runtime bills only for consumed CPU and memory, so I/O wait on WeCom calls costs very little. This is an estimate, not a quote. Use the [AWS Pricing Calculator](https://calculator.aws/) for your own workload.

## Security

- Access tokens are stateless HMAC tokens valid for 30 days. Refresh tokens are valid for 90 days, rotate on every use, and reuse of a rotated token revokes the user's refresh token.
- Tokens carry a signing-key version, so the root signing key in Parameter Store can be rotated without logging users out. Use `scripts/rotate-signing-key.js` (add, activate, then retire the old key); the deployment guide describes the steps.
- Each user credential is stored as its own secret and encrypted with a dedicated customer managed KMS key.
- Each QR sign-in flow is identified by a random flow ID. The OAuth Lambda enforces a 300-second lifetime and claims each flow atomically, so a flow yields at most one authorization code. The flow is not bound to the browser that started it, and it cannot stop an attacker who starts a flow and forwards the QR image to a victim. **Put the authorization endpoints behind your corporate SSO before exposing the service outside your network.**
- No alarm subscribers are configured by default. Subscribe to the SNS topic after deployment.
- The sign-in page sends a strict Content-Security-Policy. Redirect URIs are validated by scheme: `http` is accepted only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`), and `https` only for allowlisted hosts (`--redirect-hosts`).
- Tool results can contain natural-language instructions returned by WeCom, which is a prompt-injection surface. In the default mode the same agent can read content written by other people (mail, chat messages, documents) and can also send messages and mail and change objects. Instructions hidden in that content could make the agent send or change something on the user's behalf. Read-only mode (`--read-only`, see [Tools](#tools)) removes this path. Pilot with a limited group first, and either deploy in read-only mode or require human confirmation in the client for send and write tools.

You are responsible for securing your deployment under the [AWS Shared Responsibility Model](https://aws.amazon.com/compliance/shared-responsibility-model/), for example IAM access to the account, Secrets Manager and KMS permissions, alarm subscriptions, SSO in front of the endpoints, and the choice of read-only mode.

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## Clean up

Run `npx cdk destroy` in `infra/`. Some resources remain and must be deleted separately: the KMS key and two DynamoDB tables are retained to protect user credentials, and the AgentCore Runtime, its execution role, the ECR repository and one SSM parameter are created by the deploy script outside the stack. The CloudWatch log groups `/aws/bedrock-agentcore/runtimes/<runtimeId>-DEFAULT`, `/aws/bedrock-agentcore/runtimes/<runtimeId>-ep` and `/aws/codebuild/WecomMcpOnAgentCore-image-build` also remain. The deployment guide lists them.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
