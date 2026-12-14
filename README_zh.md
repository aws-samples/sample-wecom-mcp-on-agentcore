# WeCom MCP on Amazon Bedrock AgentCore

[English](README.md) | 中文

[![License: MIT-0](https://img.shields.io/badge/License-MIT--0-green.svg)](LICENSE)
[![wecom-cli](https://img.shields.io/badge/wecom--cli-1.3.4%20pinned-blue)](https://www.npmjs.com/package/@wecom/cli)
[![AgentCore](https://img.shields.io/badge/Amazon-Bedrock%20AgentCore-orange)](https://aws.amazon.com/bedrock/agentcore/)

托管的远程 [MCP（Model Context Protocol）](https://modelcontextprotocol.io/) 服务，让 AI Agent 操作企业微信的日程、会议、文档、表格、通讯录、待办、微盘与邮件。每次调用都以发起者本人的企业微信身份执行。

服务封装了企业微信官方命令行工具 [`@wecom/cli`](https://www.npmjs.com/package/@wecom/cli)（13 个业务域，本服务可用约 100 个方法。2026 年 12 月构建时为 100 个，方法目录在构建镜像时从企业微信服务端获取），运行在 Amazon Bedrock AgentCore Runtime 上。支持 OAuth 远程 MCP 的客户端都可以接入，包括 [Amazon Quick](https://aws.amazon.com/quick/)、[Kiro](https://kiro.dev/)、[Claude Code](https://docs.anthropic.com/en/docs/claude-code) 和 [Codex](https://openai.com/index/introducing-codex/)。

> [!IMPORTANT]
> 本项目是用于演示和学习的示例代码，不能直接用于生产环境。用于真实用户或数据之前，请按贵司的安全、合规和数据驻留要求评审、测试并加固。由此产生的 AWS 费用和所处理的数据由使用者自行负责。

## 为什么需要这个方案

企业微信自带的 MCP URL 按「机器人 + 权限组」签发，所有人共用一个机器人身份。多人使用时，审计日志追不到具体的人，可见范围要么过宽、要么过窄。

本方案在中间加了一层按人的身份分发：

| 对比项 | 企业微信自带 MCP URL | 本方案 |
|---|---|---|
| 调用的执行者 | 共用的机器人 | 发起者本人 |
| 审计 | 只能追到机器人 | 追到具体用户 |
| 可见范围 | 全员共用一个范围 | 按每个人自己的企业微信权限，由企业微信平台强制 |
| 凭证 | 一个 token 全员共用 | 每人一份凭证，用专用 KMS 密钥加密 |

用户在浏览器扫码授权一次即可使用。IT 在自己的 AWS 账号内集中部署一次，凭证不出该账号。

## 架构

![WeCom MCP 在 Amazon Bedrock AgentCore 上的请求与授权流程](guide/images/architecture.drawio.png)

OAuth Lambda 只有 `secretsmanager:DescribeSecret` 权限，没有 `GetSecretValue`：它能判断凭证是否存在，但读不到凭证内容。

AgentCore Runtime 信任中间层 Lambda 注入的 `X-Runtime-User-Id` 请求头。凡是被允许对该 Runtime 调用 `bedrock-agentcore:InvokeAgentRuntime` 的 IAM 主体，都能以任意已授权用户的身份执行操作。两个 Lambda 都有这项权限，但只限本服务的 Runtime（ARN 名称前缀为 `runtime/wecom_mcp_on_agentcore-*`，`--app` 实例为 `runtime/wecom_mcp_on_agentcore_<slug>-*`）。Runtime 自身的执行角色只能从本项目的 ECR 仓库拉取镜像，也只能写入本 Runtime 的日志组。

## 工具

工具目录在构建期由 `wecom-cli --schema` 生成。方法目录由 CLI 从企业微信服务端拉取，重新构建镜像就能带上企业微信新增的方法，但 schema 需要登录后才能获取的方法除外（见[能力边界](#能力边界)）。

- **35 个 Tier 1 工具**直接注册，覆盖常用的日程、会议、待办、消息、文档、智能表格、智能文档、表格、微盘、邮件、会话、通讯录和媒体操作。名单见 [`schemas/tier1.txt`](schemas/tier1.txt)。
- **2 个 Meta 工具**按需调用其余方法（最近一次构建为 65 个）：`wecom_discover` 搜索方法并返回参数 schema，`wecom_invoke` 执行方法。

如果只想开放读取类方法，部署时加 `--read-only`（或把 `WECOM_READ_ONLY` 设为 `1`、`true` 或 `yes`），例如 `bash scripts/run-deploy.sh --region <区域> --read-only`。只读模式下，服务只保留方法名最后一段为 `get`、`list`、`search`、`query` 或 `download` 的方法。所有发送、创建、修改或删除类方法（例如 `message.send`、`mail.send`，以及 create、update、delete、append、upload 等方法）都会从 `tools/list`、`wecom_discover` 和 `wecom_invoke` 中移除。企业微信以后新增、且名称不符合上述规则的方法同样会被隐藏。只读模式默认关闭，并且每次部署都会重新应用：每次执行部署都要带上 `--read-only`，包括 `--skip-image` 的部署，否则下一次部署会把它关掉。部署输出里总会打印 `Read-only mode: on` 或 `off`。开启或关闭都需要重新执行部署，之后 MCP 客户端可能需要刷新工具列表。Amazon Quick 连接器的工具列表是固定的，需要删除后重建连接器才能看到变化。

## 前置条件

- AWS 账号，区域需支持 Amazon Bedrock AgentCore。使用 Amazon Quick 时，还要选 Quick 可用的区域，并需要 Quick Enterprise 订阅。
- AWS CLI v2、Node.js 20 或更高版本、Python 3，以及 `zip` 命令（CodeBuild 构建路径会用到）。
- 部署用的 IAM 身份能创建 IAM 角色，以及 Lambda、API Gateway、CloudFront、DynamoDB、KMS、Secrets Manager、SSM、ECR、CodeBuild、CloudWatch、SNS 和 AgentCore 资源。
- 企业微信管理员能为本服务开通读取类权限免审。

本机不需要容器运行时。部署机不是 ARM64（macOS arm64 或 Linux aarch64），或没有可用的容器运行时时，镜像会自动改用 AWS CodeBuild（ARM）构建。eu-west-2（伦敦）区域的 CodeBuild 没有 ARM 构建环境，在该区域部署请使用 ARM64 机器。

## 部署

```bash
cd infra   && npm install            && cd ..
cd lambda  && npm install --omit=dev && cd ..
cd scripts && npm install            && cd ..
python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt

export AWS_REGION=<区域>
cd infra && npx cdk bootstrap && cd ..
bash scripts/run-deploy.sh --region <区域>
```

部署脚本幂等，结束时打印 MCP 端点。

前置检查、部署验证、告警订阅、客户端配置（含 Amazon Quick）、日常运维和排错，见 **[部署指南](guide/deployment-guide.html)**。下载仓库后用浏览器打开该文件。

## 连接客户端

支持 MCP OAuth 动态客户端注册的客户端（Kiro、Claude Code、Codex）只需填端点。Kiro 和 Claude Code 使用下面的 `mcpServers` JSON：

```json
{
  "mcpServers": {
    "wecom": { "type": "http", "url": "https://<端点>/mcp" }
  }
}
```

Codex 从 `~/.codex/config.toml` 读取 MCP 服务器：

```toml
[mcp_servers.wecom]
url = "https://<端点>/mcp"
```

Amazon Quick 同样通过动态客户端注册自动完成注册：管理员建一次 MCP 连接器，身份验证配置保持 **默认 OAuth 应用**，不填任何凭证，该连接器会自动出现在 Quick Desktop 里。具体配置见部署指南。

## 能力边界

- **企业微信机器人所有权。** 每次授权都会绑定一个企业微信机器人，修改已有文档、表格、日程只对同一机器人创建的对象有效。重新授权时必须选「绑定已有机器人」。如果用户选了新建，而旧凭证仍然有效，服务会继续使用旧凭证，新凭证作为一条单独的 Secret 闲置，不会自动删除（约 0.40 美元/月）。如果旧凭证已失效，服务改用新机器人，用户会永久失去对旧机器人所建对象的编辑权限。服务会自动续期令牌，正常情况下很少需要重新授权。
- **每位用户只能用一个客户端。** 服务为每位用户只保存一条刷新令牌记录。同一个人在第二个客户端登录后（例如 Amazon Quick 和 Kiro），第一个客户端下次续期会被判定为令牌重放，该用户的刷新令牌被吊销，两个客户端都要重新登录。
- **高级表格方法不可用。** 最近一次构建时，企业微信的方法目录共 163 个方法，本服务可用 100 个。其余 63 个是高级 `sheet.*` 方法（单元格读写、查找替换、样式、筛选、合并单元格、版本）。这些方法的 schema 只对已登录的 CLI 返回，镜像构建时未登录，所以被跳过，`wecom_invoke` 也会拒绝调用。
- **智能表格在可见范围超过 10 人时写入失败**（企业微信返回 `851003`）。
- **消息。** `message.send` 以授权人本人身份给任意成员或群聊发文本消息；`message.aibot.send` 以机器人身份发送，只能发到机器人近期往来的会话。目前只支持文本消息。
- **需要本地文件路径的方法**（`media.upload`、`disk.files.upload`、智能文档导入、邮件附件）在远程 MCP 下不可用，工具描述里已标注并给出替代方式。
- **没有 Skill 引擎。** 目前只提供工具，不提供多步编排指引。

## 成本

成本主要取决于用户数，与调用量关系不大。按列表价估算，**10 人约 7 美元/月，100 人约 43 美元/月**，主要是 Secrets Manager（每用户凭证 0.40 美元/月）和一把 KMS 密钥。AgentCore Runtime 只按实际消耗的 CPU 和内存计费，等待企业微信返回的 I/O 时间几乎不产生费用。以上为估算，不是报价，请用 [AWS Pricing Calculator](https://calculator.aws/) 按实际情况计算。

## 安全

- 访问令牌为无状态 HMAC 令牌，有效期 30 天。刷新令牌有效期 90 天，每次使用都会轮换；重放已轮换的旧令牌会吊销该用户的刷新令牌。
- 令牌带签名密钥版本号，Parameter Store 里的签名根密钥可以轮换而不让用户掉线。用 `scripts/rotate-signing-key.js` 按「加入、启用、退役旧密钥」三步操作，步骤见部署指南。
- 每位用户的凭证单独存成一条 Secret，用专用的客户托管 KMS 密钥加密。
- 每个扫码授权流程由随机 flow ID 标识。OAuth Lambda 强制执行 300 秒有效期，并以原子方式认领流程，每个流程最多产生一个授权码。流程不与发起它的浏览器绑定，也防不住攻击者自己发起流程、再把二维码图片转发给受害者的情况。**对公司网络以外开放前，必须在授权端点前加企业 SSO。**
- 默认没有告警订阅者，部署后请订阅 SNS 主题。
- 登录页会返回严格的 Content-Security-Policy。回调地址（redirect URI）按协议校验：`http` 只允许 loopback 主机（`localhost`、`127.0.0.1`、`[::1]`），`https` 只允许白名单内的主机（`--redirect-hosts`）。
- 工具返回值可能带有企业微信下发的自然语言指令，存在提示注入风险。默认模式下，同一个 Agent 既能读取他人写的内容（邮件、聊天消息、文档），也能发消息、发邮件和修改对象。藏在这些内容里的指令可能让 Agent 以用户的名义发送或修改内容。只读模式（`--read-only`，见[工具](#工具)）可以切断这条路径。建议先在小范围试点，并且要么以只读模式部署，要么在客户端里对发送和写入类工具要求人工确认。

按照 [AWS 责任共担模式](https://aws.amazon.com/compliance/shared-responsibility-model/)，部署方负责自身部署的安全，例如账号的 IAM 访问控制、Secrets Manager 和 KMS 权限、告警订阅、在端点前加 SSO，以及是否启用只读模式。

更多信息见 [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications)。

## 清理

在 `infra/` 下执行 `npx cdk destroy`。部分资源不会随之删除，需要单独清理：KMS 密钥和两张 DynamoDB 表是为保护用户凭证而保留的；AgentCore Runtime 及其执行角色、ECR 仓库和一个 SSM 参数由部署脚本创建，不在栈内。CloudWatch 日志组 `/aws/bedrock-agentcore/runtimes/<runtimeId>-DEFAULT`、`/aws/bedrock-agentcore/runtimes/<runtimeId>-ep` 和 `/aws/codebuild/WecomMcpOnAgentCore-image-build` 也会保留。清单见部署指南。

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
