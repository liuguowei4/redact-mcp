# redact-mcp

[![npm 版本](https://img.shields.io/npm/v/redact-mcp?logo=npm&logoColor=white&color=CB3837)](https://www.npmjs.com/package/redact-mcp)
[![CI 状态](https://github.com/liuguowei4/redact-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/liuguowei4/redact-mcp/actions/workflows/ci.yml)
[![CodeQL 状态](https://github.com/liuguowei4/redact-mcp/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/liuguowei4/redact-mcp/actions/workflows/github-code-scanning/codeql)
[![支持的 Node.js 版本](https://img.shields.io/node/v/redact-mcp?label=Node.js&logo=nodedotjs&logoColor=white&color=338242)](https://nodejs.org/en/download)
[![MIT 许可证](https://img.shields.io/npm/l/redact-mcp?label=License&color=007ec6)](./LICENSE)

[English](./README.md) · ESM

在本机脱敏敏感文本。CLI、带类型声明的 SDK 和 stdio MCP Server 共用同一套规则。

| 脱敏前 | 脱敏后 |
| --- | --- |
| `alice@example.com 13800138000 sk-demo-1234567890abcdef` | `[EMAIL_1] [PHONE_1] [TOKEN_1]` |

**一键干跑**，只查看命中统计，原文和脱敏后的全文都不会打印。

```sh
npx redact-mcp --dry-run --json "alice@example.com 13800138000 sk-demo-1234567890abcdef"
```

```json
{"findingsCount":3,"categories":["EMAIL","PHONE","TOKEN"],"retryable":false}
```

`npx` 示例适用于发布后的包。使用本地源码时，先运行 `npm ci` 和 `npm run build`，再把示例中的 `npx redact-mcp` 换成 `node dist/cli.js`。安装依赖或使用 `npx` 时可能访问 npm 仓库。扫描和脱敏过程本身不发起网络请求。

## CLI 速查

```sh
npx redact-mcp "联系 alice@example.com"
npx redact-mcp --mode mask "13800138000"
npx redact-mcp --mode hash --json "alice@example.com"
npx redact-mcp --pattern "CASE-[0-9]+" --pattern "REF-[0-9]+" "CASE-42 REF-9"
npx redact-mcp --help
```

省略文本参数时，CLI 从标准输入读取 UTF-8 文本，直至输入结束。处理真实数据时建议用管道，避免敏感内容进入命令历史或进程参数。例如，在 PowerShell 7 中可以将日志传给本地构建。

```powershell
Get-Content -Raw -Encoding utf8 .\events.log | node dist/cli.js --dry-run --json
```

- 默认向标准输出写入脱敏后的文本。如果文本以短横线开头，在文本参数前加 `--`。
- `--json` 输出完整 SDK 结果。加上 `--dry-run` 后，普通文本和 JSON 都只输出摘要。
- `--stable-placeholders` 让同一次输入中重复出现的值[复用同一个占位符](#稳定占位符)。
- `--include-summary` 在结果中增加[分类命中统计](#分类命中统计)。
- `--pattern` 可多次传入，每次增加一个自定义正则。出错时 CLI 以非零状态码退出，错误写入标准错误流。加上 `--json` 可获得结构化错误。

### CI 退出码

默认情况下，命令成功执行后即使命中敏感信息也返回 `0`。启用 `--fail-on-findings` 后，可通过退出码区分命中和执行错误。

| 退出码 | 启用 `--fail-on-findings` 后的含义 |
| --- | --- |
| `0` | 未命中 |
| `1` | 参数错误、正则无效或执行出错 |
| `2` | 内置规则或 `--pattern` 自定义规则至少命中一次 |

该选项只改变退出码。普通脱敏、`--dry-run`、`--json` 和 `--include-summary` 的输出保持不变，命中时不会额外输出错误消息。

在 CI 中建议搭配 `--dry-run`，避免将原文或脱敏文本写入日志。npm 上的 `0.2.0` 尚不支持该选项，请使用本地构建运行以下 PowerShell 示例。

```powershell
node dist/cli.js --fail-on-findings --dry-run --json "alice@example.com"
$LASTEXITCODE  # 2
```

## 模式与规则

| 模式 | `alice@example.com` 的输出 | 行为 |
| --- | --- | --- |
| `placeholder`（默认） | `[EMAIL_1]` | 默认按类别逐次编号，每次调用从 1 开始。 |
| `mask` | `al*************om` | 首尾各保留两个字符，长度不超过四个字符时全部打码。 |
| `hash` | `[EMAIL_ff8d9819fc0e]` | 取 SHA-256 摘要的前 12 位十六进制字符，相同值生成相同标记。 |

内置规则覆盖邮箱（`EMAIL`）、中国大陆手机号及常见北美和国际号码（`PHONE`）、15 位和 18 位中国居民身份证号（`ID_CARD`），以及常见凭证（`TOKEN`）。凭证包括 `sk-` 密钥、GitHub、GitLab、Slack、npm、Hugging Face 和 Stripe 等服务的令牌或密钥、AWS 访问密钥 ID、Google API Key、JWT、Bearer 令牌和带字段名的 API Key。

手机号规则会跳过紧跟在已识别的时间戳或订单号标签后的 10 位或 11 位连续数字，例如 `timestamp=1700000000` 和 `order_id=1234567890`。相同数字在没有标签时仍可能被识别为手机号。如需同时脱敏订单号，可以添加自定义规则。

所有规则都扫描原文。重叠区间合并计为一次，类别取起点最靠前的匹配。同一起点优先使用内置规则。`categories` 按首次检出的顺序列出类别并去重。可以调用 `compileRules(customPatterns)` 查看正则或预先校验自定义规则。

正则可能漏检或把普通数字误判为敏感数据，分享前请复核结果。打码模式保留部分原值，未加盐的短哈希可用于关联记录，低熵原值也可能被猜出。

### 密码与数据库连接串

SDK、CLI 和 MCP Server 默认启用以下两条规则。表中每行都是一次独立调用，使用 `placeholder` 模式。

| 脱敏前 | 脱敏后 |
| --- | --- |
| `{"password":"demo phrase","role":"reader"}` | `{"password":"[PASSWORD_1]","role":"reader"}` |
| `Server=db.test;Password=demo42;Database=shop` | `Server=db.test;Password=[PASSWORD_1];Database=shop` |
| `DATABASE_URL=postgresql://demo:fake@db.test/shop?sslmode=require` | `DATABASE_URL=[DATABASE_URL_1]` |

- `PASSWORD` 仅替换 `password`、`passwd`、`pwd`、`passphrase`、`DB_PASSWORD`、`密码` 等字段通过 `=`、`:` 或 `：` 指定的值，保留字段名和两侧引号。值中含有空格、逗号或分号时，建议加引号。对于 `Pwd={demo;42}` 这样的 ODBC 字段，脱敏后保留花括号。
- `DATABASE_URL` 在登录信息、查询参数或 JDBC 属性中识别到密码时，替换整个数据库 URI，例如 `redis://:demo@cache.test/0` 和 `jdbc:mysql://db.test/shop?password=demo42`。支持 PostgreSQL（`postgres`、`postgresql`）、MySQL、MariaDB、MongoDB（含 `mongodb+srv`）、Redis（含 `rediss`）和 SQL Server（`mssql`、`sqlserver`）。

规则会跳过 `password=${DB_PASSWORD}` 这类常见变量引用和 `PWD=/home/demo` 这类工作目录。无凭据的数据库地址和普通 HTTP(S) 网址本身不会触发 `DATABASE_URL`，地址中的内容仍可能命中其他规则。分享前请特别复核非标准格式和未加引号的值。

### 稳定占位符

想在多轮对话中辨认同一位联系人，可以一次传入整段对话。用本地构建运行以下示例。

```sh
node dist/cli.js --stable-placeholders "alice@example.com bob@example.com alice@example.com"
```

| 设置 | 输出 |
| --- | --- |
| 默认 | `[EMAIL_1] [EMAIL_2] [EMAIL_3]` |
| 启用稳定占位符 | `[EMAIL_1] [EMAIL_2] [EMAIL_1]` |

在 SDK 中调用 `scrubLocalText({ text, stablePlaceholders: true })`。在 MCP 中，将 `"stablePlaceholders": true` 加入 `redact_text` 的调用参数。该可选布尔值默认为 `false`，仅在 `placeholder` 模式下生效，`mask` 和 `hash` 模式会忽略它。

各类别按不同值首次出现的顺序连续编号。只有匹配到的原文完全相同才会复用编号，区分大小写和格式。映射仅在本次调用内有效。`findingsCount` 仍按出现次数统计，因此两种设置下都返回 3。

### 分类命中统计

使用 `--include-summary` 查看各类别的命中次数。npm 上的 `0.2.0` 尚未提供此选项，请用本地构建运行以下示例。

```sh
node dist/cli.js --dry-run --json --include-summary "alice@example.com 13800138000 alice@example.com"
```

```json
{"findingsCount":3,"categories":["EMAIL","PHONE"],"categoryCounts":{"EMAIL":2,"PHONE":1},"retryable":false}
```

默认关闭（`false`），结果中不含 `categoryCounts`。启用后，`categoryCounts` 按首次出现顺序列出命中的类别，零命中时为 `{}`。重叠区间合并计为一次，重复值逐次计数，即使复用了稳定占位符也一样。各类别的计数之和等于 `findingsCount`。

启用后，CLI 的普通 JSON 和干跑 JSON 输出以及 MCP 的 `structuredContent` 都包含分类统计。纯文本干跑向标准输出写入 `Found 3 matches (EMAIL=2, PHONE=1).`。纯文本脱敏向标准错误流写入 `Redacted 3 matches (EMAIL=2, PHONE=1).`，标准输出仍只包含脱敏文本。MCP 的文本摘要采用相同格式。

## TypeScript SDK

使用 `npm install redact-mcp` 安装。ESM 入口导出同步纯函数及其类型，核心引擎只使用 Node.js 内置模块。

### `scrubLocalText`

```ts
import { scrubLocalText, type ScrubInput } from 'redact-mcp';

const input: ScrubInput = {
  text: '工单 CASE-42 已分配给 alice@example.com',
  mode: 'placeholder',
  customPatterns: ['CASE-\\d+'],
};

const result = scrubLocalText(input);
if ('code' in result) {
  console.error(result.code, result.message);
} else {
  console.log(result.redactedText); // 工单 [CUSTOM_1] 已分配给 [EMAIL_1]
}
```

默认情况下，成功时返回 `{ redactedText, findingsCount, categories, retryable: false }`。

### `scanLocalText`

只需统计命中情况时，使用 `scanLocalText`，无需生成脱敏文本。npm 上的 `0.2.0` 尚未导出此函数。要体验本地构建，请运行 `npm run build`，将下方示例保存为仓库根目录下的 `scan.mjs`，再运行 `node scan.mjs`。这样就能通过包名导入本地构建。

```js
import { scanLocalText } from 'redact-mcp';

const result = scanLocalText({
  text: '联系 alice@example.com 处理 CASE-42',
  customPatterns: ['CASE-\\d+'],
});

if ('code' in result) {
  console.error(result.code, result.message);
} else {
  console.log(result); // { findingsCount: 2, categories: ['EMAIL', 'CUSTOM'] }
}
```

`ScanInput` 中的 `text` 为必填项，`customPatterns` 和 `includeSummary` 为可选项。默认情况下，成功时 `ScanResult` 仅含 `findingsCount` 和 `categories`。扫描结果始终不包含原文、命中片段或脱敏文本。

两个 SDK 函数都支持 `includeSummary: true`，在成功结果中加入 [`categoryCounts`](#分类命中统计)，例如 `scanLocalText({ text, includeSummary: true })`。导出的 `CategoryCounts` 类型为 `Partial<Record<Category, number>>`。确认调用成功后，可用 `result.categoryCounts?.EMAIL ?? 0` 读取邮箱命中次数，缺失时取 0。

### 错误处理与自定义规则

两个函数遇到无效输入（`INVALID_INPUT`）或非法正则（`INVALID_PATTERN`）时都会返回 `{ code, message, retryable: false }`。通过 `'code' in result` 可识别 `ScanError` 或 `ScrubError`。错误消息不包含原文或正则内容。

`customPatterns` 接受不带分隔符的 JavaScript 正则源码，按 `gu` 标志全局匹配，归入 `CUSTOM`。空正则会报错，零宽匹配会跳过。原生正则执行没有超时限制，请仅使用可信规则，避免可能出现大量回溯的表达式。

## MCP 配置

在支持 `mcpServers` 的客户端中加入以下配置。若要离线使用或体验尚未发布到 npm 的功能，请在本地运行 `npm run build`，再改用 `"command": "node"` 和 `"args": ["C:/path/to/redact-mcp/dist/server.js"]`，并按实际情况调整绝对路径。

```json
{
  "mcpServers": {
    "redact-mcp": {
      "command": "npx",
      "args": ["-y", "redact-mcp", "--mcp"]
    }
  }
}
```

在 `redact_text` 或 `scan_text` 的调用参数中加入 `"includeSummary": true`，即可获取[分类命中统计](#分类命中统计)。

### `redact_text`

`redact_text` 工具接受与 `scrubLocalText` 相同的输入字段。成功时，`content` 包含文本摘要，`structuredContent` 包含完整 SDK 结果。

```json
{"text":"联系 alice@example.com 处理 CASE-42","mode":"placeholder","customPatterns":["CASE-\\d+"]}
```

### `scan_text`

只需统计信息时，使用 `scan_text`。它接受与 `scanLocalText` 相同的字段。

```json
{"text":"联系 alice@example.com 处理 CASE-42","customPatterns":["CASE-\\d+"]}
```

响应仅包含统计摘要，不返回原文、命中片段或脱敏后的文本。

```json
{
  "content": [{"type":"text","text":"Found 2 matches (EMAIL, CUSTOM)."}],
  "structuredContent": {"findingsCount":2,"categories":["EMAIL","CUSTOM"]}
}
```

两个工具遇到业务错误时都会设置 `isError: true`。正则非法时，`content[0].text` 返回的 JSON 字符串包含错误码 `INVALID_PATTERN`、`message` 和 `retryable: false`，不包含原文或正则内容。

服务端标准输出仅传输 MCP 消息。即使使用 `scan_text`，调用方仍能看到原始输入，处理敏感数据时应选用可信的本地客户端。

## 开发与发布

```sh
npm ci
npm test
npm run build
node dist/cli.js --dry-run --json "alice@example.com 13800138000 sk-demo-1234567890abcdef"
```

构建会先检查源码和测试的类型，再生成 ESM 文件和 `dist/index.d.ts`。发布前，请为公开 GitHub 仓库及 `release.yml` 配置 [npm 可信发布](https://docs.npmjs.com/trusted-publishers/)。推送 `v*` 标签会触发测试、构建、带来源证明的 npm 公开发布和 GitHub Release 创建流程。标签版本应与 `package.json` 一致。

[MIT 许可证](./LICENSE)
