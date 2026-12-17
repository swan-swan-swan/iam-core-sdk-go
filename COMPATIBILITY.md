# Compatibility

| SDK | Module | IAM Core contract | Go | 能力 |
| --- | --- | --- | --- | --- |
| v0.1.x | `github.com/swan-swan-swan/iam-core-client-sdk-go` | v1.7.1 only | 1.24+ | 历史根 facade |
| v0.2.x | `github.com/swan-swan-swan/iam-core-client-sdk-go` | IAM Core v1.8.1 | 1.24+ | Runtime only |
| v0.3.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.8.1 | 1.24+ | Runtime + approved platform-integration Management |
| v0.4.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.8.1 | 1.24+ | Single-Module Runtime + Management + Gin/Redis Adapter |
| v0.5.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.8.1 | 1.24+ | Redis 6.2+ native Session operations |
| v0.6.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.8.1 + expected Action extension | 1.24+ | Canonical three-level expected Action drift validation |
| v0.7.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.8.1 OIDC security contraction | 1.24+ | PKCE、Client security 与 expected Action |
| v0.8.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core HTTP Catalog registration extension | 1.24+ | Action-aligned startup Catalog registration |
| v0.9.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.9.0 Application Handoff extension | 1.24+ | Request-scoped Application Handoff Runtime Client |
| v0.10.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.9.0 browser logout/session extension | 1.24+ | Browser global logout、front-channel receiver、绝对/空闲 Session 策略 |
| v1.x | `github.com/swan-swan-swan/iam-core-sdk-go` | IAM Core v1.9.0 stable Runtime/Management contract | 1.24+ | Stable single-Module Runtime、Management、Gin/Redis Adapter API |
| v2.0.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v2` | IAM Core unified authorization / Manifest v2 extension | 1.24+ | 严格公共命名、完整 RouteSpec、Route Name 派生 Resource、一个 Action 多路由 |
| v3.0.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core business authorization / Manifest v3 | 1.24+ | lower-kebab 业务权限、直接 Route Name Resource、四字段 RouteSpec、一个 Action 多 API |
| v3.1.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core Service Account、机器 Bearer Catalog 与 Manifest v3 | 1.24+ | 验证机器主体 `subject_type`/`azp`；Catalog 由调用方注入 `core.TokenSource`；BFF 保留已验证 MFA 上下文 |
| v3.2.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core 最小用户目录与通知资料解析 | 1.24+ | 批量校验明确用户 subject；按所选渠道解析邮箱、短信及应用范围飞书 `open_id`；不解析组织、角色或 Service Account |
| v3.3.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core HTTP Catalog 服务心跳接口 | 1.24+ | 成功完整注册后按宿主生命周期续约；hash 冲突时完整重注册；失败有界重试并暴露健康状态 |
| v3.4.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core HTTP Catalog 部署代次与 Manifest hash | 1.24+ | 宿主注入单调 `deployment_generation`；Sync 验证代次和双 hash；冲突停止续约且不自动重注册 |
| v3.5.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | IAM Core Registrar Secret Catalog 认证 | 1.24+ | 注入 Registrar 凭据源，注册和续约统一 HTTPS Basic；保持 Manifest v3/部署代次；旧 Tokens 显式兼容已弃用 |

`v0.3.x` 不与 `v0.2.x` 源码兼容，也没有 deprecated wrapper；消费项目必须按迁移指南更换
Module 和 import。Runtime 延续 PKCE S256、Client groups、真实 granted scopes、Manifest、
单次 PDP 与 fail-closed 语义。Management 兼容范围是当前冻结的 42 个 IAM Core v1.8.1
管理端点。

`v0.3.x` 的 Gin 和 Redis Adapter 是嵌套 Module，需要目录前缀标签。`v0.4.x` 及后续版本将全部公开 SDK
package 合并进根 Module，每个版本只使用一个根标签。integration 仍是仅用于仓库内
Docker conformance 的测试 Module，不发布也不创建标签。

RPC、users、organizations、global roles、Cloud Provider、audits、SPA/移动端 Token 存储、
其他框架 adapter 和 Application/OIDC Client/Policy 自动 Provision 不在兼容承诺内。v0.8.x 仅承诺
通过 `runtime/httpcatalog` 自动同步代码拥有的 HTTP Catalog。v0.9.x 新增的
`runtime/applicationhandoff` 只签发当前用户的一次性登录交接，不管理目标系统权限。同一 IAM Core
兼容版本可以增加不冲突的 JSON 元数据，但不能改变必需字段、类型、签名算法、revision/hash 或失败关闭语义。
Handoff 的 `decisionId` 原样使用 PDP 返回的 `dec_` 标识，`correlationId` 使用独立的 `op_cor_` 标识；
消费方不得改写决策审计 ID。

`v0.10.x` 在既有 BFF API 上增加浏览器全局退出和前端通道 receiver。默认 Session 策略为绝对七天、
空闲十二小时；活跃请求只滑动空闲截止时间且不得突破绝对截止时间。平台标识必须与 IAM 注册值一致，
并满足以小写字母开头、只含小写字母和数字、长度 3-64 的约束。

`v1.x` 将上述单 Module API 提升为稳定语义化版本契约，延续 v0.10.x 的浏览器退出与 Session
策略、公开 import 路径和失败关闭边界。

`v2.0.0` 为本次协调迁移指定版本；旧计划中的 `v0.10.0` 已被浏览器退出版本占用，不得复用。
当前集成使用独立的 [SDK v2.0.0 契约](docs/iam-core-v2.0.0-contract.md)；v1.8.1/v1.9.0 文档保持冻结，
仅记录历史语义与原版本 import 路径，不在历史文档中覆盖为 v2。
该版本收紧 HTTP 授权声明与注册协议：所有 RouteSpec 必须提供合法 Action、RouteTemplate、三段以上
Route Name 和一致派生坐标；Manifest 固定 `schema_version: "2"`。这对 v1.0.0 的不完整声明和
Manifest v1 调用方具有不兼容影响，必须在服务端 v2 支持就绪后协调迁移调用方、Catalog 与策略。
不再支持省略 Action、旧动词或从 Action 派生 Resource；这属于破坏性契约变更，因此遵循语义化版本
使用新的 major 版本 v2.0.0，v1.x 调用方必须按上述步骤迁移。Runtime 凭据处理、单次 PDP 与 Management 边界不变。

Go semantic import versioning 要求 v2 根 module 为 `github.com/swan-swan-swan/iam-core-sdk-go/v2`。
全部 production/test/example import 统一添加 `/v2`；消费方删除旧 module 依赖，不使用 replace 或双 module
回退。现有 integration 测试 module 通过 go.work 的 use 消费本地 v2，不声明尚未发布版本的远端 require；
它只能在该 workspace 中运行，仅用于测试，不是第二个可发布 SDK module。

`v3.0.0` 删除 Manifest v2 中调用方可写的 `resource_server` 与 `resource`。RouteSpec 只声明 Name、
Method、RouteTemplate 和 Action；SDK 与 IAM Core 分别从同一事实重算坐标。保留 server `iam` 继续接受
lower-snake 内部 domain，业务 server 仅接受 lower-kebab domain；业务 Canonical Resource 为
`http:<server>:<route-name>`。Manifest 固定 `schema_version: "3"`，一个 Action 可以对应多个 API，
但每条 API 的 Route Name 必须稳定且唯一。业务服务必须用一次声明同时驱动路由保护与 Catalog 注册，
不得在 YAML/values 维护 Action 到 HTTP API 的第二份映射。

Go semantic import versioning 要求 v3 根 module 为 `github.com/swan-swan-swan/iam-core-sdk-go/v3`。
消费方必须在 IAM Core 支持 Manifest v3 后协调升级；v2 与 v3 不提供永久双轨或兼容 replace。

`v3.1.0` 的 `httpcatalog.Config` 使用 `Tokens core.TokenSource`，移除了 `ClientID` 和 `ClientSecret`；
旧调用方需要在自己的服务中获取并缓存 `client_credentials` Access Token，再注入 `Tokens`。
Catalog 登记改用机器 Bearer，要求 IAM Core 已启用 Service Account 和按 service 隔离的目录登记。
这是 `v3.0.0` Catalog 调用点需要迁移的源码与运行时变化；不能只升级依赖而保留 Basic 凭据配置。
机器 Access Token 必须显式包含 `subject_type=service_account` 和稳定 `op_sa_` 主体 ID；
旧用户 Token 缺少 `subject_type` 时只在剩余有效期内按用户身份兼容。未知或矛盾的主体声明失败关闭。

`v3.2.0` 新增 `management/userdirectory` 与 `management/notificationcontacts`。前者只返回活动
IAM 用户的最小目录身份并批量校验明确 subject；后者只按请求的 `email|sms|feishu_app` 渠道返回
目的地。已停用或不存在的 subject 与活动用户缺少某一渠道被明确区分。飞书结果限定租户及应用范围
`open_id`，SDK 不按显示名称或手机号推断身份，不查询部门、角色、标签或用户组。两个 Client 继续
使用调用方注入的机器 `TokenSource`，不获取或缓存 Access Token，也不缓存联系人。

v3 的 `core.AuthContext` 以新增字段方式提供 `AuthTime` 与 `AuthenticationMethods`。字段访问和使用
字段名的 keyed struct literal 保持源码兼容；未写字段名的 unkeyed struct literal 会因字段数量变化而
无法编译，消费方必须改为带字段名初始化（推荐）或在原位置补齐新增字段。旧 IAM Core 不发送
`auth_time`/`amr` 时仍可验证，字段分别为零值和空切片；该状态仅表示认证方式未知，不能证明 MFA。
新字段不改变 Access Token、PDP、Management 或 Manifest 的既有失败关闭边界，BFF 只从已验证
ID Token 建立并在 Session/refresh 中保留认证上下文。

`v3.3.0` 为 `runtime/httpcatalog.Registry` 增加受宿主 `context` 控制的服务心跳。
消费方应在完整 `Sync` 成功后运行 `RunHeartbeat(ctx)`；默认每 24 小时续约，
每次从现有 `TokenSource` 获取机器令牌。IAM Core Server 需先提供对应心跳入口和目录版本确认，
旧服务端不支持心跳时 SDK 会报告失败。完整协议见
[SDK v3.3.0 HTTP Catalog 心跳契约](docs/iam-core-v3.3.0-contract.md)。

`v3.4.0` 要求宿主为每个 Application/Service 身份显式提供单调部署代次，
完整 Sync 和心跳使用同一 Manifest 摘要并校验服务端已接受版本。`v3.3.0` 的冲突自动重注册行为
不适用于新版服务端；混合副本中的旧代次实例应停止续约，回滚也必须获取新代次。完整协议见
[SDK v3.4.0 HTTP Catalog 部署代次契约](docs/iam-core-v3.4.0-contract.md)。

## v3.5.0 — Registrar Secret Catalog

Catalog Credentials 认证需要 IAM Core Server 的 Registrar Basic 协议修复版本；注册、更新和续约均使用绑定 Application/service 的 registrar Client Secret，不要求 Service Account。Manifest 固定 schema_version=3，部署代次语义延续 v3.4.0。

旧 Config.Tokens 仅与旧 Bearer Catalog 服务端显式配对，已弃用且下一主版本移除。Credentials 与 Tokens 互斥；不做自动协议降级。新服务端不承诺接受旧 Bearer Catalog 调用，需协调升级。业务 Runtime/BFF/PDP 的 TokenSource 契约保持不变。

## v3.6.0 — Service Account API Key

| SDK | Module | IAM Core contract | Go | 能力 |
| --- | --- | --- | --- | --- |
| v3.6.0 | `github.com/swan-swan-swan/iam-core-sdk-go/v3` | 服务账号 API Key resolve/PDP 协调升级 | 1.24+ | Runtime 在线身份解析和逐请求 PDP；Management APIKeySource 直接调用；保留人员交互和 Registrar 边界 |

新增接口为 opt-in，既有 Bearer 人员和 Registrar 调用保持源码兼容。对应新 IAM Server 退役机器 client_credentials，需要维护窗口协调升级；SDK 发布不代表旧服务已支持。完整协议见 [v3.6.0 契约](docs/iam-core-v3.6.0-contract.md)。

## v3.7.0：无限期 API Key

支持 IAM 的显式 never_expires=true / expires_at=null，未声明或矛盾的到期元数据不能成为无限期身份。有限期旧响应保持兼容；旧 SDK 拒绝无限期 Key，因此需升级所有目标消费仓再使用此类 Key。详见 docs/iam-core-v3.7.0-contract.md。

## v3.8.0 — Manifest v4 显式策略分类

新增 API 提供 `ClassifiedRouteSpec`、`ClassifiedRoute`、`ClassifiedManifest`、
`NewClassifiedRegistry`、`RegisterClassified` 与 `ExportClassifiedManifest`。
module 仍为 `/v3`，原 RouteSpec/Route/Manifest 字段数量、顺序、签名和 v3 报文/摘要保持兼容。
Registry 模式不可混用，不在旧 Server 上自动降级。需先部署支持分类及 Application 原子迁移的 IAM Server，
再按维护窗口升级业务调用方；SDK 发布不代表生产迁移或部署已完成。
协议、集合关系及共享 golden 摘要见 [分类契约](docs/iam-core-catalog-v4-policy-classification-contract.md)。

## v3.8.1 — BFF 并发续期

同一会话发生写入冲突时，SDK 会重新读取并校验会话。若其他请求已更新活跃时间，当前请求复用最新会话并独立鉴权。公开 API、Redis 存储结构和 IAM Core 协议不变，无需迁移已有会话。

## v3.9.0 — HTTP 目录业务域名称与管理端兼容性

可选扩展 `domain_display_names` 支持 v3 和 v4。省略字段时保持原报文和摘要。启用前先升级 IAM，旧服务端会拒绝未知字段。使用 Manifest 结构体字面量时请指定字段名。禁止自动回退。

### 管理端 HTTP 资源目录

`management/catalog.Client.Get` 兼容 IAM Core v1.8.1、v1.13.5 和带 `domain_names` 的目录响应。
`ResourceServer`、`Resource`、`Action`、`MethodMapping` 和 `Catalog` 新增响应字段。调用方手工构造这些结构体时请使用带字段名的字面量。
未知字段仍会触发 `KindProtocol`。注册及心跳协议不受本次修复影响。详见[目录读取契约](docs/iam-core-catalog-v4-policy-classification-contract.md#管理端读取目录)。
