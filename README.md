# IAM Core Go SDK

本仓库提供面向 IAM Core 的 Go SDK。当前版本 `v3.8.1` 使用单一 Go Module，支持 HTTP Catalog 部署代次协议。
Module 路径为
`github.com/swan-swan-swan/iam-core-sdk-go/v3`，并在同一版本中明确划分两类能力：

- `runtime/*`：业务请求链路中的 OIDC/BFF、HTTP Resource Server、Gin 与 Redis adapter。
- `management/*`：受控管理服务、专用 CLI 或 CI/CD 使用的平台接入控制面 Client。

已发布的 `v1.0.0` 提供 Gin/Redis Adapter、Application Handoff、浏览器全局退出与绝对/空闲 Session 策略。
`v3.0.0` 继承这些能力并引入业务授权 v3 契约；全部 SDK import 必须在 module 名后增加 `/v3`，
不同时依赖旧根 module，也不通过 replace 维持旧路径。更早版本升级还可参考
[v0.3 → v0.4 迁移指南](docs/migration-v0.3-to-v0.4.md)并删除旧的 Adapter Module 依赖。
从旧仓库名迁移时，另请参考
[v0.2 → v0.3 迁移指南](docs/migration-v0.2-to-v0.3.md)。
RPC 暂不支持，也没有 RPC package、adapter 或兼容承诺。

最低 Go 版本为 1.24。协议边界见
[SDK v3.5.0 Registrar Secret 契约](docs/iam-core-v3.5.0-contract.md)、
[SDK v3.4.0 HTTP Catalog 部署代次契约](docs/iam-core-v3.4.0-contract.md)、
[SDK v3.3.0 HTTP Catalog 心跳契约](docs/iam-core-v3.3.0-contract.md)、
[SDK v3.2.0 通知资料契约](docs/iam-core-v3.2.0-contract.md)、
[SDK v3.1.0 机器身份契约](docs/iam-core-v3.1.0-contract.md)及
[SDK v3.0.0 统一授权契约](docs/iam-core-v3.0.0-contract.md)，版本矩阵见
[COMPATIBILITY.md](COMPATIBILITY.md)。

## 安装

根 Module 同时包含 Runtime、Management、Gin Adapter 与 Redis Adapter。安装当前版本：

```bash
go get github.com/swan-swan-swan/iam-core-sdk-go/v3@v3.8.1
```

根 Module 的依赖图包含 Gin 和 go-redis，但未 import 对应 Adapter 的程序不会编译或链接这些
package。Docker、Moby 和 Testcontainers 仍只属于仓库内既有 integration 测试 Module，不发布。
SDK 每个版本只创建一个根标签，例如 `v3.3.0`；`dev` 推送触发仓库发布流程合并到 `main` 并创建标签。

## 能力边界

| 使用方 | 使用能力 | 约束 |
| --- | --- | --- |
| 普通 Go 业务进程、Ops Gateway | `runtime/*` | 登录、Session、JWT、HTTP PDP；不做管理面写入 |
| 受控管理服务、专用 CLI、CI/CD | `management/*` | 调用方注入高权限 Token；显式执行单个管理操作 |
| Go 脚手架无鉴权模式 | 不初始化 SDK | `auth.mode=none` 时不初始化 Runtime SDK，也不建立本地账号体系或伪造 IAM 身份 |

management 不参与普通业务请求链路。`runtime/httpcatalog` 只允许业务应用启动时同步代码拥有的
HTTP Catalog；它不创建 Application、OIDC Client、Policy、角色绑定或用户授权。无鉴权模式是
调用方运行策略，不是 SDK 内的降级开关。

## Runtime

Runtime 的公开入口位于：

- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/core`
- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/bff`
- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/httpauthz`
- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/httpcatalog`
- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/applicationhandoff`
- `github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/testkit`

浏览器 BFF 示例位于 [`examples/runtime/bff`](examples/runtime/bff)，Bearer-only HTTP Resource
Server 示例位于 [`examples/runtime/nethttp`](examples/runtime/nethttp)。BFF 强制 PKCE S256，
默认 scope 为 `openid profile email groups`；不接受 `roles` 回退。Session 保存在服务端，
浏览器 Cookie 只承载不透明 ID。

### MFA 认证上下文

`core.AuthContext.AuthTime` 与 `AuthenticationMethods` 暴露已验证 ID Token 的 `auth_time` 和
`amr`。BFF callback 以 ID Token 为认证上下文权威；刷新没有新 ID Token 时保留原值，有新 ID Token
时只接受与当前 Session 完全一致的值。旧 IAM Core 未发送这两个 claim 时，`AuthTime` 为零值且
`AuthenticationMethods` 为空，这表示“MFA 未被证明”，不能视为已完成 MFA。

应用必须检查具体认证方式，且将恢复码与 OTP 分开处理：

```go
usedOTP := slices.Contains(auth.AuthenticationMethods, "otp")
usedRecoveryCode := slices.Contains(auth.AuthenticationMethods, "recovery_code")
```

SDK 会保留未知但合法的 `amr` 扩展值，不根据角色、scope 或当前时间推断 MFA，也不会把
`recovery_code` 等同于 `otp`。调用方不得记录原始 Token、验证码、恢复码或密钥。

HTTP Resource Server 使用显式 Route Manifest。每个已通过本地认证的受保护请求执行恰好
一次 PDP；deny、401、5xx、超时、网络错误和畸形 envelope 都失败关闭。授权结果不缓存，
也不会使用 groups 或本地规则降级。PDP 401 不刷新凭证、不重试 PDP。

统一授权契约计划随 SDK `v3.0.0` 发布。所有受保护路由必须提供完整声明和三级 `Action`
（例如 `opsgw:iam-core:access`）。SDK 发送 `expected_action`，并在允许结果中核对 IAM Core
返回的实际 `action`；缺失或不匹配会按协议错误失败关闭。旧的不完整 RouteSpec 和 Manifest v1
调用方必须在协调迁移窗口内升级，不能省略 Action 或路由模板。

`runtime/applicationhandoff` 使用调用方逐请求注入的 `core.TokenSource`，为当前用户创建 60 秒一次性
Application 登录交接。输入不包含 Subject、目标系统角色或资产权限；Client 不缓存 Token 或 Launch URL，
也不跟随重定向。`decisionId` 必须原样使用 PDP 返回的 `dec_` 审计标识，`correlationId` 使用独立的
`op_cor_` 标识。典型消费方收到 `CreateOutput` 后立即把浏览器 302 到 `LaunchURL`。

Gin adapter 是 `net/http` 授权服务的薄适配层：

```go
import ginadapter "github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/adapters/gin"
```

`runtime/httpcatalog` 收集代码拥有的完整 `RouteSpec`。调用方只声明 Name、Method、RouteTemplate
和 Action；Resource Server、PDP Resource 与 Canonical Resource 由 SDK 确定性派生。独立的
业务服务通过 `httpcatalog.RegistrarCredentialSource` 注入当前 `*-catalog-registrar`
Client ID/Secret；注册和续约统一使用 HTTPS Basic，不要求 Service Account、已有 Catalog 或业务策略。
Registrar 固定绑定 Application/service，启停独立于应用业务入口。凭据源由宿主管理轮换，Registry 不换取或缓存 Token。
`Config.Tokens` 已弃用，仅保留旧服务端的显式兼容入口，下一主版本移除；两种凭据不能同时配置，不自动回退。
需要配套支持 Registrar 协议的 IAM Core，新服务端不接受旧 Bearer Catalog 认证。
成功同步后，用同一宿主生命周期维持心跳。`RunHeartbeat` 默认每 24 小时续约一次，宿主取消
`context` 时退出；续约请求发送部署代次、当前完整 Manifest hash 和已发布 Catalog hash，
并重新向 `RegistrarCredentialSource` 读取当前凭据。`40901/catalog_generation_conflict` 立即停止续约，
不自动完整注册；本地路由清单变化也使 Registry 不健康，并须以新的部署代次创建 Registry 后完整 Sync。
其他续约失败最多重试 3 次（默认 1 分钟、2 分钟退避），仍失败则返回错误。
宿主必须先完成 Sync 才启动心跳；没有已同步版本时 `RunHeartbeat` 返回错误，不代为注册。
CI 或 Helm 应按每个 Application/Service 身份单调分配代次。回滚旧镜像仍使用新代次；
混合副本中低代次实例收到冲突后停止续约，不得覆盖新目录。零值是显式代次，仅适用于首次受控部署。

```go
registry, err := httpcatalog.NewRegistry(httpcatalog.Config{
    BaseURL: iamBaseURL, Application: "beacon", Service: "notify-server", Release: release,
    DeploymentGeneration: deploymentGeneration,
    Credentials: httpcatalog.RegistrarCredentialSourceFunc(func(ctx context.Context) (httpcatalog.RegistrarCredentials, error) {
        return httpcatalog.RegistrarCredentials{ClientID: registrarClientID, ClientSecret: registrarClientSecret}, nil
    }),
})
if err != nil { return err }
// 注册所有 RouteSpec 后，先完成完整目录同步。
if _, err := registry.Sync(ctx); err != nil { return err }
// 在应用生命周期管理的 goroutine 中运行；退出时取消 ctx 并处理错误。
heartbeatErrors := make(chan error, 1)
go func() { heartbeatErrors <- registry.RunHeartbeat(ctx) }()
```

## 完整路由声明与 Manifest v3

统一使用 `runtime/authzcontract` 校验公共名称，并通过 `httpauthz.NewRouteSpec` 创建一个声明值：

```go
spec, err := httpauthz.NewRouteSpec(
    http.MethodGet, "/api/v1/apps/:id/open", "portal.app.iam-core.open", "opsgw:iam-core:access",
)
if err != nil { return err }
manifest, err := httpauthz.CompileManifest([]httpauthz.RouteSpec{spec})
if err != nil { return err }
route, err := manifest.NewBinder().Bind(spec.Name)
if err != nil { return err }
// 应用的路由包装器消费同一个 spec，把 route 用于 PDP 保护，并登记完整目录。
if err := registry.Register(spec); err != nil { return err }
_ = route
```

应用的统一路由包装器从 `spec.Method` 和 `spec.RouteTemplate` 注册 HTTP 路由，使用编译后的
`route` 安装 PDP 保护，并将同一个 `spec` 交给 Registry；业务处理器不再分别维护保护与目录声明。
`CompileManifest` 与 Registry 都重新校验每个事实字段，不提供 Resource Server 或 Resource 覆盖入口。

- Action：严格三段 `<server>:<domain>:<verb>`，总长最多 64。`server` 是单个小写字母数字 token。
  保留命名空间 `iam` 的内部 domain 使用 lower-snake，例如 `iam:oidc_client:select`；其他业务
  domain 使用 lower-kebab，例如 `opsgw:iam-core:access`，并拒绝旧 `00/01` 转义名称。
- 动词仅允许 `access`、`discover`、`select`、`create`、`update`、`delete`、`execute`、`preview`、
  `publish`、`approve`、`bind`、`revoke`、`rotate`、`reveal`、`export`、`import`。
  读取统一使用 `select`，不接受 `list`、`get`、`read`、`view`。
- Route Name：至少三段、最多 64 字符，每段为 lower-kebab。业务 Canonical Resource 直接使用
  Route Name，例如 `portal.app.iam-core.open` 派生 `http:opsgw:portal.app.iam-core.open`；IAM 内部
  lower-snake 资源坐标仅用于兼容既有 IAM 权限。
- Route Template：以 `/` 开头的绝对框架路径，不含 scheme、host、query 或 fragment。
- 一个 Action 可以对应多个 API；每条 API 使用独立稳定 Route Name，Route Template 可以随实现演进。
- 一次 `RouteSpec` 声明同时用于框架路由保护和 Catalog 注册；禁止在 YAML 或 values 中维护第二份
  Action 到 HTTP API 映射。

Catalog 始终发送按 Name 排序的完整 Manifest：

```json
{
  "schema_version": "3",
  "application": "opsgw",
  "service": "ops-gateway",
  "release": "dev",
  "deployment_generation": 42,
  "routes": [{
    "name": "portal.app.iam-core.open",
    "method": "GET",
    "route_template": "/api/v1/apps/:id/open",
    "action": "opsgw:iam-core:access"
  }]
}
```

升级顺序为服务端支持 Manifest v3、消费方升级 SDK `v3.0.0` 并迁移全部声明、同步精确资源策略。
Manifest v2 的调用方可填写 Resource 坐标，不能直接沿用；v3 只接收声明事实并由双方重算坐标，
已有 Catalog 与策略必须协调迁移。此次不提供永久双轨模式，发布标签仍由发布流程创建。

Redis adapter 是可选的 BFF Session 存储，实现加密的 Backend，并使用 generation-bound、fenced、
server-time lease 保护 refresh 原子提交。应用必须提供自己的 go-redis
Client、FailoverClient 或 ClusterClient；服务端要求 Redis 6.2+。adapter 只使用 Redis 原生命令和
事务，不执行 Lua evaluation：

```go
import redisadapter "github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/adapters/redis"
```

## Management

Management 由共享 Transport 和八个互不依赖的领域 Client 组成：

- `management/applications`
- `management/oidcclients`
- `management/admission`
- `management/groupmappings`
- `management/catalog`
- `management/policies`
- `management/userdirectory`
- `management/notificationcontacts`

当前冻结 IAM Core v1.8.1 的 45 个管理端点。共享 Client 位于
`github.com/swan-swan-swan/iam-core-sdk-go/v3/management/client`，只接受调用方注入的
`TokenSource`：

```go
type TokenSource interface {
    AccessToken(context.Context) (string, error)
}
```

Management Client 不取得、刷新或持久化 Token，不接收用户名密码。每次调用只取一次 Token，
最多发送一次 HTTP 请求，不自动重试；调用方必须根据 revision、hash、幂等键和最新资源状态
显式决定是否再次提交。

`management/userdirectory` 只搜索活动 IAM 用户并批量校验明确 subject，不返回账号邮箱、手机号、
角色、部门或 Service Account。`management/notificationcontacts` 只按调用方请求的
`email|sms|feishu_app` 渠道解析明确 subject；活动用户缺少某一目的地时，该渠道返回
`available=false`，不会阻断同一用户的其他渠道。两个 Client 都要求调用方注入机器 Token，
不缓存联系人、不调用飞书通讯录，也不按显示名或手机号推断飞书身份。

可运行示例位于 [`examples/management`](examples/management)。它先读取 Application 列表，
只有 `IAMCORE_EXAMPLE_APPLY_ADMISSION_UPDATE=true` 时才执行带
`login_policy_revision` 的准入更新：

```bash
IAMCORE_MANAGEMENT_BASE_URL=https://iam.example.com \
IAMCORE_MANAGEMENT_ACCESS_TOKEN='injected-by-a-controlled-process' \
go run ./examples/management
```

显式更新需要同时提供完整目标与期望 revision；以下 ID 仅展示格式：

```bash
IAMCORE_MANAGEMENT_BASE_URL=https://iam.example.com \
IAMCORE_MANAGEMENT_ACCESS_TOKEN='injected-by-a-controlled-process' \
IAMCORE_EXAMPLE_APPLY_ADMISSION_UPDATE=true \
IAMCORE_APPLICATION_OPEN_ID=op_app_0123456789abcdefghj \
IAMCORE_ADMISSION_RULE_OPEN_ID=op_lpr_0123456789abcdefghj \
IAMCORE_ADMISSION_SUBJECT_TYPE=user \
IAMCORE_ADMISSION_SUBJECT_OPEN_ID=op_usr_0123456789abcdefghj \
IAMCORE_ADMISSION_EFFECT=allow \
IAMCORE_ADMISSION_LOGIN_POLICY_REVISION=7 \
go run ./examples/management
```

示例不读取用户名或密码，不打印 Token/Secret，也不在启动时自动配置 IAM。OIDC Client 凭据
创建响应中的 Secret 使用 `SensitiveString`；默认字符串、Go 格式化与 JSON 均只输出
`[REDACTED]`，必须显式调用 `Reveal()` 读取。

## 安全与错误边界

- Runtime 只接受 RS256 JWT/JWKS，并验证 `kid/iss/aud/sub/jti/iat/exp` 与可选 `nbf`。
- Authorization Code、Refresh Token、PDP 和所有 Management 请求都不做 SDK 级自动重试。
- Management Base URL 生产环境必须为 HTTPS；仅 loopback 测试允许 HTTP。Client 禁止重定向、
  清除 Cookie Jar，并施加有限总超时。
- Token、Authorization Header、Client Secret、OIDC Credential Secret、Cookie、Session/Flow
  ID、完整响应正文与完整 URL query 不进入错误或观测。
- Management Observer 每次调用最多收到一个终态事件；Observer panic 被隔离，不影响返回值，
  也不会触发第二次请求。
- 不支持 users、organizations、global roles、Cloud Provider、登录准入审计或授权决策 audits。

## 开发验证

```bash
go test ./... -count=1
go test -race ./... -count=1
go vet ./...
go build ./examples/...
```

Runtime、Management、Gin 和 Redis Adapter 都由根 Module 的普通测试、race 和 vet 覆盖。
integration 是不发布的测试 Module；其 Redis 6.2/7.4 conformance 依赖 Docker-enabled runner。
发布前必须完成上述根 Module 验证及真实 Docker integration，并保存验证结果。
发布 workflow 只将已验证的 `dev` 提交快进到 `main`，并创建和推送一个根标签，不代替发布前测试；
开发工作站不创建或推送发布标签。真实发布前 GitHub repository metadata 必须已是
`swan-swan-swan/iam-core-sdk-go`。

## 浏览器全局退出与 Session 策略

`bff.Client.GlobalLogoutHandler` 清理当前应用的本地 BFF Session，并以顶层 `303 See Other`
跳转到 discovery 提供的可信 IAM end-session endpoint。应用应通过同源 POST form 提交该端点，
不得使用 `fetch` 或 iframe 发起全局退出，以便浏览器继续执行 IAM 前端通道退出流程。

`bff.Client.FrontchannelLogoutHandler` 验证 IAM 签发的短时、受 audience 约束的退出 token，
幂等清理当前主机 Session，并仅向配置的 IAM Origin 回传交易结果。`PlatformID` 必须与 IAM 注册契约
一致：以小写字母开头、只含小写字母和数字、长度 3-64。

BFF Session 默认绝对有效期为七天、空闲有效期为十二小时。调用方可通过
`SessionAbsoluteTTL` 和 `SessionIdleTTL` 配置正数时长；空闲有效期不得超过绝对有效期，
活跃续期也不会突破绝对截止时间。

## v3.8.0：显式分类的 Manifest v4

新增 `NewClassifiedRouteSpec` 与 `NewClassifiedRegistry`，显式传输 FullAccess、ReadOnlyAccess、CardAccess。
PDP 消费同一声明的 `Spec`，Catalog 消费完整 wrapper；导出完整清单不发网络请求。
旧 `NewRegistry`、四字段公共类型及 v3 JSON/hash 保持兼容，v4 失败不自动回退。Go module 保持 `/v3`。
详见 [v4 分类协议与迁移边界](docs/iam-core-catalog-v4-policy-classification-contract.md)及
[离线导出示例](examples/runtime/catalog/main.go)，示例仅输出非敏感 Manifest，不执行注册或迁移。

### 业务域名称

在已登记 `ledger9:audit-trail:select` 等路由后、调用 Sync 前声明名称。两种 Registry 使用相同的方法。

```go
if err := registry.RegisterDomainDisplayName("ledger9:audit-trail", "审计日志"); err != nil {
    return err
}
```

先确认服务端支持该字段。首次启用、更名或撤回声明均需递增 deployment_generation。详见[清单契约](docs/iam-core-catalog-v4-policy-classification-contract.md)。
