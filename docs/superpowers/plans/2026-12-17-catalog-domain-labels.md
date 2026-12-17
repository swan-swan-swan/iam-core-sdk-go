# IAM 业务域中文名与 403 修复实施计划

目标为在保持授权结果的前提下提供服务端可信、可追溯的业务域命名，并验证 403 候选提示。对应同名规格。各仓只勾选自身完成的任务。

```yaml
kind: standalone-goal
goal_id: GOAL-20261217-001
target_repos:
  - client-sdk
  - server
  - web
repository_dependencies:
  client-sdk: []
  server:
    - client-sdk
  web:
    - server
verification:
  client-sdk:
    - go test ./... -count=1
    - go test -race ./runtime/httpcatalog -count=1
    - go vet ./...
    - go build ./examples/...
  server:
    - go test ./... -count=1
    - go vet ./...
  web:
    - pnpm vitest run
    - pnpm typecheck
    - pnpm lint
```

- [x] **client-sdk** 在 `runtime/httpcatalog` 先测试两种 Registry 生成的真实 JSON 和摘要，覆盖未配置兼容、顺序、无效名称和越界域。提供可选业务域名称声明，复用 `authzcontract.ParseAction`，两种清单导出、同步和心跳一致。更新 README、兼容矩阵及契约。用确定性样本与服务端对照。
- [ ] **server** 先在 `internal/services/http_catalog_dynamic_naming_test.go` 及相邻测试中覆盖首登、换名、旧代次、重放、跨服务冲突回滚、手工覆盖与撤销、审计失败回滚及 IAM 保留限制。实现 `http_catalog_registration_service.go` 中可选元数据的摘要和校验。SDK 贡献与人工覆盖分开持久化，随目录更新和有效服务范围合并。接入 v3/v4 策略名称生成、迁移与回收，比较标识、文档、绑定及判定。仅准备增量与初始化 SQL，在隔离测试库验证。沿用目录 API 分层和认证，在 HTTP 目录响应返回名称来源及默认值，以受控写接口设置或清除已有域覆盖，写入审计。同步接口契约及部署顺序。不得执行生产 SQL 或修改其他开发中的服务账号文件。
- [ ] **web** 先在资源目录组件测试中验证展示、来源、只读、保存、验证错误、清除与刷新。使用 `src/services/system/applications.ts`、`src/features/system/applications/HTTPResourceCatalog.tsx` 和既有权限检查接入，使用原有主题与组件。纳入已在本地复现并修复的 403 补丁，复核 `src/app.tsx`、`src/types/auth.ts`、`src/pages/Exception/403.tsx` 的默认入口、其他页面、回调、刷新及真实接口拒绝。使用内置浏览器和本地模拟服务验收。隔离现有 Nginx 变更。

每仓先复现再实现，完成定向和上方检查后只提交对应文件。验收时对照规格中的财务中心示例、冲突与鉴权边界。上线顺序为审批后的数据库变更、服务端、后台和业务服务启用新声明。本次不执行发布、部署或生产变更。
