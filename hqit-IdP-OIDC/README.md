# hqit-IdP-OIDC

统一身份服务，负责本地账号、密码哈希、浏览器身份会话、OIDC 和可选 SCIM 2.0 目录。应用通过标准 OIDC 接入；角色和业务数据范围由应用授权服务管理。

## 部署

使用 PostgreSQL。安装 `requirements.lock.txt` 中锁定的依赖；构建 `ui/` 登录页面和 `tools/identity-migrations/` Flyway 任务。运行迁移后启动 `PYTHONPATH=src python -m uvicorn di_identity.main:app`，或使用 `run.sh`。Dockerfile 使用已构建的 `ui/dist`，部署模板在 `deploy/`。

| 配置 | 含义 |
| --- | --- |
| IDP_DATABASE_URL | 私有 PostgreSQL 连接串 |
| IDP_ISSUER | 对外固定 HTTPS issuer，不随应用变化 |
| IDP_SIGNING_KEY_FILE | 挂载的 RSA 私钥，保持稳定并保护读取权限 |
| IDP_CLIENTS_FILE | 挂载的私有客户端 JSON；也可使用 IDP_CLIENTS_JSON |
| IDP_UI_DIR | 可选登录页构建目录，默认 ui/dist |
| IDP_SESSION_COOKIE / IDP_CSRF_COOKIE | 可选 Cookie 名称；升级保留原部署名称 |

本机开发可显式设置 `IDP_ALLOW_LOCAL_HTTP=true`。生产使用 HTTPS。Flyway 任务读取 `DB_URL`、`DB_USER`、`DB_PASSWORD`，仅连接本服务拥有的数据库。

客户端文件以 client_id 为键，值包含 `secret`、精确 `redirect_uris`、`post_logout_redirect_uris`。默认 `client_secret_basic`，授权码必须使用 S256。仅为既有公共客户端显式设置 `token_endpoint_auth_method=none`；它们不获得 OIDC Refresh Token。管理客户端可显式设置 `allow_account_management=true`；只读目录客户端使用 `allow_group_read=true`。这些权限用于 SCIM，不用于应用登录。

发现地址 `/.well-known/openid-configuration`；RS256 公钥 `/jwks`；标准 UserInfo `/userinfo`；SCIM `/scim/v2`。保密客户端访问令牌有效期 5 分钟，Refresh Token 受客户端认证及最长 8 小时浏览器会话约束。停用账号或结束身份会话后 UserInfo 和刷新均拒绝。应用独立保存自己的会话。

## 刷新令牌撤销

`POST /revoke` 遵循 [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)，发现文档公布 `revocation_endpoint` 和客户端认证方式。保密客户端使用已注册的 `client_secret_basic` 或 `client_secret_post`，以表单提交 `token`，可选 `token_type_hint=refresh_token`。本端点支持 OIDC Refresh Token；未知提示会被忽略。

成功、重复撤销和不属于该客户端的未知令牌均返回空体 HTTP 200。缺少 token 返回 400 `invalid_request`，客户端认证失败返回 401 `invalid_client`。撤销后 `/token` 刷新返回 400 `invalid_grant`；过期令牌、停用账号和已结束身份会话使用相同标准错误。

撤销删除目标 Refresh Token，并清除同账号、同客户端、同浏览器身份会话的访问令牌；其他客户端、其他浏览器及身份会话本身保持有效。现有保密客户端刷新策略不变。客户端自行执行应用会话的空闲与最长时限，退出或达到时限时撤销刷新令牌。

## 账号与升级

新部署从受保护 JSON 文件初始化：`PYTHONPATH=src python -m di_identity.manage bootstrap --file /private/accounts.json`。每项提供稳定 `id`、`username`、`password`。文件不进入源码仓库。

MAPS 原有 PostgreSQL 数据库、issuer、用户 id、签名密钥和 Cookie 名称保持不变；运行新增迁移即可。V1–V4 SQL 原样保留。

旧 Panelion 内存版必须显式迁移：先备份原配置，使用独立数据库；把原账号配置转换为同格式的受保护 JSON，`id` 必须等于原用户名（旧版本 sub）。运行 `import-legacy --file /private/accounts.json`。任何 id 或用户名冲突会回滚整个事务，不自动合并。迁移后密码仅以 scrypt 哈希保存。既有内存会话需要重新登录；客户端改用 RS256/JWKS 校验，issuer 保持原值。清除旧的明文账号配置和临时导入文件由部署方在验证后执行。

身份源码唯一维护于本模块。di-user-manager 不包含 IdP 实现，提供可选目录管理界面及独立的应用角色/授权管理。

## 验证

`python -m unittest discover -s tests` 检查密码、客户端认证、重定向和 PKCE 边界。真实数据库登录、跨应用退出、账号停用和角色撤销需在隔离联调环境执行；升级时保留账号、issuer、sub 和数据库备份。

刷新撤销定向集成测试：在专用测试部署设置 `IDP_TEST_ISSUER`、`IDP_TEST_DATABASE_URL` 和 `IDP_TEST_CLIENTS_FILE`（至少两个保密客户端），运行 `python -m unittest discover -s tests -p test_oidc_revocation_integration.py`。测试建立并清理独立账号与会话，不使用既有用户凭据。

### 指定机密客户端的 API 内省

见 [受众配置、升级与验证](API-INTROSPECTION.md)。先迁移到 V7，再启动新版服务。
