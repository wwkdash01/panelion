# OIDC 访问令牌的 API 内省

普通登录仅授予 openid、profile。需要让指定服务端应用调用固定 API 时，在
IDP_CLIENTS_FILE 对应机密客户端条目中增加以下字段。IDP_CLIENTS_JSON 同格式。

```json
{"api_audience":"https://api.example.test","api_scopes":["api.read","api.write"]}
```

沿用原 secret、redirect_uris 和 client_secret_basic 或 client_secret_post。
只有可信服务端应用可启用，此流程没有额外的用户资源同意页。授权请求必须有 openid，
例如 `openid profile api.read`。越界范围、指定 resource 或 audience 会被拒绝。
仅登录范围不会得到 API 权限。刷新时省略 scope 或传原有范围，不支持改变范围。
ID Token 的 aud 仍是登录客户端。原有 /userinfo 继续可用。

单独挂载 IDP_INTROSPECTORS_FILE，或使用 IDP_INTROSPECTORS_JSON。文件优先。
下例 secret 必须替换成独立生成的高熵 URL 安全随机串。不要复用登录、目录或资源 OAuth 凭据。

```json
{"api-reader":{"api_audience":"https://api.example.test","secret":"REPLACE_WITH_RANDOM_SECRET"}}
```

通过 HTTPS 使用 client_secret_basic，请求 POST /introspect，表单字段 token 为不透明
访问令牌。每个内省客户端仅能查询一个受众。成功响应示意如下。

```json
{"active":true,"iss":"https://id.example.test","sub":"example","sid":"example-session","client_id":"console","aud":"https://api.example.test","scope":"openid profile api.read","exp":2000000000}
```

资源端仍须核对发行方、受众、允许的 client_id、到期时间、主体及动作所需范围。
认证失败返回 401，缺失或重复 token 返回 400。无效、过期、已撤销、会话失效、
账号停用或受众不匹配时仅返回 `{"active":false}`。数据库故障返回 5xx，调用方应暂停授权。
不要记录请求正文、凭据或令牌。授权码和刷新令牌保存原受众，换票、刷新及内省均复核当前策略。
永久撤权请走原有撤销或登出流程。配置暂时收紧后又恢复时，仍在有效期内的票据可能重新可用。
/revoke 仍使用刷新令牌，影响同一客户端、账号和会话。资源 OAuth 继续使用 /oauth/introspect。

## 升级与回退

备份数据库及原配置，停止旧实例，挂载 migrations 至 Flyway 的 /flyway/sql，
通过安全配置提供 FLYWAY_URL、FLYWAY_USER、FLYWAY_PASSWORD。对使用 Flyway 管理的 V6 库或空库
执行 migrate 与 validate，检查版本为 7。旧记录受众为空，登录后需重新授权以获取 API 范围。
启动新镜像后检查 /health/ready 和 discovery。回退时停止新版、移除新增配置并恢复旧镜像。
V7 仅扩展字段及长度，可保留。若需完全恢复 V6，使用升级前一致性快照，并核对升级后写入。

## 隔离验证记录

代码 3457543，测试 5fbb206。使用临时内部 Docker 网络、一次性 PostgreSQL 16.16 数据目录、
测试 RSA 私钥和随机凭据，无宿主端口。原版缺少 /introspect，原版 /oauth/introspect 对
登录令牌返回 inactive。该场景由新测试中的跨入口断言保留。

- 在独立构建目录复制 Dockerfile、requirements.lock.txt、src 和 ui。宿主中文路径导致
  Sass 解析失败，改在 Node 24 容器挂载 /ui 执行 `npm install --no-audit --no-fund && npm run build`。
  原有 vendor 分块大于 500 kB 警告保留。执行
  `docker buildx build --platform linux/amd64 --provenance=false --load --build-arg PYTHON_RUNTIME_IMAGE=python:3.12-slim -t panelion-idp:3457543 .`。
  显式提供基础镜像，Dockerfile 的 ARG 无默认值警告保留。登录上下文和三个静态资源 GET 成功。
- 空库顺序执行 V1 至 V7。另用 Flyway OSS 11.20.3 运行 `-target=6 migrate`，
  插入合成旧账号、会话、访问及刷新记录，再 migrate、validate，7 个迁移校验通过，
  一组旧记录保留且受众均为 NULL。
- 登录客户端文件前两项均为 Basic 机密客户端，第一项采用上例 API 配置，均无目录管理权。
  内省文件登记同受众和不同受众各一个。默认 Cookie 名，服务监听容器回环地址，
  本地 HTTP 使用 IDP_ALLOW_LOCAL_HTTP=true。设置 IDP_TEST_ISSUER、IDP_TEST_DATABASE_URL、
  IDP_TEST_CLIENTS_FILE、IDP_TEST_INTROSPECTORS_FILE 与隔离服务一致。
  在镜像中挂载 tests 并执行 `python -m unittest discover -s /tests`，
  arm64 与 amd64 均 18 项通过，无跳过。覆盖原 16 项及授权范围、PKCE 换票、刷新、
  ID Token 拒绝、跨入口拒绝、过期、登出、撤销、SCIM 凭据隔离。停止数据库后内省返回 500。
- 仓库根目录使用 Ruff 0.14.6 执行 `ruff check scripts examples hqit-kanban-cli hqit-IdP-OIDC`、
  `ruff format --check scripts examples hqit-IdP-OIDC/src hqit-IdP-OIDC/tests`，
  以及 `python scripts/check_metadata.py` 均通过。未执行其他产品的构建及浏览器套件。

## 原生表单回归

浏览器在 submit 事件之后构造表单数据。提交按钮提前进入 loading 状态时可能被禁用，导致
decision 缺失，服务器按拒绝处理。9bc5ea7 将忙碌状态移至 formdata 事件，服务端仍仅允许显式 allow。
统一退出 POST 使用 Origin、CSRF 和会话校验，无需 decision，取消为普通链接。

独立本地测试使用一次性 PostgreSQL 16、V1–V7、amd64 镜像和默认会话 Cookie。仅绑定
127.0.0.1，IDP_ALLOW_LOCAL_HTTP=true，IDP_TEST_ISSUER 与 IDP_ISSUER 均为实际本地地址。
登记 console 的 post_logout_redirect_uris 包含发行方地址加 /health/ready，创建测试账号
click，随机密码通过 IDP_TEST_BROWSER_PASSWORD 提供。配置 IDP_OAUTH_RESOURCES_JSON 如下。

```json
{"https://resource.test/mcp":{"name":"Test API","scopes":{"test.read":{"en":"Read","zh":"读取"}}}}
```

测试机安装仓库指定的 Playwright 1.58.0，设置 IDP_TEST_CHROMIUM_CHANNEL=chrome，
执行 `python -m unittest discover -s tests -p test_consent_browser.py`。测试动态注册一个临时客户端，
只应在可丢弃的数据库运行。Google Chrome 原生点击实测允许返回 code、取消返回 access_denied，
无提交按钮也拒绝，三次 state 一致回传。退出页返回应用保留会话，确认退出移除 Cookie。
