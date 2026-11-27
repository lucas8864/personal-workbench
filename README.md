# Personal Workbench 个人工作台

一个零依赖的个人/小团队任务工作台：只用 Node.js 内置模块 + SQLite，一个 Docker 容器即可运行，数据存在本地一个文件里。

任务 → 事项两级结构，分组（状态轴）+ 分类（业务轴）两个维度管理，周汇总、到期提醒、备份恢复、三级角色、审计日志齐全。适合个人自托管，也适合小团队内部使用。

## 功能

![看板](docs/screenshots/1.png)

![设置](docs/screenshots/2.png)

- **任务与事项**：任务下挂多条事项，事项可单独设截止日期，勾选自动记录完成日期，逾期标红
- **分组 + 分类**：分组管状态（进行中/已完成/停滞中，可自定义），分类管业务（可自定义）
- **周汇总**：已逾期 / 本周到期 / 下周到期 + 本周已完成清单，按事项级时间汇总
- **任务颜色**：每个任务一个颜色，卡片与图表同色
- **三级角色**：超级管理员（全部）、管理（自己+普通用户）、普通用户（仅自己），任务带负责人
- **到期提醒**：企业微信/钉钉机器人 Webhook，每天推送逾期/今日到期
- **数据**：自动备份（保留 7 份）、一键恢复、CSV/JSON 导出导入
- **安全**：登录验证码、防爆破锁定、密码哈希、会话过期、审计日志
- **API Token**：外部系统可用 `Authorization: Bearer <token>` 调用接口
- **深/浅色主题**、移动端适配

## 快速开始

需要 Docker + Docker Compose。

```bash
git clone https://github.com/lucas8864/personal-workbench.git
cd personal-workbench
bash install.sh        # 首次运行会提示设置管理员初始密码（至少 8 位）
```

打开 `http://服务器IP:3000`，用账号 **admin** + 安装时设置的密码登录。首次启动会写入一组演示数据，方便看效果，可直接删改。

详细说明见 [部署与使用手册](docs/部署与使用手册.md)。

## 配置

`.env` 文件（install.sh 自动生成）：

| 变量 | 必填 | 说明 |
|---|---|---|
| `ADMIN_PASSWORD` | 是 | 管理员初始密码，首次启动生效，之后在页面里改 |
| `TRUST_PROXY` | 否 | 部署在反向代理之后设为 1，直连保持 0 |
| `LOGIN_CAPTCHA` | 否 | 设为 0 关闭登录验证码 |

## 升级

只换代码文件（`server.js`、`public/index.html`），不要动 `data/` 和 `.env`，然后 `docker compose up -d --build`。数据库自动迁移。

## 自测

```bash
node selftest.js   # 起临时实例跑 33 项接口检查，不动正式数据
```

## 技术说明

- 后端：单文件 `server.js`，Node 内置 `http` + `node:sqlite`，零 npm 依赖
- 前端：单文件 `public/index.html`，原生 JS，无构建步骤，改完自动热更新
- 数据：SQLite 单文件 `data/workbench.db`，备份就是拷这个文件

## License

MIT
