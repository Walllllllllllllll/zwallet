# Bounty / Grant 提交包（zwallet 安全作品集）

这份文档把“零本金、靠技能赚真币”拆成可执行动作。你不需要先有钱，但需要**自己的账号、身份和每天 2–3 小时**。

## 1. 你手里已有的资产

- 可运行的 EVM 钱包（`zwallet`，v0.5.0，92 项测试）。
- 一份**自审报告**：[`docs/security/self-audit.md`](security/self-audit.md)，含 5 个已修复 finding（3 个 Medium）。
- 可复现证据：`scripts/verify.sh`、`scripts/local_chain_demo.sh`、eth-account 对拍脚本、Sepolia 真实交易。
- 源码快照哈希：[`docs/security/SHA256SUMS`](security/SHA256SUMS)。

作品集的核心不是“我写了一个钱包”，而是：**我能发现、复现、修复并验证安全问题**。

## 2. 平台清单（链接已核实可访问）

| 平台 | 类型 | 你需要做什么 | 最低提交物 |
|---|---|---|---|
| [Code4rena](https://code4rena.com) | 审计竞赛 | 注册、连收款钱包、参加 active contest | 1 个 Low/QA finding + 代码位置 + 修复建议 |
| [Sherlock](https://www.sherlock.xyz) | 审计竞赛 | 注册、读 scope、提交 finding | 同上，附 PoC |
| [Cantina](https://cantina.xyz) | 竞赛/审计 | 注册、参加 competition | 同上 |
| [Immunefi](https://immunefi.com) | Bug bounty | 注册、读项目 scope/severity、提交 | 本地复现 + 影响说明 + 修复建议 |
| [EF ESP](https://esp.ethereum.foundation) | Grant | 提交项目申请 | 一页方案 + 里程碑 + 预算 |
| [Ethereum 社区 grants](https://ethereum.org/en/community/grants/) | Grant 聚合 | 按列表挑一个申请 | 同上 |
| [Arbitrum Grants](https://arbitrum.foundation/grants) | 生态 grant | 提交申请 | 同上 |
| [Gitcoin](https://www.gitcoin.co) | Grants/任务 | 建 profile、申请/参与 | 项目页 + 仓库 |
| Optimism 生态 funding | Grant/Retro | 从 [app.optimism.io](https://app.optimism.io) 进入当前项目页 | 同上 |

> 平台规则、KYC、付款方式会变；以页面当下说明为准。任何“保证录取/保证赏金/先交钱”的都是骗局。

## 3. 最小提交步骤（按顺序）

### Step 0：把仓库放上 GitHub

```bash
cd /path/to/zwallet
git init -b main
git add .
# 用你自己的姓名/邮箱；不要提交 wallet.json、seed、socket（.gitignore 已覆盖）
git -c user.name="你的名字" -c user.email="你的邮箱" commit -m "zwallet + self-audit report"
```

在 GitHub 新建仓库（建议 public），然后：

```bash
git remote add origin git@github.com:<你的用户名>/zwallet-security.git
git push -u origin main
```

仓库首页放：一句话介绍、`docs/security/self-audit.md` 链接、测试命令、免责声明（自审、非第三方审计）。

### Step 1：Code4rena / Sherlock / Cantina（最容易拿到第一份“作品”）

1. 注册账号，补全 profile；按平台要求连接**收款钱包**（建议新地址，不要用测试钱包）。
2. 找一场 **active** 且 scope 包含 wallet/account/密钥管理的 contest。
3. 读 scope（哪些文件、哪些漏洞类型、已知问题）。
4. 选 1 个目标，写 1 个 **Low/QA** finding：代码位置、问题、影响、PoC、修复建议。
5. 在截止前提交。不要追求“高危”；先完成一次完整提交。

最低可接受提交：一个真实、可复现、描述清楚的 Low/Info finding。空提交没有价值。

### Step 2：Immunefi（更高赏金，门槛也更高）

1. 注册，浏览 programs，筛选 scope 含钱包/密钥/签名/交易构造的项目。
2. 读 severity 分类和禁止事项；只在本地 fork/测试网复现，**不要打生产合约**。
3. 按模板写报告：影响、攻击路径、PoC、修复建议、披露计划。
4. 通过 dashboard 提交；KYC 和收款按平台流程。

### Step 3：Grant（用同一份作品集申请“做事”的钱）

1. 选 1 个最匹配的 grant（钱包安全工具/教育/开源维护）。
2. 一页方案：问题、方案、交付物、里程碑、预算、证据（仓库 + 自审报告 + 测试）。
3. 提交后按里程碑交付；grant 通常按阶段付款，不是一次性打款。

## 4. Finding 报告模板

```markdown
### [Severity] 标题

- **Scope / 文件**：
- **函数 / 行号**：
- **摘要**：一句话说明问题。
- **影响**：攻击者能做什么？损失是什么？
- **触发条件 / 可能性**：
- **复现步骤 / PoC**：
  1. ...
  2. ...
- **根因**：
- **修复建议**：具体到代码/配置。
- **修复验证**：测试名或命令。
```

## 5. Grant 一页模板

```markdown
# 项目名

## 问题
一句话：谁遇到什么问题，为什么现在重要。

## 方案
你打算做什么；为什么是你（作品集/报告/测试证据）。

## 交付物
- [ ] 可运行代码/工具（仓库链接）
- [ ] 安全报告/文档
- [ ] 测试与复现脚本

## 里程碑（3–6 个月）
| 时间 | 交付物 | 验收标准 |
|---|---|---|
| 第 1 月 | ... | ... |
| 第 2 月 | ... | ... |

## 预算
金额 + 用途（开发/审计/基础设施/文档）。

## 证据
仓库、自审报告、真实交易、对拍结果。
```

## 6. 90 天节奏（每天 2–3 小时）

| 阶段 | 每天做什么 | 周末产出 |
|---|---|---|
| 第 1–2 周 | 1h 读 zwallet/Foundry；1h Ethernaut；30min 记笔记 | GitHub 仓库 + 自审报告上线 |
| 第 3–6 周 | 1h Damn Vulnerable DeFi；1h 读 Code4rena/Sherlock 高分报告；30min 写 finding | 提交 1 场竞赛的 QA/Low |
| 第 7–12 周 | 1h Immunefi 目标只读审计；1h 写 PoC；30min 申请/跟进 | 提交 1 个 bounty + 1 个 grant |

## 7. 预期与底线

- 前 1–3 个月大概率 **0 收入**；这是正常的。
- 第一笔真实收入通常来自小额竞赛、QA 报告、低危 bounty 或小单，几百到几千元。
- 不要用生活费/借钱去“投资”或“刷量”；几千块预算只用于 gas、工具、课程。
- 不要买“保过/保赏金/内部渠道”；不要碰未授权的目标；不要在真实合约上做 DoS/重放测试。
- 收款钱包、KYC、税务是你自己的责任；使用新钱包，不要用测试钱包收真钱。

## 8. 我在这个环境里能做/不能做

**能做**：继续审计代码、写 PoC/修复、完善报告、生成提交材料、模拟评审问题。

**不能做**：替你注册账号、完成 KYC、以你的身份提交、替你收款。这些必须由你本人完成。

下一步：先把仓库推上 GitHub，然后在 Code4rena/Sherlock 找一场 active contest，把 scope 发我；我按该 scope 做一轮定向审计并产出可提交的 finding。
