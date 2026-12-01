# adguard-rules

AdGuard Home 规则自动合并项目：定时拉取 18 个开源规则源，清洗、规范化、去重、解决黑白名单冲突后生成可直接订阅的 DNS 过滤规则。

## 订阅地址（重要：已迁移到 dist 分支）

| 内容 | 地址 |
| --- | --- |
| 主规则（黑名单 + 白名单 + 自定义） | `https://raw.githubusercontent.com/xiaoxiaobuda/adguard-rules/dist/rules.txt` |
| 独立白名单 | `https://raw.githubusercontent.com/xiaoxiaobuda/adguard-rules/dist/whitelist.txt` |
| 构建统计 | `https://raw.githubusercontent.com/xiaoxiaobuda/adguard-rules/dist/rules_stats.json` |

> ⚠️ 如果你之前订阅的是 `/main/rules.txt`，**必须改成上面的 `/dist/` 地址**。main 分支已不再存放生成产物，旧地址会失效。

在 AdGuard Home 的 **DNS 拦截清单 → 添加黑名单订阅** 中填入主规则地址即可。白名单文件可用于单独导入到「允许清单」。

## 防膨胀设计（三层防线）

规则库长期运行最大的风险不是"规则太多"，而是**每次构建都把 10MB 级的大文件提交进 git 历史**——一年 365 次提交会让仓库膨胀到 GB 级，最终克隆、Actions、网页全部变慢甚至崩溃。为此设计了三层防线：

| 层级 | 机制 | 解决的问题 |
| --- | --- | --- |
| 第一层：产物隔离 | 生成产物只推到 `dist` 孤儿分支，每次构建都是**无父提交的单提交**并 force push；main 分支只有脚本/配置（几十 KB） | git 历史体积恒定，永不随每日更新膨胀 |
| 第二层：规则瘦身 | 去重 + 白名单优先冲突处理 + 父域名精简（`||父域^` 已覆盖子域时删除冗余子域）+ 非 DNS 规则清洗 | 单份规则文件尽可能小，当前约 52 万条 / 11.5MB |
| 第三层：硬性闸门 | 规则数上限 80 万、文件体积上限 48MB、相对上次骤降 <60% 或暴涨 >150% 均中止构建并保留旧文件；单源有效规则占比 <1% 时告警 | 上游异常 / 注入攻击 / 格式突变不会污染订阅 |

补充说明：
- **历史清理**：切换到本方案后，main 分支历史里过去的大文件（旧的 `rules.txt`）仍占空间。这是一次性遗留问题，可用 `git filter-repo` 清理（见下方"历史清理"）；清理后仓库体积会大幅下降。
- 采用孤儿分支 force push 后，`dist` 的历史永远只有 1 个提交，旧的 blob 失去引用后由 GitHub 垃圾回收，体积不再累积。

## 本次优化内容

原方案完全依赖 shell 流水线（`wget` + `cat` + `sort -u` + `grep`），存在规则源 URL 拼写错误、单点失败静默降级、把浏览器元素规则混入 DNS 规则、无冲突处理、无父域名精简、无提交保护等问题。新方案改为 Python 脚本驱动，主要改进：

| 优化点 | 说明 |
| --- | --- |
| 规则源配置化 | 18 个来源集中到 `sources.json`，支持 `enabled` 开关与备用 URL 自动切换 |
| 并发 + 重试 | 多线程下载，单源超时/失败自动重试并尝试备用镜像，单个源失败不影响整体 |
| 修复失效源 | 修正原 `hhttps://...` 拼写错误，恢复 10007 规则源；oisd 用真实规则地址 `big.oisd.nl`（`oisd.nl` 是主页）；StevenBlack hosts 用 jsDelivr 备用镜像 |
| DNS 语义清洗 | 丢弃元素隐藏、正则、URL 路径、scriptlet 等非 DNS 规则；只保留可解析域名 |
| 格式统一 | hosts、`||域名^`、纯域名统一规范化为 `||域名^`；小写、去尾点、IDNA 转码 |
| hosts 智能归类 | `0.0.0.0` / `127.0.0.0/8` 归黑名单，公网 IP 映射归白名单，私网地址丢弃 |
| 冲突处理 | 同一域名同时被拦截和放行时，白名单优先，并清理被白名单覆盖的黑名单子域 |
| 保留自定义规则 | `zizhua.txt`（标记"勿删"）中的自定义规则原样保留，含通配符与 `$important`，不受父域名精简影响 |
| 父域名精简 | 父域名已存在时删除冗余子域名，`*.` 通配符语义保持不变 |
| 三重数量闸门 | 骤降 / 暴涨 / 超限均中止构建并保留旧文件，避免上游故障或注入污染订阅 |
| 低产出源告警 | 单源有效规则占比 <1% 时在日志与统计中标记，早期发现源格式变化 |
| 产物校验 | CI 发布前校验规则非空、无重复、格式合法、源可用 |
| 原子写入 | 临时文件 + 原子替换，避免生成半截文件 |
| 可观测性 | `rules_stats.json` 记录每个源的成败、行数、有效产出率与处理耗时 |

参考了 [IMAiCool/AdGuardHome-rules](https://github.com/IMAiCool/AdGuardHome-rules) 的域名清洗与父子域精简思路，以及 [guandasheng/AdGuardHome-Rule-Merger](https://github.com/guandasheng/AdGuardHome-Rule-Merger) 的冲突优先级与多线程下载思路。

## 处理流程

```text
sources.json → 并发下载（重试/备用源）→ cache/
      ↓
去注释 / 去空行 / 去浏览器专属规则
      ↓
解析 hosts、||域名^、纯域名 → 域名规范化（小写/IDNA/合法性校验）
      ↓
去重 → 黑白名单冲突处理（白名单优先）→ 父域名精简
      ↓
合并 zizhua.txt 自定义规则（原样保留）
      ↓
三重闸门校验（骤降/暴涨/超限）→ 输出体积校验
      ↓
原子写入 rules.txt / whitelist.txt / rules_stats.json
      ↓
CI 校验 → force push 到 dist 孤儿分支（单提交）
```

## 文件说明

| 文件 | 用途 |
| --- | --- |
| `merge_rules.py` | 唯一的合并脚本，仅使用 Python 标准库，Python 3.10+ 可运行 |
| `sources.json` | 规则源配置：`name`、`url`、可选 `fallbacks`、`enabled` |
| `local-rules.txt` | 本地补充规则，优先级与上游规则相同 |
| `zizhua.txt` | 原有自定义规则，脚本原样合并，请勿删除 |
| `rules.txt` | 主产物：AdGuard Home DNS 过滤规则（位于 dist 分支） |
| `whitelist.txt` | 独立白名单产物（位于 dist 分支） |
| `rules_stats.json` | 构建统计（位于 dist 分支） |
| `.github/workflows/merge.yml` | 每天 02:00（北京时间）自动构建，支持手动触发 |
| `cache/` | 下载缓存（已加入 `.gitignore`，不提交） |

## 本地运行

```bash
# 下载全部规则源并重建
python merge_rules.py

# 只使用 cache/ 中的缓存重建（离线 / 调试）
python merge_rules.py --no-download

# 跳过数量保护强制重建（确认上游正常后使用）
python merge_rules.py --force

# 调整并发、超时与重试
python merge_rules.py --workers 8 --timeout 30 --retries 3
```

## 规则语法说明

- 黑名单输出为 `||域名^`，AdGuard Home 会匹配该域名及其子域名。
- 白名单输出为 `@@||域名^$important`，`$important` 确保冲突时优先放行。
- 由于 `||` 具有子域匹配语义，父域名存在时子域名规则会被精简；`*.域名` 通配符规则单独保留。
- 父域名精简后的规则数量与原方案不同，属于语义等价的体积优化，不影响拦截效果。

## 历史清理（一次性）

切换到产物隔离方案后，main 分支历史中遗留的旧 `rules.txt` 仍占用空间。若想彻底清理，在本地克隆执行：

```bash
# 1. 安装 git-filter-repo（Python 工具）
pip install git-filter-repo

# 2. 备份后从历史中彻底移除大文件
git clone --mirror https://github.com/xiaoxiaobuda/adguard-rules.git backup.git
git filter-repo --path rules.txt --path whitelist.txt --invert-paths

# 3. 强制推送清理后的历史（会重写所有提交，需谨慎）
git push --force --all origin
```

> 注意：这会重写 main 分支历史，所有协作者需要重新克隆。若仓库体感无明显卡顿，也可以不做这一步——产物隔离后历史已不再增长。

## 规则来源与致谢

规则来自 `sources.json` 中列出的 18 个开源项目，版权归原作者及贡献者所有。本项目仅做下载、合并、清洗与格式转换。若上游引用侵犯合法权益，请通过 Issue 反馈并附权利证明，核实后将及时调整。
