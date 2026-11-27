# PPT 技能更新与清理记录

## 更新结果

- 上游：https://github.com/ningzimu/codex-ppt-skill
- 目标提交：`781c3cc1a29fe91bda3392b684d104a13342dace`（本次通过 Git 核对 main）
- 原技能主页即上述仓库；本次使用预装 skill-installer 下载固定提交，比较后更新本机现有安装。
- 更新 4 份现有 codex-ppt 安装；文件内容哈希与上游下载版本一致。
- 新版主要差异：后端能力与模型真实性说明、CLI/API 模型配置和运行脚本；图片式 PPT 的生产流程保持一致。

## 清理结果

删除的其他 PPT 类技能：

- `artifact-template-western-institute`
- `image-to-editable-ppt`
- `ppt-master`
- `ppt-page`
- `pptx`
- `qoderwork-ppt`

- 合计移除 26 个本机目录或别名，覆盖共享技能目录及已发现的 Agent 安装副本。
- 清理技能库中对应的 4 个条目，并追加过滤后的分发快照。
- 通过本机 Codex 官方 CLI 卸载 `presentations@openai-primary-runtime`；已核对配置停用、缓存目录移除。
- 删除前备份：`/Users/renhaihua/.codex/skill-backups/aegis-ppt-refresh-20261126/skills-before.tar.gz`。
- 逐项复核删除路径不再存在，codex-ppt 的 Codex 符号链接保持有效。

## 重新生成

- 输出目录：`../aegis-overview-v2/`。
- 沿用已确认的两页内容、A 清爽专业风、内置图片工具和免除后续确认要求。
- 重新调用图片工具生成全部页面，未复用旧版页面图片。
- 模型名称和分辨率选择参数未由内置工具公开，不宣称实际使用某个特定 GPT Image 模型。

## 工具限制与替代

自动审批拒绝下载并执行 npm 技能管理工具，理由为未审查代码带来的凭据及文件系统暴露风险。该命令没有执行。随后采用已备份的本地定点文件操作完成技能更新与清理，没有执行下载的 npm 包。
