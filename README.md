# Node Pocket
个人订阅聚合器。每小时获取公开源、按 US/CA/SG/JP/TW/KR 实际出口筛选，每地区最多 10 个，总计最多 60 个。GitHub Actions 实测不等于手机实测。仅使用有权使用及再分发的来源。公开仓库的订阅输出所有人可访问，禁止加入私有订阅或密钥。
本地测试：python -m unittest discover -s tests -v
本地采集：安装 sing-box 与 curl，设置 SING_BOX 为可执行文件路径后运行 python update.py
部署：创建独立仓库，上传代码；Actions 手动运行 Update public subscription。成功后检查 public/status.json。GitHub raw 链接能否直连必须用手机电信与校园 Wi-Fi 实测。保留原有应急分组，不自动覆盖。自动更新建议 120 分钟。独立备用地址及手机实测尚未完成。免费节点不用于敏感账号或支付。

## 备用订阅入口

- 主入口：https://raw.githubusercontent.com/Urania33s/node-pocket/main/public/subscription.txt
- CDN 备用：https://cdn.jsdelivr.net/gh/Urania33s/node-pocket@main/public/subscription.txt
- 备用入口复用同一公开文件，无额外部署或定时任务。CDN 分支共享缓存约 12 小时，客户端缓存可能更长，不保证逐小时同步；仅作备用。2026-12-17 电脑端不指定代理请求返回 HTTP 200，可解码 60 条记录；手机电信和校园 Wi-Fi 尚未实测。保留原有应急节点。仅使用获授权的公开订阅。

## 出口质量验证

每小时最多检测每标注地区 24 个候选，优先复测上次通过的节点，并轮换新候选；真实代理 HTTPS 连续三次请求（Cloudflare trace、country.is 对同一出口 IP 的显式数据库查询、Cloudflare trace），要求出口 IP 与国家一致，按实际出口国家重新分类，跨地区全局 IP 去重。对每个通过的节点进行 SOCKS5 UDP DNS 探测；优先发布 UDP DNS 通过、HTTPS 中位耗时与波动较低的节点。UDP DNS 成功不代表实时语音可用，失败也不证明节点完全不支持 UDP。耗时是 CI 到目标 HTTPS 的完整请求时间，并非手机 RTT。不支持的传输与验证失败的候选不发布；全失败保留上次订阅，status.json 明确标记。订阅地址保持不变。使用免费代理有安全与隐私风险；仅在有权使用的地区和服务中使用。

## 持久化配置去重

每次更新在发布前额外执行一次全分组配置级去重（忽略显示名称，保留连接参数差异）；每组顺序和原有验证流程不变。重复副本只发布一条；历史指纹不作为黑名单，避免唯一副本在之后更新时被误删。去重不依赖本地缓存，代码和最新的 SHA-256 指纹、去重计数随 GitHub 仓库持久化；`public/status.json` 仅记录计数，`state.json` 记录本次发布的指纹与计数。全部验证失败仍保留上次发布。仓库历史可恢复误删的代码与状态。该机制不管理手机其他第三方订阅，也不导入私人节点或手机备份。
