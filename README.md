# Node Pocket
个人订阅聚合器。每小时获取公开源、按 US/CA/SG/JP 筛选、去重、每地区最多 15 个。上游检测不等于手机实测。仅使用有权使用及再分发的来源。公开仓库的订阅输出所有人可访问，禁止加入私有订阅或密钥。
本地测试：python -m unittest discover -s tests -v
本地采集：python update.py
部署：创建独立仓库，上传代码；Actions 手动运行 Update public subscription。成功后检查 public/status.json。GitHub raw 链接能否直连必须用手机电信与校园 Wi-Fi 实测。保留原有应急分组，不自动覆盖。自动更新建议 120 分钟。独立备用地址及手机实测尚未完成。免费节点不用于敏感账号或支付。

## 备用订阅入口

- 主入口：https://raw.githubusercontent.com/Urania33s/node-pocket/main/public/subscription.txt
- CDN 备用：https://cdn.jsdelivr.net/gh/Urania33s/node-pocket@main/public/subscription.txt
- 备用入口复用同一公开文件，无额外部署或定时任务。CDN 分支共享缓存约 12 小时，客户端缓存可能更长，不保证逐小时同步；仅作备用。2026-12-17 电脑端不指定代理请求返回 HTTP 200，可解码 60 条记录；手机电信和校园 Wi-Fi 尚未实测。保留原有应急节点。仅使用获授权的公开订阅。
