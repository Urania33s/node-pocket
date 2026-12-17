# Node Pocket
个人订阅聚合器。每小时获取公开源、按 US/CA/SG/JP 筛选、去重、每地区最多 15 个。上游检测不等于手机实测。仅使用有权使用及再分发的来源。公开仓库的订阅输出所有人可访问，禁止加入私有订阅或密钥。
本地测试：python -m unittest discover -s tests -v
本地采集：python update.py
部署：创建独立仓库，上传代码；Actions 手动运行 Update public subscription。成功后检查 public/status.json。GitHub raw 链接能否直连必须用手机电信与校园 Wi-Fi 实测。保留原有应急分组，不自动覆盖。自动更新建议 120 分钟。独立备用地址及手机实测尚未完成。免费节点不用于敏感账号或支付。
