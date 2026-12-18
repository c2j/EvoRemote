# 无效产物说明

`invalid-api-*.json` 来自本轮主脚本的**首次成功运行**，其中 HTTP 持久性检查调用了
`lib.sh` 的 `oc_serve`，该函数会创建自己的隔离 HOME（`/tmp/evoremote-p0/gap1dst/home`），
因此查到的是另一个数据库，返回 `SessionNotFoundError`。

这是脚本缺陷，不是产品结论。主脚本已改为在导入写入的同一个目标 HOME 上起服务；
正确证据见 `../gap1b/`（无模型调用，CLI/HTTP/DB 三路验证）。
