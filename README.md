# xbox-cdn

主路由（x86_64 OpenWrt / iStoreOS）一体化的 Xbox 下载加速工具，零外部依赖，单静态二进制运行。

## 功能
- **透明 DNS 劫持**（`:15353`）：仅匹配配置中的 Xbox IP，将微软下载域名指向本地 302 跳转、将 `assets2.xboxlive.cn` 指向当前主节点 IP；其余域名原样转发到 `127.0.0.1:53`（兼容 OpenClash / dnsmasq）。
- **透明 HTTP 302 跳转**（`:18080`）：将海外/旧下载域名 302 重定向到 `assets2.xboxlive.cn`，同时自动记录真实游戏包路径供测速复用。
- **多节点 DNAT 轮询**（`table ip xbox_cdn`，`dstnat - 10`）：按 `numgen inc mod N` 把 Xbox 下载连接均匀分发到多个高速国内 CDN 节点。
- **多 DNS 选点测速**（`xbox-cdn probe`）：并发查询多组国内公共 DNS，从 `pppoe-wan` 对候选节点做深偏移 Range 实测，自动更新 `/etc/xbox-cdn.json` 并热重载运行中的服务。

## 编译（Mac）
```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o build/xbox-cdn-linux-amd64 .
```

## 主路由常用命令（部署后）
- 启动：`/etc/init.d/xbox-cdn start`
- 停止：`/etc/init.d/xbox-cdn stop`
- 查看状态与实时速率：`xbox-cdn status`
- 手动重测并切换最优节点：`xbox-cdn probe`（加 `-kick` 可同时重置当前旧连接立即生效）
