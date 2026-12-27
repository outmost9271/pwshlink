# 构建与验证

构建主机为 Linux x86-64，使用 Go 1.26+、Bash、curl 和 GNU coreutils。客户端运行时需要兼容微软 PowerShell Linux x64 包的系统库（包括 glibc、ICU 和 OpenSSL）。交互终端集成测试还需要 util-linux 的 `script`。初次获取依赖需要联网，构建产物启动时无需下载运行时。

```bash
# 轻量测试，不需要准备 PowerShell 发行包
go test ./...

# 生成三个发行文件和校验表
./scripts/build.sh
(cd dist && sha256sum --check SHA256SUMS)

# 构建、检查 Linux 和 Windows 目标、运行完整测试
./scripts/test.sh
```

`bundled` 构建标签只用于需要嵌入运行时的入口和相关测试。构建脚本先生成 Linux 内部 SSH 组件，校验两个官方 PowerShell 发行包，收集依赖许可，再编译最终入口。载荷位于忽略提交的 `internal/bundle/assets/`，可以删除并重建。不要对未准备载荷的仓库直接运行 `go build -tags bundled`。

集成测试使用临时配置、临时密钥、本机回环地址及真实的 `pwsh -sshs`。覆盖公钥与密码登录、主机信任、双栈连接、命令行覆盖、对象传输和文件往返。Windows 的 DPAPI、作业对象、实际网络策略和控制台行为仍需在 Windows 实机核对。生成的 Windows 文件未做代码签名。

Windows 临时目录测试不依赖嵌入的 PowerShell 包。可在 Windows 上运行 `go test -count=1 ./internal/rundir`，也可在 Linux 交叉编译后将测试程序复制到 Windows 上的可信目录运行：

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o rundir.test.exe ./internal/rundir
```

```powershell
.\rundir.test.exe '-test.v'
```

测试在独立目录内验证并发启动、模拟异常退出、文件占用后的重试以及对无标记目录和重解析点的保护，不会回收真实服务端目录。管理员专用检查需要以管理员权限运行。

## 依赖来源

- [PowerShell 7.6.11 官方发行包](https://github.com/PowerShell/PowerShell/releases/tag/v7.6.11)：保留原包中的 `LICENSE.txt` 和 `ThirdPartyNotices.txt`。
- [Go](https://go.dev/) 与 [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh)：模块版本和校验值见 `go.mod`、`go.sum`。构建时收集 Go 和所用扩展模块的许可文本。
- [微软 PowerShell SSH 远程处理文档](https://learn.microsoft.com/zh-cn/powershell/scripting/security/remoting/ssh-remoting-in-powershell)。

升级 PowerShell 时，应从官方发布页独立核对新文件的 SHA-256，同步更新 `scripts/build.sh`、`internal/bundle/` 中的文件名与摘要、服务端版本提示及文档，然后重新运行全套测试。仓库不托管第三方发行包或用户生成的配置。
