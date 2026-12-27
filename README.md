# PwshLink

从 Linux 通过 SSH 使用 Windows 上的原生 PowerShell 7 远程会话。两端各分发一个可执行文件，内含 PowerShell 7.6.11 和 SSH 传输组件。使用标准的 `Enter-PSSession`、`Invoke-Command` 和 `Copy-Item`，不需要在目标机安装 OpenSSH、WinRM 或 Go。

**适用范围：** 自己管理的内网设备。服务端前台运行，不安装系统服务、不自动提权、不修改防火墙。所有远程会话都拥有启动服务端的 Windows 账户权限，应用登录名不提供独立的系统权限隔离。

## 构建

在 Linux x86-64 上安装 Go 1.26 或更新版、Bash、curl 和 GNU coreutils，然后在仓库根目录运行：

```bash
./scripts/build.sh
(cd dist && sha256sum -c SHA256SUMS)
```

首次构建下载微软官方发行包和 Go 模块，校验后生成下列文件。构建产物和个人配置不存放在 Git 中。

| 文件 | 用途 |
| --- | --- |
| `dist/pwsh` | Linux x64 客户端，透传 PowerShell 原生命令行 |
| `dist/pwsh-server.exe` | Windows x64 前台服务端 |
| `dist/pwsh-users.exe` | 可选的本地密码账号管理器，密钥登录不需要它 |

## 第一次连接

以下示例假设 Windows 的内网地址是 `192.168.1.10`。请换成自己的地址。客户端和服务端应分别使用只有自己能写入的本机目录，不要把服务端的授权文件放在客户端可以写入的共享目录里。

1. **Windows**：将 `pwsh-server.exe` 放到可信目录并在该目录运行。推荐只绑定需要的接口：

   ```powershell
   .\pwsh-server.exe -ip 192.168.1.10 -port 22
   ```

   首次运行会生成 `pwsh-server/`、主机密钥和空的 `authorized_keys`。没有登录凭据时，服务端会保持监听，但拒绝登录。记下窗口中的主机指纹。

2. **配置授权**：将 Linux 客户端已有的 SSH **公钥**整行追加到 Windows 的 `pwsh-server/authorized_keys`。不要复制私钥。授权变更对下一次连接生效，不用重启。客户端不自动创建密钥。也可以使用[独立密码账号](docs/configuration.md#密码账号)。

3. **Linux**：复制 `dist/pwsh`，在终端执行 `./pwsh`，再输入：

   ```powershell
   Enter-PSSession -HostName 192.168.1.10 -KeyFilePath "$HOME/.ssh/id_ed25519"
   ```

   对照 Windows 窗口核对指纹。回车拒绝，`1` 仅信任本次，`2` 保存该地址和端口的指纹。输入 `Exit-PSSession` 返回本地。Windows 端按 `Ctrl+C` 停止。

### 用脚本执行多步操作

设置 `pwsh-client/config.json` 的 `host` 和 `key_file` 后，可以用 `win` 指向该配置。默认目标是回环地址，不会猜测网络中的主机。

```powershell
$s = New-PSSession -HostName win
try {
    Invoke-Command -Session $s { $env:COMPUTERNAME; $PSVersionTable.PSVersion.ToString() }
    # 如需下载文件，可使用 Copy-Item -FromSession $s -Path <远程路径> -Destination <本地路径>
} finally {
    Remove-PSSession $s
}
```

只支持 PowerShell 远程处理协议（PSRP）子系统，不提供通用 SSH 登录、端口转发或 SFTP。文件传输通过 PSRP 完成。

## 目录

| 路径 | 内容 |
| --- | --- |
| `cmd/` | 客户端、服务端、账号工具和客户端内部 SSH 传输进程的入口 |
| `internal/link/` | 配置、密钥、主机信任、SSH 认证、会话生命周期和测试 |
| `internal/bundle/` | 运行时嵌入、完整性检查和解压 |
| `internal/rundir/` | Windows 服务端临时目录、权限保护和异常退出后的回收 |
| `examples/` | 不含凭据的客户端和服务端配置示例 |
| `scripts/` | 构建、测试和技能安装脚本 |
| `skills/pwshlink/` | 可选的 Pi 技能模板，不含运行时、私钥或本地配置 |

更多说明：[配置与安全边界](docs/configuration.md) · [构建与测试](docs/build.md) · [安装 Pi 技能](docs/skill.md)
