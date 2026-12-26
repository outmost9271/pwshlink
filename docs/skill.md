# 安装 Pi 技能

`skills/pwshlink/` 是可公开的模板。安装后使用 `pwsh` 和原生 PowerShell 语法，不需要新增客户端子命令。

1. 在 Linux 上执行 `./scripts/build.sh`。
2. 将技能安装到已由 Pi 管理的技能库。参数是技能库根目录的绝对路径，不是技能本身的目录：

   ```bash
   ./scripts/install-skill.sh "$HOME/.pi/agent/skills"
   ```

3. 安装器会创建 `pwshlink/` 并安装指令、入口和客户端。它不复制、删除或替换身份文件。将你自己的客户端配置放在技能目录的 `pwsh-client/` 内，限制目录权限为 `0700`，私钥权限为 `0600`。不要将安装目录或真实配置提交到 Git。
4. 在 Pi 中执行 `/reload`。支持 `.pi-skill-path` 的环境可在技能加载后直接使用 `pwsh`；否则使用技能目录中 `cli/pwsh` 的绝对路径。

入口仅设置 `PWSHLINK_CLIENT_DIR` 再运行随附客户端，不改变调用者的工作目录。无论从哪个项目调用，都使用技能自己的配置和已信任主机记录。使用前请阅读[配置说明](configuration.md)，在交互式终端独立核验主机指纹。首次信任不能由无人值守脚本代替。
