# 实战案例：Web 准入认证内网 + 企业级服务器带外管理（BMC/IPMI）+ 树莓派 5 + Tailscale 子网路由闭环

**简体中文** | [English](./oob-bmc-tailscale.en.md)

本案例记录了一套已稳定落地的受限内网服务器异地全链路管控方案：利用一台低功耗 **树莓派 5** 作为 24 小时常驻跳板，物理直连 2U 企业级服务器的独立 **BMC/IPMI 管理网口**，配合 **Tailscale Subnet Router** 与 **零依赖 Web 认证保活脚本**，解决带 Web 准入认证（Captive Portal）的内网环境下服务器「关机后无法远程上电」「开机或掉线后无法通过外网重新完成认证」「BMC 不能暴露到开放内网」三类实际运维问题。

> 本文已对所有真实主机名、账号密码、认证网关域名、IP 地址、MAC 地址、设备序列号及个人身份信息完成脱敏处理，所有配置均以 RFC 1918 / RFC 6598 示例地址呈现。

---

## 1. 场景痛点与方案选型

### 典型痛点
1. **关机后无法远程上电**：服务器系统关机后，宿主机 OS 与 `tailscaled` 均已停止；2U 双路企业级服务器采用大功率冗余电源（单路 1300W–2000W+），不宜使用普通 10A 民用智能插座硬切电，且接入交换机常在关机数分钟后老化表项或丢弃 Wake-on-LAN 广播包。
2. **Web 准入认证依赖外网启动顺序**：服务器重启或长时间空闲后 Web 准入认证（如深澜 SRun4000 / Portal 认证）失效，外网中断导致 Tailscale 无法连接控制面（即 `mesh-doctor` 离线定性中的 **`WAN_DOWN_LAN_ALIVE`**）。
3. **带外管理口安全隔离**：服务器自带的独立 `MGMT/BMC` 网口绝对不能直接接入开放内网或公网；同时希望**按需控制业务服务器是否认证上网**（避免与常驻节点争抢单账号在线设备数配额）。

### 为什么选「树莓派 5 + BMC 物理直连 + Tailscale 子网路由」
| 维度 | 树莓派 5 + BMC 直连 | 智能插座 + 来电自启 | Wake-on-LAN |
| --- | --- | --- | --- |
| 物理安全性 | 不切断主电源，靠 `+5VSB` 待机供电触发软/硬开关 | 双冗余大功率电源需 16A/智能 PDU，严禁带载硬断 | 安全 |
| 复杂内网穿透稳定性 | 极高（Tailscale 加密隧道直达独立管理子网） | 依赖第三方云平台 | 易被接入交换机丢弃广播包 |
| 故障应急能力 | **完整 HTML5 KVM 远程屏幕 + BIOS + IPMI SOL** | 无画面，系统卡死无法干预 | 无画面 |
| 额外功耗与成本 | 约 3–5W，复用闲置单板机，无额外交换机 | 需购置高规格 PDU | 需同网段常开主机 |

---

## 2. 最终拓扑架构

```mermaid
flowchart LR
    Client["远程终端 (笔记本 / 手机)<br/>Tailscale 100.64.0.10"]
    TS["Tailscale Mesh 加密通道<br/>批准子网路由 192.168.101.0/24"]
    Pi["树莓派 5 (bmc-pi, 3-5W, 24h 在线)<br/>Tailscale: 100.64.0.20<br/>wlan0: 内网 Wi-Fi (纯 IPv4 + 60s 保活)<br/>eth0: 192.168.101.1/24 (无默认网关)"]
    BMC["2U 服务器独立 BMC / MGMT 口<br/>IP: 192.168.101.2/24<br/>GW: 192.168.101.1<br/>(+5VSB 待机 24h 在线, 0.4ms 直连)"]
    Server["业务 Linux 服务器 (rack-server)<br/>业务网口: 内网有线 DHCP<br/>Tailscale: 100.64.0.30<br/>(按需联网，不强制开机自登)"]

    Client --> TS --> Pi
    Pi -- "普通网线物理直连<br/>与业务内网完全隔离" --> BMC
    BMC -. "带外电源控制 / HTML5 KVM / SOL" .-> Server
    Client -. "业务在线时直连 SSH / VNC" .-> Server
```

核心设计要点：
- **双网口路由隔离**：树莓派 `wlan0` 负责内网接入与 Tailscale 上行；`eth0` 使用独立私有网段 `192.168.101.1/24`（避开常见 `192.168.1.0/24` 与 `192.168.100.0/24`），显式配置 `ipv4.never-default yes`，绝不抢占默认路由。
- **物理级带外隔离**：服务器独立 `MGMT/BMC` 口仅通过一根普通超五类/六类网线直连树莓派 `eth0`（千兆口自动 MDI/MDI-X 翻转，无需交换机），与业务内网物理零接触。
- **网关回程必配**：BMC 的默认网关必须指向树莓派 `192.168.101.1`，这样远端手机/笔记本经 Tailscale Subnet Router 访问 `https://192.168.101.2`（HTML5 KVM 控制台）时回包路径完全打通。

---

## 3. 分步实施步骤

### Step 1：树莓派 5 基础网络与 BMC 直连口配置

推荐使用 **Raspberry Pi OS Lite (64-bit)**（Debian 13 Trixie，默认使用 NetworkManager + Netplan 持久化配置）：

```bash
# 1. 设置清晰的 Tailscale 节点主机名并同步 /etc/hosts
sudo hostnamectl set-hostname bmc-pi
sudo sed -i 's/^127\.0\.1\.1.*/127.0.1.1 bmc-pi/' /etc/hosts

# 2. 配置 eth0 为 BMC 点对点私网（关键：ipv4.never-default yes，不设网关）
sudo nmcli con modify netplan-eth0 \
  ipv4.method manual \
  ipv4.addresses 192.168.101.1/24 \
  ipv4.never-default yes \
  ipv6.method disabled \
  connection.autoconnect yes

# 3. 关闭 Wi-Fi 省电模式，并在易闪断的内网 Wi-Fi 上禁用不稳定 IPv6
sudo mkdir -p /etc/NetworkManager/conf.d
cat <<'EOF' | sudo tee /etc/NetworkManager/conf.d/wifi-powersave-off.conf
[connection]
wifi.powersave = 2
EOF
sudo nmcli con modify netplan-wlan0-INTRANET \
  802-11-wireless.powersave 2 \
  ipv6.method disabled \
  connection.autoconnect yes
sudo nmcli con up netplan-wlan0-INTRANET

# 4. 开启内核 IPv4 转发（Tailscale Subnet Router 必需）
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-tailscale-bmc.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale-bmc.conf
```

### Step 2：部署零依赖 Web 认证保活（仅部署于树莓派）

完整脱敏脚本与 systemd 模板见 [`examples/oob-bmc-portal/`](../../examples/oob-bmc-portal/)：
- [`srun_keepalive.py`](../../examples/oob-bmc-portal/srun_keepalive.py)：纯 Python 3 标准库实现（兼容老系统 Python 3.6 至 Python 3.13），通过 `/cgi-bin/rad_user_info` 探测在线状态，离线时调用 `/cgi-bin/get_challenge` + SRun4000 (`srun_bx1`) 加密完成认证；
- [`portal-net.env.example`](../../examples/oob-bmc-portal/portal-net.env.example)：凭据独立存放在 `/etc/portal-net.env` 并锁定权限 `0600`（`root:root`），不硬编码入脚本；
- [`portal-net-keepalive.service`](../../examples/oob-bmc-portal/portal-net-keepalive.service) 与 [`portal-net-keepalive.timer`](../../examples/oob-bmc-portal/portal-net-keepalive.timer)：开机 15 秒触发首次登录，之后每 60 秒保活。

```bash
sudo install -m 755 examples/oob-bmc-portal/srun_keepalive.py /usr/local/bin/portal-srun-keepalive.py
sudo install -m 600 examples/oob-bmc-portal/portal-net.env.example /etc/portal-net.env
sudo nano /etc/portal-net.env   # 填入真实的认证网关、账号与密码

sudo install -m 644 examples/oob-bmc-portal/portal-net-keepalive.service /etc/systemd/system/
sudo install -m 644 examples/oob-bmc-portal/portal-net-keepalive.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now portal-net-keepalive.timer
```

### Step 3：安装 `ipmitool` 与 Tailscale 子网路由

```bash
sudo apt-get update && sudo apt-get install -y ipmitool curl ca-certificates
curl -fsSL https://tailscale.com/install.sh | sh
sudo systemctl enable --now tailscaled

# 关键参数：--accept-dns=false，防止开机尚未完成 Web 认证时 MagicDNS 阻塞网关域名解析
sudo tailscale up --advertise-routes=192.168.101.0/24 --accept-dns=false
```

在 Tailscale 管理后台完成两项操作：
1. 对 `bmc-pi` 勾选批准子网路由 **`192.168.101.0/24`**；
2. 对 `bmc-pi` 开启 **Disable key expiry**，避免 180 天后密钥过期失联。

建议部署完在桌面上直接执行一次 `sudo reboot` 脱机验收，确认断电/重启后 40 秒内全自动完成「连 Wi-Fi → Web 认证 → Tailscale 直连上线」。

### Step 4：服务器带内配置 BMC（免接显示器进 BIOS）

若目标服务器内核已暴露 `/dev/ipmi0`，可直接在目标 Linux 系统下用 `root` 权限完成 BMC 配置，无需重启进 BIOS：

```bash
# CentOS / RHEL / Ubuntu 均可通过包管理器安装 ipmitool
ipmitool lan print 1
ipmitool user list 1

# 将独立 BMC 通道 (通常为 Channel 1) 设为静态 IP，网关指向树莓派
ipmitool lan set 1 ipsrc static
ipmitool lan set 1 ipaddr 192.168.101.2
ipmitool lan set 1 netmask 255.255.255.0
ipmitool lan set 1 defgw ipaddr 192.168.101.1
ipmitool lan set 1 access on

# 设置强密码 (现代服务器 BMC 固件通常强制要求 8~16 位，含大小写+数字+符号)
ipmitool user set password 2 '<STRONG_BMC_PASSWORD>' 20
ipmitool user enable 2
ipmitool channel setaccess 1 2 link=on ipmi=on callin=on privilege=4
ipmitool user test 2 20 '<STRONG_BMC_PASSWORD>'

# 可选：启用 Serial-Over-LAN，便于纯命令行应急接管
ipmitool sol set enabled true 1
```

验证带外控制（在 `bmc-pi` 上执行，凭据建议存放于 `chmod 600` 的密码文件中并通过 `-f` 引用）：

```bash
# 只读电源状态查询
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power status

# 远程上电 / 优雅软关机 / 重启
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power on
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power soft
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power cycle
```

同时，在任意连入同一 Tailnet 的手机或笔记本浏览器打开 `https://192.168.101.2`，即可直接访问 BMC Web 界面与 **HTML5 KVM 远程屏幕**。

### Step 5：按需零落盘认证业务服务器（避免常驻互踢）

当不需要在业务服务器上启用开机自动认证时，可通过树莓派或跳板机经内存盘 `/dev/shm` 临时传参完成单次登录，认证结束后立刻清理，不在业务机落盘凭据：

```bash
# 示例：将凭据通过 SSH stdin 送入业务机 /dev/shm 并在退出时自动销毁
ssh -T user@100.64.0.30 '
umask 077
f="/dev/shm/.portal_once_$$"
trap "rm -f \"$f\"" EXIT
cat > "$f"
/usr/bin/python3 /path/to/srun_keepalive.py --config "$f"
' < /etc/portal-net.env
```

---

## 4. 实测排坑与根因复盘

以下是本次实际搭建中完整复现并定位的 8 个高频工程坑点，其中多项与 `mesh-doctor` 的诊断规则直接对应：

| # | 现象 | 实测根因 | 解决方案 |
| --- | --- | --- | --- |
| 1 | 树莓派认证网关显示在线，但 `tailscaled` 反复掉线提示 `i/o timeout` | 内网 Wi-Fi 的 IPv6 RA 路由闪断（`RTM_DELROUTE`），且 `controlplane.tailscale.com` / DERP 在该 IPv6 出口上超时 | 在 `wlan0` 显式关闭 IPv6（`ipv6.method disabled`），强制走受保活脚本监控的纯 IPv4 |
| 2 | 树莓派挂机几分钟后延迟飙升至 450–600ms 甚至失联 | 树莓派 5 默认启用 `iw dev wlan0 power_save on` | 写入 `wifi.powersave = 2` 永久关闭 Wi-Fi 省电 |
| 3 | 重启未认证外网前，认证网关域名无法解析导致保活失败 | Tailscale 接管 `/etc/resolv.conf` 写入 `100.100.100.100`，外网未通时 DNS 死锁 | `tailscale up --accept-dns=false`，保持系统直连本地 DHCP DNS |
| 4 | Tailscale 控制台显示服务器 `offline`，但同局域网 ping 仅 3ms 可达 | 认证系统单账号在线设备上限（如 3 台）将服务器挤下线，控制面失联但局域网直连存活（`mesh-doctor` 分类 **`WAN_DOWN_LAN_ALIVE`**） | 区分常驻与业务账号、按需联网，或申请服务器 MAC 免认证白名单 |
| 5 | 开启本地代理后解析 `bmc-pi.local` 命中 `198.18.x.x` 却连不上 | 本地代理（Mihomo / Clash TUN）Fake-IP 段劫持了 `.local` mDNS 域名（`mesh-doctor` 分类 **`PROXY_FAKEIP_HIJACK`**） | 将 `*.local`、`*.ts.net` 与 `192.168.101.0/24` 加入代理跳过规则（参见 `mesh-doctor conflict --fixes`） |
| 6 | 树莓派 5 40-pin 串口无输出、SD 卡在 Bootloader 循环重启 | Pi 5 默认仅开启双 micro-HDMI 间的 **3-pin Debug UART**（`/dev/ttyAMA10`, `115200`）；另若 `400kHz` 读 CID 正常但切 `50MHz 4-bit` 读 MBR 全为 `0x88888888`，多为金手指接触不良或卡槽高速时序问题 | 接 3-pin Debug 口查日志；清理重插 TF 卡（或利用 Pi 5 原生 `USB-MSD` 从 USB 读卡器启动） |
| 7 | Windows 11 上 `.NET SerialPort` 打开老版 CH340 串口进程永久挂死 | 2011 年版 CH340 驱动在 Win11 下与 `.NET SerialPort` 的 `WaitCommEvent` 触发内核 IRP 死锁，强杀进程无效 | 物理拔插 USB 释放内核锁；改用 PuTTY / Termius 或纯 Win32 同步 `CreateFileW/ReadFile/WriteFile` |
| 8 | 树莓派 5 直接插电脑 Type-C 口无串口且偶发重启；BMC 改 6 位密码无效 | 树莓派 5 Type-C 默认非 Gadget 模式且电脑 C 口电流不足（需 5V/3A+）；新一代服务器 BMC 强制 8~16 位复杂密码 | 树莓派使用独立 PD 电源适配器；BMC 使用 8~16 位含大小写+数字+符号的强密码并用 `ipmitool user test` 验证 |

---

## 5. 物理与安全检查清单

- **电气绝缘与散热**：严禁将树莓派裸板直接置于服务器金属机箱顶盖（背面焊点会瞬间短路烧板，且大面积金属严重屏蔽 Wi-Fi 天线）；务必使用绝缘垫高/阻燃外壳固定，置于 2U 机箱偏前冷风区、避开后部高温排风口。
- **电源分级**：树莓派 5V 电源适配器可接普通排插，2U 服务器双冗余主电源必须直插机柜专用 PDU 或墙插，关机后保持 220V 市电不断开以维持 BMC `+5VSB` 待机在线。
- **凭据加固**：
  - 修改树莓派默认用户密码，并关闭 SSH 密码登录（仅允许 ED25519 公钥登录）；
  - 修改服务器 BMC 默认 `admin` 密码，确保 BMC 网口绝不接入开放内网或公网；
  - 所有包含认证凭据的 `.env` / 密码文件严格设为 `chmod 600`，且不纳入版本控制。
