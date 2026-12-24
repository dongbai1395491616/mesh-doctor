# Field Case Study: Campus Captive Portal + Enterprise Server Out-of-Band BMC/IPMI + Raspberry Pi 5 + Tailscale Subnet Router

[简体中文](./campus-oob-bmc-tailscale.md) | **English**

This field case study documents a production-tested out-of-band (OOB) management architecture for a university/lab rack server behind a captive-portal campus network. A low-power **Raspberry Pi 5** (~3–5W) acts as a 24/7 bastion wired directly to the server's dedicated **BMC/IPMI** management port, exposing remote power control and HTML5 KVM over a **Tailscale Subnet Router** while isolating the BMC completely from the campus LAN.

> All real hostnames, credentials, portal domains, IP/MAC addresses, serial numbers, and user identities have been sanitized. All examples use RFC 1918 / RFC 6598 placeholder addresses.

---

## 1. Problem Statement

1. **No Remote Power-On After Shutdown**: Once the Linux host powers off, `tailscaled` stops. Enterprise 2U servers with dual redundant PSUs (1300W–2000W+) should not be hard-cycled with consumer 10A smart plugs, and campus access switches often drop Wake-on-LAN broadcasts after ARP/MAC aging.
2. **Captive Portal Lockout (`WAN_DOWN_LAN_ALIVE`)**: After a reboot or session expiry on a SRun4000-style web portal, outbound WAN connectivity drops and Tailscale loses its control plane—even while same-campus LAN reachability remains intact (matching `mesh-doctor`'s **`WAN_DOWN_LAN_ALIVE`** state).
3. **OOB Isolation & Device Quotas**: The dedicated BMC interface must never sit on an open campus network, and teams often prefer **on-demand** campus authentication for the compute server to avoid exceeding per-account concurrent device limits.

---

## 2. Validated Topology

```mermaid
flowchart LR
    Client["Remote Client (Laptop / Phone)<br/>Tailscale 100.64.0.10"]
    TS["Tailscale Encrypted Mesh<br/>Approved Route: 192.168.101.0/24"]
    Pi["Raspberry Pi 5 (bmc-pi, 3-5W, 24/7)<br/>Tailscale: 100.64.0.20<br/>wlan0: Campus Wi-Fi (IPv4-only + 60s keepalive)<br/>eth0: 192.168.101.1/24 (never-default)"]
    BMC["2U Server Dedicated BMC / MGMT Port<br/>IP: 192.168.101.2/24<br/>GW: 192.168.101.1<br/>(+5VSB standby 24/7, 0.4ms direct)"]
    Server["Lab Linux Server (lab-server)<br/>Data NIC: Campus Wired DHCP<br/>Tailscale: 100.64.0.30<br/>(On-demand portal login)"]

    Client --> TS --> Pi
    Pi -- "Direct Ethernet cable<br/>Physically isolated from campus LAN" --> BMC
    BMC -. "IPMI Power / HTML5 KVM / SOL" .-> Server
    Client -. "Direct SSH / VNC when online" .-> Server
```

Key properties:
- **Zero-Switch Point-to-Point BMC Link**: A standard Ethernet cable connects Raspberry Pi 5 `eth0` (`192.168.101.1/24`, `ipv4.never-default yes`) directly to the server's dedicated `MGMT/BMC` port (`192.168.101.2/24`, gateway `192.168.101.1`).
- **Standby Power Survival**: As long as AC power remains plugged into the server, `+5VSB` standby power keeps the BMC online 24/7 even when the OS is powered off, enabling both `ipmitool` power commands and browser HTML5 KVM (`https://192.168.101.2`).

---

## 3. Deployment Summary

### Step 1: Configure Raspberry Pi 5 (`bmc-pi`)
Using **Raspberry Pi OS Lite (64-bit)** (Debian 13 Trixie, NetworkManager + Netplan):

```bash
sudo hostnamectl set-hostname bmc-pi
sudo sed -i 's/^127\.0\.1\.1.*/127.0.1.1 bmc-pi/' /etc/hosts

# Point-to-point BMC link without stealing the default route
sudo nmcli con modify netplan-eth0 \
  ipv4.method manual \
  ipv4.addresses 192.168.101.1/24 \
  ipv4.never-default yes \
  ipv6.method disabled \
  connection.autoconnect yes

# Disable Wi-Fi power saving and flaky campus IPv6 on wlan0
sudo mkdir -p /etc/NetworkManager/conf.d
printf '[connection]\nwifi.powersave = 2\n' | sudo tee /etc/NetworkManager/conf.d/wifi-powersave-off.conf
sudo nmcli con modify netplan-wlan0-CAMPUS \
  802-11-wireless.powersave 2 \
  ipv6.method disabled \
  connection.autoconnect yes
sudo nmcli con up netplan-wlan0-CAMPUS

# Enable IPv4 forwarding for Tailscale Subnet Router
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-tailscale-bmc.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale-bmc.conf
```

### Step 2: Zero-Dep Captive Portal Keepalive & Tailscale Subnet Router
Sanitized templates live in [`examples/campus-oob-bmc/`](../../examples/campus-oob-bmc/) (`srun_keepalive.py`, `campus-net.env.example`, and systemd service/timer units running every 60 seconds with `0600` credential permissions).

```bash
sudo apt-get update && sudo apt-get install -y ipmitool curl ca-certificates
curl -fsSL https://tailscale.com/install.sh | sh
sudo systemctl enable --now tailscaled

# Keep local DHCP DNS so captive-portal hostname resolves before Tailscale connects
sudo tailscale up --advertise-routes=192.168.101.0/24 --accept-dns=false
```

In the Tailscale Admin Console, approve subnet route **`192.168.101.0/24`** and enable **Disable key expiry** on `bmc-pi`. Verify with a real `sudo reboot` test that `bmc-pi` reconnects unattended within ~40 seconds.

### Step 3: In-Band BMC Configuration (No Monitor / BIOS Required)
On the target Linux server (via `/dev/ipmi0` as `root`):

```bash
ipmitool lan set 1 ipsrc static
ipmitool lan set 1 ipaddr 192.168.101.2
ipmitool lan set 1 netmask 255.255.255.0
ipmitool lan set 1 defgw ipaddr 192.168.101.1
ipmitool lan set 1 access on

ipmitool user set password 2 '<STRONG_BMC_PASSWORD>' 20
ipmitool user enable 2
ipmitool channel setaccess 1 2 link=on ipmi=on callin=on privilege=4
ipmitool user test 2 20 '<STRONG_BMC_PASSWORD>'
ipmitool sol set enabled true 1
```

Control power from `bmc-pi` (using a `0600` password file):

```bash
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power status
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power on
ipmitool -I lanplus -H 192.168.101.2 -U admin -f /etc/bmc.pass chassis power soft
```

---

## 4. Production Pitfalls & Root Causes

| # | Symptom | Root Cause | Fix |
| --- | --- | --- | --- |
| 1 | `bmc-pi` portal online, but `tailscaled` repeatedly drops (`i/o timeout`) | Flapping campus IPv6 RA (`RTM_DELROUTE`) stalls DERP/control-plane `tcp6` sockets | Set `ipv6.method disabled` on `wlan0`; run IPv4-only with 60s keepalive |
| 2 | High jitter (450–600ms) and idle disconnects on Raspberry Pi 5 | Default `iw dev wlan0 power_save on` | Persist `wifi.powersave = 2` in NetworkManager |
| 3 | Portal login fails right after boot | Tailscale MagicDNS (`100.100.100.100`) overwrites `/etc/resolv.conf` before WAN is authenticated | Use `tailscale up --accept-dns=false` |
| 4 | Tailscale shows server `offline`, yet campus-local `tailscale ping` works in ~3ms | Per-account concurrent device quota kicked the server off WAN while LAN stayed reachable (**`WAN_DOWN_LAN_ALIVE`**) | Separate accounts, use on-demand `/dev/shm` login, or request MAC-auth exemption |
| 5 | `bmc-pi.local` resolves to `198.18.x.x` and times out | Local proxy TUN Fake-IP hijacked `.local` mDNS (**`PROXY_FAKEIP_HIJACK`**) | Bypass `*.local`, `*.ts.net`, and `192.168.101.0/24` (`mesh-doctor conflict --fixes`) |
| 6 | Silent 40-pin UART on Pi 5; Bootloader reads `0x88888888` MBR on SD card | Pi 5 enables only the 3-pin JST Debug UART (`/dev/ttyAMA10`) by default; dirty SD contacts fail at 50MHz 4-bit mode | Use 3-pin Debug UART; clean/reseat SD card (or boot via Pi 5 native `USB-MSD`) |
| 7 | Windows 11 `.NET SerialPort` hangs permanently on legacy CH340 driver | 2011 CH340 driver deadlocks on `.NET SerialPort` `WaitCommEvent` kernel IRP | Replug USB to release lock; use PuTTY/Termius or synchronous Win32 `CreateFileW/ReadFile` |
| 8 | Bare Pi 5 board on metal chassis / weak BMC passwords | Exposed solder pads short directly against grounded metal lid and attenuate Wi-Fi; modern BMCs reject <8-char passwords | Use insulating standoffs/flame-retardant case away from rear exhaust; enforce strong BMC + key-only SSH auth |
