# FAQ

**Q:** How do I set up a client?

**A:** The script writes one `.conf` file per client, in the home directory of the user who ran it, for example `/root/alice.conf`. It also prints a QR code of that file. Import the file into a WireGuard client:

- **Android and iOS:** install the WireGuard app and scan the QR code. To show the QR code again, run `qrencode -t ansiutf8 < /root/alice.conf` on the server.
- **Windows and macOS:** install the app from [wireguard.com/install](https://www.wireguard.com/install/), then use **Import tunnel(s) from file**.
- **Linux:** install `wireguard-tools` and copy the file to `/etc/wireguard/`. The file name becomes the interface name:

  ```bash
  sudo cp alice.conf /etc/wireguard/wg0.conf
  sudo wg-quick up wg0
  # Start it at boot
  sudo systemctl enable wg-quick@wg0
  ```

  The client config has a `DNS =` line, so `wg-quick` needs `resolvconf` or `systemd-resolved`. With NetworkManager, you can import the file instead: `nmcli connection import type wireguard file alice.conf`.

To copy the file from the server, use `scp root@your-server:/root/alice.conf .`, or paste its contents into a new tunnel in the app.

---

**Q:** Can I use the same client config on several devices?

**A:** No. Create one client per device, for example `client add alice-phone` and `client add alice-laptop`.

WireGuard identifies a client by its key. When two devices use the same config, the server sends replies to whichever device sent the last packet. Both devices lose packets, and the connection looks unstable.

---

**Q:** How can I keep access to my local network while the VPN is on?

**A:** Remove the local range from `AllowedIPs` in the client config. WireGuard routes the ranges in `AllowedIPs` through the VPN, and you can't exclude a range directly, so you list everything except it. For example, to route all IPv4 and IPv6 traffic except `192.168.0.0/16`:

```
AllowedIPs = 0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4, 224.0.0.0/3, ::/0
```

The [WireGuard AllowedIPs calculator](https://www.procustodibus.com/blog/2021/03/wireguard-allowedips-calculator/) computes this list for other ranges. To use a list for every new client, pass it to `install --allowed-ips`, or change `ALLOWED_IPS` in `/etc/wireguard/params`.

On Windows, a config with `0.0.0.0/0` or `::/0` turns on the app's kill switch, which also blocks the local network. Use `0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1` instead to route everything without the kill switch. See [WireGuard for Windows network quirks](https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md).

---

**Q:** How can clients reach my home LAN, or each other?

**A:** By default, the server blocks both. Install with `--local-network 192.168.1.0/24` to let clients reach a network on the server's side, and with `--client-to-client` to let them reach each other. See [Access policies](README.md#access-policies).

This is about networks on the server's side. To keep access to the client's own network, see the previous question.

---

**Q:** The VPN connects, but some websites don't load or hang.

**A:** The packets may be too large for a network between the client and the server, for example with PPPoE or a mobile network. Lower the MTU in the client config, in the `[Interface]` section:

```
MTU = 1280
```

If that works, try higher values such as 1380 to find the largest one that works. To set an MTU for the server and every new client, pass `install --mtu`.

---

**Q:** My network or ISP blocks WireGuard.

**A:** WireGuard uses UDP and doesn't try to hide its traffic. If the network only blocks some ports, install with a port it allows, for example `install --port 443`. If it blocks UDP or detects WireGuard itself, use [openvpn-install](https://github.com/angristan/openvpn-install) with TCP on port 443 instead.

---

**Q:** How do I move WireGuard to a new server?

**A:** Copy the server keys and clients to the new server, so the existing client configs keep working.

1. On the new server, install without a client. Use the same port as the old server (`SERVER_PORT` in its `/etc/wireguard/params`). If you changed the interface name or the VPN addresses, pass the same `--wg-interface`, `--server-ipv4`, `--server-ipv6` and client IP version options too.

   ```bash
   ./wireguard-install.sh install --port 51820 --no-client
   ```

2. Stop WireGuard: `systemctl stop wg-quick@wg0`.
3. Copy `/etc/wireguard/wg0.conf` from the old server to the new one.
4. In `/etc/wireguard/params` on the new server, set `SERVER_PRIV_KEY` and `SERVER_PUB_KEY` to the values from the old server's `params`.
5. Start WireGuard: `systemctl start wg-quick@wg0`.

If the client configs use the server's IP address as `Endpoint`, update it in each config. Using a hostname for `--endpoint` avoids this: you only update its DNS record.

To back up a server, keep a copy of `/etc/wireguard` and of the client `.conf` files.

---

**Q:** How do I run the script on Alpine Linux?

**A:** The script needs bash, which Alpine doesn't install by default. WireGuard tools come from the community repository, so enable it in `/etc/apk/repositories` if it's commented out. Then:

```bash
apk add bash curl
curl -O https://raw.githubusercontent.com/angristan/wireguard-install/master/wireguard-install.sh
bash wireguard-install.sh
```
