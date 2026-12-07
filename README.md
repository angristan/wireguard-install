# WireGuard installer

![Lint](https://github.com/angristan/wireguard-install/workflows/Lint/badge.svg)
[![Say Thanks!](https://img.shields.io/badge/Say%20Thanks-!-1EAEDB.svg)](https://saythanks.io/to/angristan)

**This project is a bash script that aims to setup a [WireGuard](https://www.wireguard.com/) VPN on a Linux server, as easily as possible!**

WireGuard is a point-to-point VPN that can be used in different ways. Here, we mean a VPN as in: the client will forward all its traffic through an encrypted tunnel to the server.
The server will apply NAT to the client's traffic so it will appear as if the client is browsing the web with the server's IP.

The script supports both IPv4 and IPv6. Please check the [issues](https://github.com/angristan/wireguard-install/issues) for ongoing development, bugs and planned features! If you have a question, check the [FAQ](FAQ.md) first, then the [discussions](https://github.com/angristan/wireguard-install/discussions).

WireGuard does not fit your environment? Check out [openvpn-install](https://github.com/angristan/openvpn-install).

## Requirements

Supported distributions:

- AlmaLinux >= 8
- Alpine Linux
- Amazon Linux 2023
- Arch Linux
- CentOS Stream >= 9
- Debian >= 12
- Fedora >= 44
- openSUSE Leap >= 16 and Tumbleweed
- Oracle Linux >= 8
- RHEL-compatible distributions >= 8
- Rocky Linux >= 8
- Ubuntu >= 22.04

## Usage

Download and execute the script. Running it without arguments starts the interactive installer and it will take care of the rest.

```bash
curl -O https://raw.githubusercontent.com/angristan/wireguard-install/master/wireguard-install.sh
chmod +x wireguard-install.sh
./wireguard-install.sh
```

It will install WireGuard (kernel module and tools) on the server, configure it, create a systemd service and a client configuration file.

The `install` subcommand is non-interactive by default. Pass `-i`/`--interactive` to run the same install wizard, or pass options explicitly for unattended installs:

```bash
./wireguard-install.sh install -i
./wireguard-install.sh install --endpoint vpn.example.com --client alice --output /tmp/alice.conf
./wireguard-install.sh install --endpoint vpn.example.com --no-client-ipv6 --allowed-ips 0.0.0.0/0
./wireguard-install.sh install --endpoint vpn.example.com --dns adguard
./wireguard-install.sh install --endpoint vpn.example.com --no-client --port 51820 --dns-primary 10.0.0.53 --mtu 1420
./wireguard-install.sh install --help
```

Run the script again to add or remove clients. You can also use the subcommand interface:

```bash
./wireguard-install.sh client add bob --output /tmp/bob.conf
./wireguard-install.sh client list
./wireguard-install.sh client revoke bob --force
./wireguard-install.sh server status
```

## Access policies

By default, clients send all their internet traffic through the VPN, can't reach each other, and can't reach private networks on the server's side, such as a home LAN, a cloud VPC or a cloud metadata service. Three install options change this:

- `--client-to-client`: clients can reach each other's VPN addresses.
- `--local-network <CIDR>`: clients can reach a network on the server's side, such as `192.168.1.0/24`. Repeat it for more networks. The server masquerades this traffic, so devices on that network see it coming from the server.
- `--no-route-internet`: clients only send traffic for the VPN subnet and the local networks through the VPN. They keep their own DNS servers, unless you pass `--dns` or `--dns-primary`.

```bash
# Home VPN: reach the home LAN, without sending internet traffic through the VPN
./wireguard-install.sh install --no-route-internet --local-network 192.168.1.0/24

# Let clients reach each other
./wireguard-install.sh install --client-to-client
```

The interactive installer asks the same questions. When you allow local network access, it suggests the private networks connected to the server. Check the list, because it can include container or cloud networks.

The server firewall applies the policy, whatever a client puts in its `AllowedIPs`. With internet routing, it blocks `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` and `fe80::/10`, except the local networks. Clients can always reach the server itself, and the DNS servers they are configured with. The policy is set at install: to change it, reinstall.

The script doesn't install `resolvconf`, because the server configuration has no `DNS =` line. If you add one to `/etc/wireguard/wg0.conf`, or use a client configuration on the server, install `resolvconf` (or `systemd-resolved`) first. Otherwise `wg-quick` fails with `resolvconf: command not found`.

## FAQ

The [FAQ](FAQ.md) covers client setup, using one config per device, keeping access to the local network, reaching the server's LAN, MTU problems, blocked networks, moving to a new server, and Alpine Linux.

## Providers

I recommend these cheap cloud providers for your VPN server:

- [Vultr](https://www.vultr.com/?ref=8948982-8H): Worldwide locations, IPv6 support, starting at \$5/month
- [Hetzner](https://hetzner.cloud/?ref=ywtlvZsjgeDq): Germany, Finland and USA. IPv6, 20 TB of traffic, starting at 4.5€/month
- [Digital Ocean](https://m.do.co/c/ed0ba143fe53): Worldwide locations, IPv6 support, starting at \$4/month

## Contributing

Contributions are welcome! Here's how you can help:

### Testing

Run the local test suite before opening a PR:

```bash
bash test/run-tests.sh
```

To run the Docker E2E test, you need Docker and WireGuard kernel support on the host:

```bash
bash test/e2e/run-docker-e2e.sh
```

Run it against another server base image with:

```bash
SERVER_BASE_IMAGE=debian:12 bash test/e2e/run-docker-e2e.sh
```

The GitHub Actions E2E matrix runs this across the supported distro families, plus focused nftables and dual-stack scenarios. You can run those locally with:

```bash
ENABLE_NFTABLES=y SERVER_BASE_IMAGE=debian:12 bash test/e2e/run-docker-e2e.sh
CLIENT_IPV6=y bash test/e2e/run-docker-e2e.sh
```

### Discuss changes

Please open an issue before submitting a PR if you want to discuss a change, especially if it's a big one.

### Code formatting

We use [shellcheck](https://github.com/koalaman/shellcheck) and [shfmt](https://github.com/mvdan/sh) to enforce bash styling guidelines and good practices. They are executed for each commit / PR with GitHub Actions, so you can check the configuration [here](https://github.com/angristan/wireguard-install/blob/master/.github/workflows/lint.yml).

## Say thanks

You can [say thanks](https://saythanks.io/to/angristan) if you want!

## Credits & Licence

This project is under the [MIT Licence](https://raw.githubusercontent.com/angristan/wireguard-install/master/LICENSE)

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=angristan/wireguard-install&type=Date)](https://star-history.com/#angristan/wireguard-install&Date)
