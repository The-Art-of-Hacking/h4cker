# Linux Network Configuration Cheat Sheet

This sheet covers day-to-day Linux network inspection and configuration: interfaces, addresses, routes, sockets, DNS, and basic connectivity tests. For a deeper `ip` command reference, see the [IP Command cheat sheet](../networking/ip-command.md).

> Change addresses, routes, or firewall rules only on systems you own or are authorized to administer. A bad route or flushed address can drop remote access immediately.

## Contents

- [Quick inspection](#quick-inspection)
- [Interfaces and addresses](#interfaces-and-addresses)
- [Routes](#routes)
- [Sockets and listening ports](#sockets-and-listening-ports)
- [DNS](#dns)
- [Connectivity tests](#connectivity-tests)
- [NetworkManager and systemd-networkd](#networkmanager-and-systemd-networkd)
- [Firewall checks](#firewall-checks)
- [Packet capture](#packet-capture)
- [Deprecated command mapping](#deprecated-command-mapping)
- [Troubleshooting](#troubleshooting)
- [Resources](#resources)

## Quick inspection

```bash
ip -br link
ip -br addr
ip route
ss -tulpn
resolvectl status
hostname -I
```

These commands show whether interfaces are up, which addresses and routes exist, which ports are listening, and which DNS servers the host is using.

## Interfaces and addresses

```bash
ip link show
ip -br link
ip addr show
ip -br addr
ip addr show dev eth0
sudo ip link set dev eth0 up
sudo ip link set dev eth0 down
sudo ip addr add 192.0.2.10/24 dev eth0
sudo ip addr del 192.0.2.10/24 dev eth0
```

Interface names are often predictable names such as `ens18` or `enp0s3`, not `eth0`. Confirm the name with `ip -br link` before changing anything.

`ip` changes are usually temporary. Persist them with NetworkManager, systemd-networkd, or netplan.

## Routes

```bash
ip route
ip route show default
ip route get 1.1.1.1
sudo ip route add default via 192.0.2.1
sudo ip route add 198.51.100.0/24 via 192.0.2.1 dev eth0
sudo ip route del 198.51.100.0/24
```

`ip route get` shows the source address, outbound interface, and next hop the kernel would use for a destination.

## Sockets and listening ports

`ss` replaces `netstat` for socket inspection.

```bash
ss -tuln
ss -tulpn
ss -tan
ss -u
ss -x
ss -s
ss -tulpn sport = :22
ss -tan dst 192.0.2.20
```

| Option | Meaning |
|--------|---------|
| `-t` | TCP |
| `-u` | UDP |
| `-l` | Listening sockets |
| `-a` | All sockets |
| `-n` | Numeric addresses and ports |
| `-p` | Show process, usually needs root |
| `-s` | Summary |

Useful questions:

```bash
# Who is listening on 443?
sudo ss -tulpn sport = :443

# Established SSH sessions
ss -tn sport = :22
```

`lsof -i :443` is another way to map a port to a process.

## DNS

```bash
resolvectl status
cat /etc/resolv.conf
dig example.com
dig +short example.com
dig example.com MX
dig @1.1.1.1 example.com
host example.com
getent hosts example.com
```

`getent hosts` uses the system resolver, including `/etc/hosts` and NSS. `dig` queries DNS directly and is better for troubleshooting resolver problems.

If `resolvectl` is available, it shows the DNS servers assigned to each interface.

## Connectivity tests

```bash
ping -c 4 192.0.2.1
ping -c 4 example.com
tracepath example.com
traceroute example.com
mtr example.com
curl -I https://example.com
nc -vz 192.0.2.20 443
```

A useful order:

1. Ping the local gateway.
2. Ping a public IP to test routing.
3. Resolve a hostname to test DNS.
4. Connect to the application port.

If ping to an IP works but the hostname fails, the problem is DNS. If the hostname resolves but the port fails, the problem is the service, firewall, or path.

`nc` and `curl` are for checking services you are authorized to test.

## NetworkManager and systemd-networkd

Many desktops and servers use NetworkManager:

```bash
nmcli device status
nmcli connection show
nmcli device show eth0
nmcli connection show "Wired connection 1"
sudo nmcli connection up "Wired connection 1"
sudo nmcli connection modify "Wired connection 1" ipv4.addresses 192.0.2.10/24
sudo nmcli connection modify "Wired connection 1" ipv4.gateway 192.0.2.1
sudo nmcli connection modify "Wired connection 1" ipv4.dns 1.1.1.1
sudo nmcli connection modify "Wired connection 1" ipv4.method manual
```

systemd-networkd systems often store files in `/etc/systemd/network/`:

```bash
networkctl status
networkctl list
sudo networkctl reload
```

Ubuntu and similar systems may use netplan in `/etc/netplan/`. After editing those files:

```bash
sudo netplan try
sudo netplan apply
```

Do not mix manual `ip` changes with a network manager unless you intend a temporary override.

## Firewall checks

Inspect before changing policy.

```bash
sudo nft list ruleset
sudo iptables -L -n -v
sudo ufw status verbose
sudo firewall-cmd --state
sudo firewall-cmd --list-all
```

See the [UFW cheat sheet](../firewall/ufw.md) for Uncomplicated Firewall commands.

A listening service can still be unreachable if a host firewall, cloud security group, or upstream ACL drops the traffic.

## Packet capture

Capture only on networks and hosts you are authorized to monitor.

```bash
sudo tcpdump -ni eth0
sudo tcpdump -ni eth0 host 192.0.2.20
sudo tcpdump -ni eth0 port 53
sudo tcpdump -ni eth0 -w capture.pcap
```

Use the interface returned by `ip route get` when capturing traffic to a remote host. See the [tcpdump cheat sheet](../networking/tcpdump.md) for filters.

## Deprecated command mapping

| Legacy command | Modern replacement |
|----------------|--------------------|
| `ifconfig` | `ip addr` or `ip -br link` |
| `route -n` | `ip route` |
| `arp -n` | `ip neigh` |
| `netstat -tuln` | `ss -tuln` |
| `netstat -rn` | `ip route` |
| `netstat -i` | `ip -s link` |
| `nslookup` | `dig` or `resolvectl query` |

`ifconfig`, `route`, `arp`, and `netstat` may still exist on older systems, but new work should use `ip`, `ss`, and `dig`.

## Troubleshooting

| Symptom | What to check |
|---------|----------------|
| No address on the interface | `ip -br addr`, DHCP or static config, cable or virtual link |
| Interface is `DOWN` | `sudo ip link set dev IFACE up`, NetworkManager state |
| Can ping gateway but not the internet | Default route, upstream firewall, NAT |
| Can ping IP but not hostname | DNS servers, `resolvectl`, `/etc/resolv.conf` |
| Service is running but unreachable | `ss -tulpn`, bind address, host firewall, cloud ACL |
| Intermittent loss | `mtr`, interface errors from `ip -s link` |
| Changes disappear after reboot | Persist them in NetworkManager, networkd, or netplan |
| SSH drops after a network change | Use console access and change one setting at a time |

Diagnostic sequence:

```bash
ip -br link
ip -br addr
ip route
ip route get 1.1.1.1
ss -tulpn
resolvectl status
ping -c 2 <gateway>
```

## Resources

- [ip(8)](https://man7.org/linux/man-pages/man8/ip.8.html)
- [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html)
- [dig DNS lookup utility](https://bind9.readthedocs.io/en/stable/manpages.html)
- [nmcli(1)](https://networkmanager.dev/docs/api/latest/nmcli.html)
- [IP Command cheat sheet](../networking/ip-command.md)
- [tcpdump cheat sheet](../networking/tcpdump.md)
- [UFW cheat sheet](../firewall/ufw.md)
- [Linux Survival Guide](./survival-guide.md)
