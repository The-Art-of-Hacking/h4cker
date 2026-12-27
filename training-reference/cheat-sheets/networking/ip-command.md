# Linux `ip` Command Cheat Sheet

`ip` is the iproute2 utility for inspecting and changing Linux network devices, addresses, routes, neighbour tables, policy rules, and namespaces. It replaces the older `ifconfig`, `route`, and `arp` commands from net-tools.

> Use configuration changes only on systems and networks you own or are explicitly authorized to administer. Commands that add, delete, flush, or move interfaces can interrupt connectivity immediately.

## Contents

- [Basic syntax](#basic-syntax)
- [Common options](#common-options)
- [Quick reference](#quick-reference)
- [Network devices (`ip link`)](#network-devices-ip-link)
- [Protocol addresses (`ip address`)](#protocol-addresses-ip-address)
- [Routing (`ip route`)](#routing-ip-route)
- [Neighbour table (`ip neighbour`)](#neighbour-table-ip-neighbour)
- [Policy routing (`ip rule`)](#policy-routing-ip-rule)
- [Network namespaces (`ip netns`)](#network-namespaces-ip-netns)
- [Virtual interfaces and tunnels](#virtual-interfaces-and-tunnels)
- [Monitoring and JSON output](#monitoring-and-json-output)
- [Deprecated command mapping](#deprecated-command-mapping)
- [Practical examples](#practical-examples)
- [Persistence](#persistence)
- [Troubleshooting](#troubleshooting)
- [Resources](#resources)

## Basic syntax

```bash
ip [ OPTIONS ] OBJECT { COMMAND | help }
```

Objects can be written in full or abbreviated:

| Object | Short form | Purpose |
|--------|------------|---------|
| `link` | `l` | Network devices and interface state |
| `address` | `addr`, `a` | IPv4 and IPv6 addresses |
| `route` | `r` | Routing table entries |
| `neighbour` | `neigh`, `n` | ARP and NDISC cache |
| `rule` | `ru` | Policy routing rules |
| `netns` | | Named network namespaces |
| `monitor` | | Live netlink events |
| `tunnel` | | IPIP, GRE, SIT, and related tunnels |
| `maddress` | `maddr` | Link-layer multicast addresses |

If no command is given, `ip` usually lists the object:

```bash
ip addr          # same as ip address show
ip link          # same as ip link show
ip route         # same as ip route show
ip neigh         # same as ip neighbour show
```

Get object-specific help:

```bash
ip help
ip addr help
ip link help
ip route help
ip link help vlan
```

Most show commands work as a normal user. Add, delete, flush, and set operations usually require root or `CAP_NET_ADMIN`.

## Common options

| Option | Description |
|--------|-------------|
| `-4` | Limit output or commands to IPv4 (`-family inet`) |
| `-6` | Limit output or commands to IPv6 (`-family inet6`) |
| `-0` | Link-layer family (`-family link`) |
| `-br`, `-brief` | Compact tabular output for `addr`, `link`, and `neigh` |
| `-c`, `-color` | Colorize output |
| `-d`, `-details` | Show extra device or route details |
| `-s`, `-stats` | Show statistics; repeat for more counters |
| `-h`, `-human` | Human-readable statistics |
| `-o`, `-oneline` | Put each record on one line |
| `-j`, `-json` | JSON output |
| `-p`, `-pretty` | Indent JSON |
| `-r`, `-resolve` | Resolve addresses to DNS names |
| `-n NETNS` | Run the command in a named network namespace |
| `-a`, `-all` | Apply a supported command to all objects |
| `-t`, `-timestamp` | Timestamp `monitor` output |
| `-N`, `-numeric` | Print numeric protocol, scope, and similar values |

```bash
ip -br addr
ip -c -4 addr
ip -6 route
ip -d link show eth0
ip -s link show eth0
ip -j -p addr show dev eth0
ip -n lab1 addr
```

## Quick reference

```bash
# Interfaces, addresses, routes, neighbours
ip -br link
ip -br addr
ip route
ip neigh

# Bring an interface up or down
sudo ip link set dev eth0 up
sudo ip link set dev eth0 down

# Add or remove an address
sudo ip addr add 192.0.2.10/24 dev eth0
sudo ip addr del 192.0.2.10/24 dev eth0

# Default gateway and a specific route
sudo ip route add default via 192.0.2.1
sudo ip route add 198.51.100.0/24 via 192.0.2.1 dev eth0
ip route get 198.51.100.20
```

## Network devices (`ip link`)

`ip link` manages Layer 2 devices: names, state, MTU, MAC address, and virtual interfaces.

### Show interfaces

```bash
ip link show
ip -br link
ip link show dev eth0
ip link show up
ip link show type vlan
ip link show master br0
ip -d link show eth0
ip -s link show eth0
```

Typical flags in `ip link` output:

| Flag | Meaning |
|------|---------|
| `UP` | Administrative state is up |
| `LOWER_UP` | Carrier or driver reports the link as up |
| `NO-CARRIER` | Interface is up, but no physical or virtual carrier |
| `PROMISC` | Promiscuous mode is enabled |
| `MULTICAST` | Interface can receive multicast |
| `LOOPBACK` | Loopback device |

### Change interface state and attributes

```bash
sudo ip link set dev eth0 up
sudo ip link set dev eth0 down
sudo ip link set dev eth0 mtu 1400
sudo ip link set dev eth0 txqueuelen 1000
sudo ip link set dev eth0 name wan0
sudo ip link set dev eth0 alias "uplink to lab switch"
```

Rename an interface only while it is down.

### MAC address

```bash
# Show the current hardware address
ip -br link show dev eth0

# Change the MAC address on an interface you administer
sudo ip link set dev eth0 down
sudo ip link set dev eth0 address 02:00:00:00:00:01
sudo ip link set dev eth0 up
```

Use a locally administered address when you set a custom MAC. Changing the MAC on a production NIC can break switch port security, DHCP reservations, and inventory records.

### Promiscuous and multicast modes

```bash
sudo ip link set dev eth0 promisc on
sudo ip link set dev eth0 promisc off
sudo ip link set dev eth0 multicast on
sudo ip link set dev eth0 allmulticast on
ip -d link show dev eth0
```

Enable promiscuous mode only for authorized packet capture or troubleshooting.

### Statistics

```bash
ip -s link show
ip -s -s link show eth0
ip -s -h link show eth0
```

Look for rising `RX errors`, `dropped`, `overruns`, or `TX errors` when diagnosing a bad cable, duplex mismatch, or overloaded NIC.

## Protocol addresses (`ip address`)

`ip address` manages IPv4 and IPv6 addresses assigned to devices. A device can have several addresses at once.

### Show addresses

```bash
ip addr show
ip -br addr
ip addr show dev eth0
ip addr show up
ip -4 addr show
ip -6 addr show
ip addr show to 192.0.2.0/24
ip addr show scope global
ip addr show scope link
ip addr show type bridge
```

Useful IPv6 filters:

```bash
ip -6 addr show dynamic
ip -6 addr show permanent
ip -6 addr show temporary
ip -6 addr show tentative
ip -6 addr show dadfailed
```

### Add, replace, and delete addresses

```bash
sudo ip addr add 192.0.2.10/24 dev eth0
sudo ip addr add 192.0.2.11/24 dev eth0 label eth0:1
sudo ip addr add 2001:db8:1::10/64 dev eth0
sudo ip addr replace 192.0.2.10/24 dev eth0
sudo ip addr del 192.0.2.10/24 dev eth0
sudo ip -6 addr del 2001:db8:1::10/64 dev eth0
```

`label` is optional. Modern Linux does not treat extra addresses as true aliases; the label is mainly for compatibility with older tools.

Useful add options:

```bash
# Do not create the connected prefix route automatically
sudo ip addr add 192.0.2.10/24 dev eth0 noprefixroute

# IPv6: skip Duplicate Address Detection
sudo ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad

# Temporary lifetime, in seconds
sudo ip addr add 192.0.2.50/24 dev eth0 valid_lft 3600 preferred_lft 1800
```

### Flush addresses

```bash
# Remove global addresses from one interface
sudo ip addr flush dev eth0 scope global

# Remove every address from one interface, including IPv6 link-local
sudo ip addr flush dev eth0
```

`flush` is destructive. It can drop SSH sessions and management access. Prefer `ip addr del` for a single address.

## Routing (`ip route`)

`ip route` shows and edits kernel routing tables. The default table is `main`.

### Show routes

```bash
ip route show
ip route
ip -4 route
ip -6 route
ip route show table main
ip route show table all
ip route show table local
ip route show dev eth0
ip route show 192.0.2.0/24
ip route show exact 192.0.2.0/24
ip route show default
```

Ask the kernel which route it would use:

```bash
ip route get 1.1.1.1
ip route get 2001:db8::1
ip route get 198.51.100.20 from 192.0.2.10 iif eth0
ip route get 10.0.0.8 mark 0x1
```

`ip route get` is one of the fastest ways to confirm the selected source address, outbound interface, and next hop.

### Add, change, replace, and delete routes

```bash
sudo ip route add default via 192.0.2.1
sudo ip route add default via 192.0.2.1 dev eth0
sudo ip route add 198.51.100.0/24 via 192.0.2.1
sudo ip route add 198.51.100.0/24 via 192.0.2.1 dev eth0 metric 100
sudo ip route add 203.0.113.0/24 dev eth1
sudo ip -6 route add default via 2001:db8:1::1

sudo ip route change 198.51.100.0/24 via 192.0.2.254
sudo ip route replace default via 192.0.2.1
sudo ip route del 198.51.100.0/24
sudo ip route del default
```

`replace` adds the route if it does not exist and updates it if it does. That is usually safer in scripts than a separate delete and add.

### Multiple paths and metrics

```bash
# Prefer the lower metric
sudo ip route add default via 192.0.2.1 metric 100
sudo ip route add default via 198.51.100.1 metric 200

# Equal-cost multipath
sudo ip route add 203.0.113.0/24 \
  nexthop via 192.0.2.1 dev eth0 weight 1 \
  nexthop via 192.0.2.2 dev eth1 weight 1
```

### Special route types

```bash
sudo ip route add blackhole 198.51.100.0/24
sudo ip route add unreachable 203.0.113.0/24
sudo ip route add prohibit 192.0.2.0/24
sudo ip route add throw 10.0.0.0/8 table 100
```

| Type | Effect |
|------|--------|
| `unicast` | Normal forwarding path |
| `blackhole` | Drop silently |
| `unreachable` | Drop and send ICMP unreachable |
| `prohibit` | Drop and send ICMP administratively prohibited |
| `throw` | Stop lookup in this table; used with policy routing |

### Extra routing tables

```bash
ip route show table 100
sudo ip route add 10.10.0.0/16 via 192.0.2.1 table 100
sudo ip route add default via 192.0.2.1 table 100
sudo ip route flush table 100
```

Custom tables are useful with `ip rule`, VRFs, and lab isolation. Table names can be mapped in `/etc/iproute2/rt_tables`.

## Neighbour table (`ip neighbour`)

`ip neighbour` manages the kernel neighbour cache. For IPv4 this is the ARP table; for IPv6 it is the NDISC cache.

### Show neighbours

```bash
ip neigh show
ip -br neigh
ip neigh show dev eth0
ip -4 neigh
ip -6 neigh
ip neigh show nud reachable
ip neigh get 192.0.2.1 dev eth0
```

Common NUD states:

| State | Meaning |
|-------|---------|
| `REACHABLE` | Recently confirmed |
| `STALE` | Usable, but needs revalidation |
| `DELAY` / `PROBE` | Kernel is checking the entry |
| `FAILED` | Resolution failed |
| `PERMANENT` | Static entry |
| `INCOMPLETE` | Resolution in progress |

### Add, replace, and delete entries

```bash
sudo ip neigh add 192.0.2.20 lladdr 02:00:00:00:00:20 dev eth0
sudo ip neigh replace 192.0.2.20 lladdr 02:00:00:00:00:20 dev eth0 nud permanent
sudo ip neigh del 192.0.2.20 dev eth0
sudo ip neigh flush dev eth0
```

Use static neighbour entries only for controlled lab or appliance setups. Flushing the cache forces fresh ARP or NDISC lookups and can briefly interrupt traffic.

## Policy routing (`ip rule`)

`ip rule` manages the routing policy database. The kernel can choose a routing table based on source address, incoming interface, firewall mark, UID, or ports, not only the destination.

Default rules:

```bash
ip rule show
```

Typical output:

```text
0:      from all lookup local
32766:  from all lookup main
32767:  from all lookup default
```

A lower priority number is evaluated first.

```bash
# Send traffic from one source prefix to table 100
sudo ip rule add from 192.0.2.0/24 table 100 priority 100
sudo ip route add default via 192.0.2.1 table 100

# Match a firewall mark set by nftables or iptables
sudo ip rule add fwmark 0x1 table 100 priority 110

# Match an incoming interface
sudo ip rule add iif eth1 table 100 priority 120

# Delete a rule
sudo ip rule del from 192.0.2.0/24 table 100
```

After changing rules, confirm the result with `ip route get` from the relevant source address.

## Network namespaces (`ip netns`)

A network namespace is a separate copy of the network stack, with its own interfaces, addresses, routes, and firewall rules. Named namespaces appear under `/var/run/netns/`.

```bash
ip netns list
sudo ip netns add lab1
sudo ip netns del lab1
ip netns identify $$
sudo ip netns pids lab1
sudo ip netns exec lab1 ip addr
sudo ip -n lab1 link
sudo ip netns exec lab1 ping -c 2 192.0.2.1
```

Bring up loopback inside a new namespace before testing:

```bash
sudo ip netns add lab1
sudo ip netns exec lab1 ip link set lo up
```

Move a physical or virtual interface into a namespace:

```bash
sudo ip link set dev eth1 netns lab1
sudo ip netns exec lab1 ip link set dev eth1 up
```

If a process is still running in the namespace, deleting the namespace may delay return of a moved physical NIC. Stop those processes first:

```bash
sudo ip netns pids lab1 | xargs -r sudo kill
sudo ip netns del lab1
```

Connect two namespaces with a veth pair:

```bash
sudo ip netns add left
sudo ip netns add right
sudo ip link add veth-left type veth peer name veth-right
sudo ip link set veth-left netns left
sudo ip link set veth-right netns right
sudo ip netns exec left ip addr add 10.0.0.1/24 dev veth-left
sudo ip netns exec right ip addr add 10.0.0.2/24 dev veth-right
sudo ip netns exec left ip link set lo up
sudo ip netns exec right ip link set lo up
sudo ip netns exec left ip link set veth-left up
sudo ip netns exec right ip link set veth-right up
sudo ip netns exec left ping -c 2 10.0.0.2
```

## Virtual interfaces and tunnels

These commands are useful in labs, containers, and host networking. Create them only on systems you administer.

### Dummy interface

```bash
sudo ip link add dummy0 type dummy
sudo ip addr add 192.0.2.10/32 dev dummy0
sudo ip link set dummy0 up
sudo ip link del dummy0
```

### VLAN

```bash
sudo ip link add link eth0 name eth0.10 type vlan id 10
sudo ip addr add 192.0.2.10/24 dev eth0.10
sudo ip link set eth0.10 up
sudo ip -d link show eth0.10
sudo ip link del eth0.10
```

The parent interface usually needs to be up, and the switch port must carry VLAN 10.

### Bridge

```bash
sudo ip link add br0 type bridge
sudo ip link set eth0 master br0
sudo ip link set eth1 master br0
sudo ip link set br0 up
ip link show master br0
sudo ip link set eth0 nomaster
sudo ip link del br0
```

### VXLAN

```bash
sudo ip link add vxlan10 type vxlan id 10 dstport 4789 local 192.0.2.10 remote 192.0.2.20 dev eth0
sudo ip link set vxlan10 up
```

### Tunnels

```bash
# IPIP
sudo ip tunnel add tun1 mode ipip remote 198.51.100.2 local 192.0.2.2
sudo ip link set tun1 up
sudo ip addr add 10.10.10.1/30 dev tun1
ip tunnel show
sudo ip tunnel del tun1

# GRE
sudo ip link add gre1 type gre remote 198.51.100.2 local 192.0.2.2 ttl 64
sudo ip link set gre1 up
```

Tunnels encapsulate packets. Protect them with IPsec or another authenticated control if they cross untrusted networks.

### VRF

```bash
sudo ip link add vrf-red type vrf table 10
sudo ip link set vrf-red up
sudo ip link set eth1 master vrf-red
ip link show vrf vrf-red
ip route show vrf vrf-red
```

## Monitoring and JSON output

Watch live kernel network events:

```bash
ip monitor
ip monitor link
ip monitor address
ip monitor route
ip monitor neigh
ip -ts monitor all
ip monitor dev eth0
```

Machine-readable output is useful for inventory and troubleshooting scripts:

```bash
ip -j addr show
ip -j -p link show
ip -j route show
ip -br -j addr show
```

Example one-liners:

```bash
# IPv4 addresses only
ip -4 -br addr

# Default gateway
ip route show default

# Interfaces that are operationally up
ip -br link show up

# Count neighbour entries
ip -o neigh | wc -l
```

## Deprecated command mapping

| Legacy command | Modern `ip` equivalent |
|----------------|------------------------|
| `ifconfig` | `ip addr show` or `ip -br link` |
| `ifconfig eth0` | `ip addr show dev eth0` |
| `ifconfig eth0 up` | `ip link set dev eth0 up` |
| `ifconfig eth0 192.0.2.10 netmask 255.255.255.0` | `ip addr add 192.0.2.10/24 dev eth0` |
| `ifconfig eth0 mtu 1400` | `ip link set dev eth0 mtu 1400` |
| `ifconfig eth0 hw ether MAC` | `ip link set dev eth0 address MAC` |
| `route -n` | `ip route show` |
| `route add default gw 192.0.2.1` | `ip route add default via 192.0.2.1` |
| `arp -n` | `ip neigh show` |
| `arp -s 192.0.2.20 MAC` | `ip neigh add 192.0.2.20 lladdr MAC dev eth0` |
| `netstat -i` | `ip -s link` |
| `netstat -rn` | `ip route` |

`ss` replaces `netstat` for sockets. `ip` does not list listening ports.

## Practical examples

### Inspect a host quickly

```bash
ip -br link
ip -br addr
ip route
ip neigh
ip rule
```

### Configure a lab interface

```bash
sudo ip link set dev eth1 up
sudo ip addr add 192.0.2.10/24 dev eth1
sudo ip route add 198.51.100.0/24 via 192.0.2.1 dev eth1
ip route get 198.51.100.20
ping -c 2 192.0.2.1
```

### Confirm path selection before a packet capture

```bash
ip route get 203.0.113.10
ip -s link show dev eth0
sudo tcpdump -ni eth0 host 203.0.113.10
```

Use the interface returned by `ip route get` as the capture interface.

### Dual-stack check

```bash
ip -4 addr show up
ip -6 addr show up
ip -4 route
ip -6 route
ip route get 1.1.1.1
ip route get 2606:4700:4700::1111
```

### Recover from a bad temporary address

```bash
ip addr show dev eth0
sudo ip addr del 192.0.2.99/24 dev eth0
sudo ip addr add 192.0.2.10/24 dev eth0
```

If you are connected over SSH, keep a second session open or use a console before changing the management interface.

## Persistence

`ip` changes the running kernel state. They usually disappear after reboot unless a network manager writes them back.

Common persistent layers:

| System | Typical configuration |
|--------|------------------------|
| NetworkManager | `nmcli`, `/etc/NetworkManager/` |
| systemd-networkd | `/etc/systemd/network/*.network` |
| netplan | `/etc/netplan/*.yaml` |
| ifupdown | `/etc/network/interfaces` |
| RHEL-style ifcfg | `/etc/sysconfig/network-scripts/` |

After a temporary `ip` change, update the persistent configuration if the setting should survive reboot. Conversely, if NetworkManager or systemd-networkd is managing an interface, it may overwrite manual `ip` changes.

## Troubleshooting

| Symptom | What to check |
|---------|----------------|
| `RTNETLINK answers: Operation not permitted` | Run with `sudo`, or check capabilities |
| `Cannot find device "eth0"` | Confirm the name with `ip -br link`; predictable names are often `ens*` or `enp*` |
| Interface is `UP` but `NO-CARRIER` | Cable, peer, driver, or virtual link is down |
| Address added, but no connectivity | Check `ip route`, default gateway, and `ip route get` |
| Duplicate address or IPv6 `dadfailed` | Another host is using the address; inspect `ip -6 addr` |
| Route exists, traffic still fails | Check neighbour state with `ip neigh`, then capture with `tcpdump` |
| Changes vanish after reboot | Persist them in NetworkManager, networkd, or netplan |
| Manual changes keep reverting | A network manager is controlling the interface |
| SSH session drops after `flush` or `link set down` | Use console access and change one interface at a time |

Helpful diagnostic sequence:

```bash
ip -br link
ip -br addr
ip route
ip route get <destination>
ip neigh
ip -s link show dev <iface>
```

## Resources

- [ip(8) manual page](https://man7.org/linux/man-pages/man8/ip.8.html)
- [ip-link(8)](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [ip-address(8)](https://man7.org/linux/man-pages/man8/ip-address.8.html)
- [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html)
- [ip-neighbour(8)](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html)
- [ip-rule(8)](https://man7.org/linux/man-pages/man8/ip-rule.8.html)
- [ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html)
- [ip-monitor(8)](https://man7.org/linux/man-pages/man8/ip-monitor.8.html)
- [ip-tunnel(8)](https://man7.org/linux/man-pages/man8/ip-tunnel.8.html)
- [iproute2 upstream repository](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git)
