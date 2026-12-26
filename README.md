# fcswitch

fcswitch is a small Fibre Channel switch in user space. With the software FCoE
stack of the Linux kernel it makes a complete SAN inside one machine, so you
can work with zoning, NPIV, targets and multipath without any Fibre Channel
hardware.

It is useful for learning and teaching how a fabric works, for testing
initiators, targets, multipath setups and failover scripts, and for automated
tests in a virtual machine.

fcswitch is for labs. It has no access control: every host at a port can log in
with any port name. The kernel modules it works with (`fcoe`, `tcm_fc`) do not
belong on a production system either. Use a virtual machine, or a machine that
nobody depends on.

## Quick start

You need Linux 4.20 or newer with the modules `fcoe` and `tcm_fc`. On Debian
they are in the package `linux-image-amd64`, but not in the cloud kernel. Run
everything here as root, in the directory of this repository:

```
apt install gcc make libc6-dev iproute2 kmod
make
examples/san.sh up
```

After about ten seconds you have a switch with two ports, an initiator and a
target with a RAM disk:

```
ID     Port Type  WWPN             WWNN             FC-4      RSCN Symbolic name
0a0100 0    N     2000020000000000 1000020000000000 FCP-IT    yes  fcoe v0.1 over fc0
0a0200 1    N     2000020000000001 1000020000000001 FCP-IT    yes  fcoe v0.1 over fc1
Switch log: /run/fcswitch-san/log
Disk: /dev/sda running
```

Use the disk like any other SCSI disk. This takes the SAN down again, together
with everything on the RAM disk:

```
examples/san.sh down
```

### Several paths, virtual ports and zones

With `-p` you get more ports. The first one is the initiator, all others are
targets for the same disk. Port names that follow the options are allowed to
use the disk as well:

```
examples/san.sh up -p 3 20:00:00:00:00:00:00:10
```

Create a virtual port with this name at the initiator. It logs in with NPIV and
gets SCSI devices of its own:

```
host=$(grep -l 0x2000020000000000 /sys/class/fc_host/host*/port_name)
echo 2000000000000010:2000000000000010 > ${host%/port_name}/vport_create
sleep 3
./fcswitch -c logins
```

Put the virtual port and the first target into a zone. All other paths are
blocked now, because their ports do not share a zone:

```
./fcswitch -c zone create disk1 2000000000000010 2000020000000001
sleep 1
grep . /sys/block/sd*/device/state
```

Delete the zone, and all paths come back. Then take a port down and up again to
see a failover:

```
./fcswitch -c zone delete disk1
./fcswitch -c port 1 disable
sleep 1
grep . /sys/block/sd*/device/state
./fcswitch -c port 1 enable
examples/san.sh down
```

While a path is blocked, the kernel holds back its I/O for 60 seconds. If you
use dm-multipath, set `fast_io_fail_tmo 5` in `/etc/multipath.conf`, and it
moves to another path after five seconds.

## Set up a SAN by hand

These are the steps behind the script, if you want something different. Install
the switch and its manual page first with `make install`.

The switch needs a network interface for each port. Here, the hosts are on the
same machine, at the other ends of veth pairs: `fc0` for an initiator and `fc1`
for a target.

```
modprobe -a veth fcoe tcm_fc target_core_mod
sysctl -w net.core.netdev_max_backlog=100000

for i in 0 1; do
  ip link add fc$i mtu 2500 address 02:00:00:00:00:0$i type veth \
     peer name sw$i mtu 2500 address 02:00:00:00:ff:0$i
  ip link set sw$i up; ip link set fc$i up
done

fcswitch sw0 sw1 > switch.log &
```

Create a RAM disk of 64 MiB and map it to the initiator. The kernel derives the
port names from the MAC addresses, so the target at `fc1` is
`20:00:02:00:00:00:00:01`:

```
C=/sys/kernel/config/target
mkdir -p $C/core/rd_mcp_0/disk1
echo rd_pages=16384 > $C/core/rd_mcp_0/disk1/control
echo 1 > $C/core/rd_mcp_0/disk1/enable

T=$C/fc/20:00:02:00:00:00:00:01/tpgt_1
mkdir -p $T/lun/lun_0
ln -s $C/core/rd_mcp_0/disk1 $T/lun/lun_0/disk1

for W in 20:00:02:00:00:00:00:00; do
  mkdir -p $T/acls/$W/lun_0
  ln -s $T/lun/lun_0 $T/acls/$W/lun_0/disk1
done
```

The target refuses port names without an entry in `acls`. Make all entries
before the initiators log in, also for virtual ports.

Now let the ports log in:

```
for i in 0 1; do
  echo fc$i > /sys/bus/fcoe/ctlr_create
  for c in /sys/class/net/fc$i/ctlr_*; do echo 1 > $c/enabled; done
done
```

After about five seconds, `fcswitch -c logins` shows both ports, and the disk
appears.

To take it down, stop the switch first, then delete the virtual ports
(`vport_delete`), and only then write the interfaces to
`/sys/bus/fcoe/ctlr_destroy`. The kernel can deadlock if ports are destroyed
while others are logging in. `down` in `examples/san.sh` shows all the steps.

## Options

`fcswitch [-v] [-s SOCKET] [-f CONFIG] [-k MS] [-w WWN] INTERFACE...`

| Option | Meaning |
| --- | --- |
| `-v` | also log all ELS requests, name server queries and failed transmissions |
| `-s SOCKET` | control socket, default `/run/fcswitch.sock` |
| `-f CONFIG` | run the commands in a file at the start, one per line |
| `-k MS` | interval of the FIP advertisements in milliseconds, at least 500, default 8000 |
| `-w WWN` | name of the switch, default `10:00:52:54:00:00:fc:01` |
| `-c COMMAND` | send a command to a running switch, see below |
| `-h` | show the synopsis |

The switch stays in the foreground and logs to the standard output: logins,
logouts, state change notifications (RSCN) and changes of the configuration.

## Commands

Send commands to a running switch with `fcswitch -c COMMAND`:

| Command | Effect |
| --- | --- |
| `ports` | list the switch ports |
| `logins` | list all logins with N_Port_ID, port name and symbolic name |
| `zones` | show the zoning and which members are logged in |
| `config` | show the zoning and all other settings as commands |
| `zone create NAME [WWPN...]` | create a zone, which may be empty at first |
| `zone add NAME WWPN...`, `zone remove NAME WWPN...` | change its members |
| `zone delete NAME` | delete a zone |
| `zone default permit`, `zone default deny` | whether all ports see each other while no zone exists (default: permit) |
| `port N disable`, `port N enable` | take a port down and up again |
| `port N reset` | log out the host at a port, which then logs in again |
| `npiv on`, `npiv off` | allow or refuse further virtual ports (default: on) |
| `npiv LIMIT` | allow NPIV with at most this number of virtual ports for each switch port, 0 to 255 |
| `verbose on`, `verbose off` | same as `-v` |

As soon as there is a zone, two ports see each other only if they share one.
Every change of the zoning or of a login sends an RSCN to the ports that are
affected and have registered for it.

The switch does not save its configuration. Write it to a file and start the
switch with this file to have the same settings again:

```
fcswitch -c config > switch.conf
fcswitch -f switch.conf sw0 sw1
```

The manual page fcswitch(8) has the details.

## Limits

An N_Port_ID has 24 bits: the domain `0a`, the number of the switch port plus
one, and the number of the NPIV login. `0a0102` is the second virtual port
behind switch port 0. This is enough for 255 switch ports with 255 virtual
ports each. There is no limit for zones and their members.

It is a single switch: no links to other switches, no management server, class 3
only, and one host for each port. Hosts have to log in with FIP; there is no
VLAN discovery. One thread copies all frames, so do not measure the performance
of anything with it.

The switch cannot tell a host to slow down. If a port takes its frames too
slowly, the switch drops what does not fit into the send buffer of this port,
and the initiator has to repeat the command after its timeout. The other ports
are not affected, and `ports` shows the number of dropped frames. Do not slow
down the port of a kernel target: it waits forever for write data that got lost,
and cannot log out any more.

fcswitch has only been used with the software initiator and target of the Linux
kernel. Nobody has tried it with converged network adapters, other operating
systems or hosts on a physical network.

## What the kernel does and what fcswitch adds

Linux has everything for the ends of a Fibre Channel link in software: `libfc`
speaks the protocol, `fcoe` sends the frames through an Ethernet interface and
`tcm_fc` connects them to the target of the kernel (LIO). What is missing is the
switch in the middle, the FCoE forwarder. The kernel can connect ports without
one (VN2VN mode), but then there is no fabric, and so no name server, zoning
or NPIV. fcswitch fills this gap.

## Tests

`make check` needs no privileges. It runs the switch against simulated hosts,
checks logins, name server, zoning and commands, and sends it malformed frames,
all with the address and undefined behaviour sanitizers of the compiler.

`test/kernel.sh` tests a real SAN with the kernel: I/O with checksums, NPIV,
zoning, lost ports, a slow port and a crash of the switch. Run `make` and then this script as
root in a virtual machine, for example with Debian 13 and `linux-image-amd64`.

## Used by

- The virtual Fibre Channel adapter of
  [qemu-ppc64](https://github.com/MinersWin/qemu-ppc64) was developed with this
  switch.
- [pve-npiv](https://github.com/MinersWin/pve-npiv) tests with it how a virtual
  machine on Proxmox VE gets its own port in the SAN.

## Licence

Copyright (c) 2026 Moritz Mantel

fcswitch is free software under the GNU General Public License, version 2 only.
The text is in [COPYING](COPYING). The names and values of the FIP constants
follow `include/scsi/fc/fc_fip.h` of the Linux kernel, Copyright 2008 Cisco
Systems, Inc.

Linux is a registered trademark of Linus Torvalds. This project is not
affiliated with or endorsed by him.
