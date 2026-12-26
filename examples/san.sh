#!/bin/sh
# Build a small Fibre Channel SAN on this machine and take it down again
#
# The first switch port gets an initiator, all others get a target.  Every
# target offers the same RAM disk, so more than two ports give the initiator
# several paths to it.
#
# Copyright (c) 2026 Moritz Mantel
# SPDX-License-Identifier: GPL-2.0-only
set -u

usage() {
    cat <<EOF
usage: $0 up [-p PORTS] [-m MB] [WWPN...]
       $0 status
       $0 down

  -p PORTS  number of switch ports, 2 to 255 (default: 2)
  -m MB     size of the RAM disk (default: 64)
  WWPN      port names that may use the disk besides the initiator, for
            example of virtual ports: 20:00:00:00:00:00:00:10

Everything on the RAM disk is lost with "down".
EOF
    exit "$1"
}

state=/run/fcswitch-san         # what "down" has to undo
config=/sys/kernel/config
target=$config/target
modules="tcm_fc fcoe libfcoe libfc scsi_transport_fc target_core_user
    uio target_core_pscsi target_core_iblock target_core_file target_core_mod
    configfs sd_mod veth"

switch=$(dirname "$0")/../fcswitch
[ -x "$switch" ] || switch=fcswitch
switch=${FCSWITCH:-$switch}

die() {
    echo "$0: $*" >&2
    exit 1
}

# wait_for SECONDS COMMAND...
wait_for() {
    tries=$(($1 * 10))
    shift
    until "$@"; do
        tries=$((tries - 1))
        [ $tries -gt 0 ] || return 1
        sleep 0.1
    done
}

mac() { printf '02:00:00:00:%02x:%02x' "$1" "$2"; }

# The kernel makes the port name of an FCoE interface from its MAC address
wwpn() { echo "20:00:$(mac 0 "$1")"; }
plain() { echo "$1" | tr -d : | tr A-F a-f; }

logged_in() { "$switch" -c logins | grep -q "$(plain "$(wwpn "$1")") .*FCP"; }

# Block devices of the RAM disk, with all its paths
disks() {
    for d in /sys/block/sd*; do
        [ "$(cat "$d/device/model" 2>/dev/null)" = "fcswitch-san    " ] &&
            echo "${d##*/}"
    done
}

disks_found() { [ "$(disks | wc -l)" -ge $(($(cat $state/ports) - 1)) ]; }

in_use() {
    for d in $(disks); do
        for h in /sys/block/"$d"/holders/* /sys/block/"$d"/"$d"*/holders/*; do
            [ -e "$h" ] && echo "$d is used by ${h##*/}"
        done
        grep -h "^/dev/${d}[0-9 ]" /proc/mounts /proc/swaps |
            sed 's/^\([^ ]*\) *\([^ ]*\).*/\1 is mounted or swap space: \2/'
    done
}

allow() {                       # TPG WWPN
    mkdir -p "$1/acls/$2/lun_0" &&
        ln -s "$1/lun/lun_0" "$1/acls/$2/lun_0/disk"
}

up() {
    ports=2 mb=64
    while getopts p:m:h opt; do
        case $opt in
        p) ports=$OPTARG ;;
        m) mb=$OPTARG ;;
        h) usage 0 ;;
        *) usage 1 >&2 ;;
        esac
    done
    shift $((OPTIND - 1))
    { [ "$ports" -ge 2 ] && [ "$ports" -le 255 ]; } 2>/dev/null ||
        die "PORTS must be a number from 2 to 255"
    [ "$mb" -ge 1 ] 2>/dev/null || die "MB must be a number, at least 1"
    for w in "$@"; do
        echo "$w" | grep -Eqi '^([0-9a-f]{2}:){7}[0-9a-f]{2}$' ||
            die "$w: a port name looks like 20:00:00:00:00:00:00:10"
    done
    command -v "$switch" >/dev/null || die "no fcswitch found, run make first"
    [ ! -d $state ] || die "the SAN is up already"
    ! "$switch" -c ports >/dev/null 2>&1 || die "another switch is running"
    mkdir $state || exit

    echo "$ports" > $state/ports
    for m in $modules; do
        [ -d "/sys/module/$m" ] || echo "$m" >> $state/modules
    done
    cat /proc/sys/net/core/netdev_max_backlog > $state/backlog
    if build "$@"; then
        status
    else
        echo "$0: this did not work, cleaning up" >&2
        tail -n 5 $state/log >&2 2>/dev/null
        down
        exit 1
    fi
}

build() {
    modprobe -a veth fcoe tcm_fc target_core_mod || return
    if [ ! -d $target ]; then
        mount -t configfs configfs $config || return
        touch $state/configfs
    fi
    # Bursts of frames between the ports must not get lost
    [ "$(cat $state/backlog)" -ge 100000 ] ||
        echo 100000 > /proc/sys/net/core/netdev_max_backlog

    i=0 names=
    while [ $i -lt "$ports" ]; do
        ip link add fc$i mtu 2500 address "$(mac 0 $i)" type veth \
            peer name sw$i mtu 2500 address "$(mac 255 $i)" || return
        echo fc$i >> $state/links
        ip link set sw$i up && ip link set fc$i up || return
        names="$names sw$i"
        i=$((i + 1))
    done
    # shellcheck disable=SC2086 # one word for each port
    setsid "$switch" $names > $state/log 2>&1 &
    echo $! > $state/pid
    wait_for 5 [ -S /run/fcswitch.sock ] || return

    n=0
    while [ -e $target/core/rd_mcp_$n ]; do
        n=$((n + 1))
    done
    disk=$target/core/rd_mcp_$n/fcswitch-san
    mkdir -p "$disk" || return
    echo "$disk" > $state/disk
    echo "rd_pages=$((mb * 256))" > "$disk/control" &&
        echo 1 > "$disk/enable" &&
        echo fcswitch-san > "$disk/wwn/product_id" &&
        echo fc5a0001 > "$disk/wwn/vpd_unit_serial" || return

    i=1
    while [ $i -lt "$ports" ]; do
        # Without -p, so that this fails if somebody else has set up this target
        tpg=$target/fc/$(wwpn $i)/tpgt_1
        mkdir -p $target/fc && mkdir "${tpg%/*}" || return
        echo "$tpg" >> $state/tpgs
        mkdir "$tpg" "$tpg/lun/lun_0" && ln -s "$disk" "$tpg/lun/lun_0/disk" || return
        for w in "$(wwpn 0)" "$@"; do
            allow "$tpg" "$(echo "$w" | tr A-F a-f)" || return
        done
        i=$((i + 1))
    done

    # Targets first, so that the initiator finds them at its first login
    i=$((ports - 1))
    while [ $i -ge 0 ]; do
        echo fc$i > /sys/bus/fcoe/ctlr_create || return
        for c in /sys/class/net/"fc$i"/ctlr_*; do
            echo 1 > "$c/enabled" || return
        done
        [ $i -gt 1 ] || wait_for 30 logged_in $i || return
        i=$((i - 1))
    done
    wait_for 30 disks_found
}

status() {
    [ -d $state ] || die "the SAN is down"
    "$switch" -c ports
    "$switch" -c logins
    echo "Switch log: $state/log"
    for d in $(disks); do
        echo "Disk: /dev/$d $(cat "/sys/block/$d/device/state" 2>/dev/null)"
    done
}

down() {
    [ -d $state ] || die "the SAN is down"
    used=$(in_use)
    [ -z "$used" ] || die "$used"

    # The kernel can deadlock if ports are destroyed while others log in.  So
    # stop the switch first, wait for the logouts and delete virtual ports
    # before the ports that they belong to.
    pid=$(cat $state/pid 2>/dev/null)
    [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = fcswitch ] && kill "$pid" &&
        wait_for 5 [ ! -e /run/fcswitch.sock ]
    # A switch that crashed leaves its socket
    "$switch" -c ports >/dev/null 2>&1 || rm -f /run/fcswitch.sock
    wait_for 30 logged_out || echo "$0: some ports are still logged in" >&2
    sleep 0.5
    for v in $(ports_of vport); do
        echo 1 > "$v/vport_delete"
    done
    wait_for 30 no_vports || echo "$0: virtual ports are still there" >&2
    for l in $(cat $state/links 2>/dev/null); do
        no_ctlr "$l" || echo "$l" > /sys/bus/fcoe/ctlr_destroy
    done
    for l in $(cat $state/links 2>/dev/null); do
        wait_for 30 no_ctlr "$l" || echo "$0: $l is still in use" >&2
    done

    for t in $(cat $state/tpgs 2>/dev/null); do
        for a in "$t"/acls/*; do
            [ -d "$a" ] && rm -f "$a/lun_0/disk" && rmdir "$a/lun_0" "$a"
        done
        [ -d "$t/lun/lun_0" ] &&
            rm -f "$t/lun/lun_0/disk" && rmdir "$t/lun/lun_0"
        rmdir "$t" "$(dirname "$t")"
    done
    if [ -s $state/disk ]; then
        disk=$(cat $state/disk)
        [ -d "$disk" ] && rmdir "$disk" "$(dirname "$disk")"
    fi
    [ -s $state/tpgs ] && rmdir $target/fc 2>/dev/null
    for l in $(cat $state/links 2>/dev/null); do
        [ -d /sys/class/net/"$l" ] && ip link del "$l"
    done
    [ "$(cat /proc/sys/net/core/netdev_max_backlog)" = 100000 ] &&
        cat $state/backlog > /proc/sys/net/core/netdev_max_backlog
    [ -e $state/configfs ] && umount $config
    for m in $(cat $state/modules 2>/dev/null); do
        [ -d "/sys/module/$m" ] && rmmod "$m" 2>/dev/null
    done
    rm -r $state
}

no_ctlr() {
    for c in /sys/class/net/"$1"/ctlr_*; do
        [ ! -e "$c" ] || return 1
    done
}

# Virtual ports ("vport") or remote ports ("rport") of the SAN
ports_of() {
    for l in $(cat $state/links 2>/dev/null); do
        for h in /sys/class/net/"$l"/ctlr_*/host*; do
            find "$h" -path "*/fc_${1}s/$1-*" -prune 2>/dev/null
        done
    done
}

no_vports() { [ -z "$(ports_of vport)" ]; }

logged_out() {
    for r in $(ports_of rport); do
        [ "$(cat "$r/port_state" 2>/dev/null)" != Online ] || return 1
    done
}

[ $# -ge 1 ] || usage 1 >&2
command=$1
shift
case $command in
up | status | down)
    [ "$(id -u)" = 0 ] || die "this needs root"
    $command "$@"
    ;;
-h | --help | help) usage 0 ;;
*) usage 1 >&2 ;;
esac
