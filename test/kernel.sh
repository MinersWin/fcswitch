#!/bin/sh
# Test fcswitch with the FCoE initiator and the target of the kernel
#
# This loads kernel modules and changes the FC and SCSI devices of the machine:
# run it as root in a virtual machine, after "make".  It takes about a minute.
#
# Copyright (c) 2026 Moritz Mantel
# SPDX-License-Identifier: GPL-2.0-only
set -u
cd "$(dirname "$0")/.." || exit 1

san=examples/san.sh
log=/run/fcswitch-san/log
tmp=$(mktemp -d) || exit 1
trap 'rm -r "$tmp"' EXIT
failed=0

# The ports of examples/san.sh and a virtual port
initiator=2000020000000000
target1=2000020000000001
target2=2000020000000002
initiator2=2000020000000003     # a target as well, but it is not used as one
virtual=2000000000000010

ok() {                          # DESCRIPTION COMMAND...
    what=$1
    shift
    if "$@" > "$tmp/out" 2>&1; then
        echo "ok   $what"
    else
        echo "FAIL $what"
        uniq "$tmp/out" | sed 's/^/     /'
        failed=$((failed + 1))
    fi
}

soon() {                        # COMMAND...: wait until it succeeds
    n=0
    until "$@"; do
        n=$((n + 1))
        [ $n -lt 300 ] || return 1
        sleep 0.1
    done
}

sw() { ./fcswitch -c "$@"; }
logged_in() { sw logins | grep -q "$1 .*FCP"; }
rscns() { grep -c "RSCN to .*$1" $log; }
new_rscn() { [ "$(rscns "$1")" -gt "$2" ]; }

host() {                        # PORT_NAME -> /sys/class/fc_host/hostN
    h=$(grep -l "0x$1" /sys/class/fc_host/host*/port_name)
    echo "${h%/port_name}"
}

path() {                        # INITIATOR TARGET -> sdX
    h=$(host "$1")
    for r in /sys/class/fc_remote_ports/rport-"${h##*host}":*; do
        [ "$(cat "$r/port_name")" = "0x$2" ] &&
            ls "$r"/device/target*/*/block
    done
}

state() {                       # INITIATOR TARGET STATE
    [ "$(cat "/sys/block/$(path "$1" "$2")/device/state")" = "$3" ]
}

write_disk() {                  # write 32 MiB and compare after reading it back
    dd if=/dev/urandom of="$tmp/data" bs=1M count=32 status=none
    dd if="$tmp/data" of="/dev/$1" bs=1M oflag=direct status=none
    same_data "$1"
}

same_data() {
    dd if="/dev/$1" bs=1M count=32 iflag=direct status=none |
        cmp - "$tmp/data"
}

dropped() {                     # PORT -> number of frames
    sw ports | sed -n "s/^port $1 .* dropped //p"
}

drops() { [ "$(dropped "$1")" -gt "$2" ]; }
no_drops() { [ "$(dropped "$1")" = "$2" ]; }

restart_switch() {              # as after a crash: nobody tells the hosts
    kill -9 "$(cat /run/fcswitch-san/pid)"
    ./fcswitch sw0 sw1 sw2 sw3 >> $log 2>&1 &
    echo $! > /run/fcswitch-san/pid
}

refused() {                     # COMMAND...: fails and changes nothing
    ! "$@" && [ ! -e /run/fcswitch-san ]
}

inventory() {
    ls /sys/class/net /sys/class/fc_host /sys/block /run
    ls /sys/kernel/config/target
    cut -d ' ' -f 1 /proc/modules | grep -v sch_tbf | sort
    cat /proc/sys/net/core/netdev_max_backlog
}

inventory > "$tmp/before" 2>&1
ok "too many ports" refused $san up -p 256
ok "SAN with four ports" $san up -p 4 20:00:00:00:00:00:00:10 \
    20:00:02:00:00:00:00:03
ok "first path" soon state $initiator $target1 running
ok "second path" soon state $initiator $target2 running
ok "path of the second initiator" soon state $initiator2 $target1 running
ok "I/O on the first path" write_disk "$(path $initiator $target1)"
ok "same data on the second path" same_data "$(path $initiator $target2)"

echo "$virtual:$virtual" > "$(host $initiator)/vport_create"
ok "virtual port logs in" soon logged_in $virtual
ok "disk at the virtual port" soon state $virtual $target1 running
ok "its second path" soon state $virtual $target2 running
ok "I/O at the virtual port" write_disk "$(path $virtual $target1)"

load() {                        # I/O with many frames at once on both paths
    for d in "$(path $initiator $target1)" "$(path $initiator $target2)"; do
        for i in 0 1 2 3; do
            dd if="/dev/$d" of=/dev/null bs=4M count=8 iflag=direct skip=$i &
            dd if=/dev/zero of="/dev/$d" bs=4M count=4 oflag=direct seek=8 &
        done
    done
    wait
    ! sw ports | grep -v "^switch\|dropped 0$"
}
ok "no frame is dropped under load" load

before=$(rscns $virtual)
ok "create a zone" sw zone create one $virtual $target1
ok "RSCN for the virtual port" new_rscn $virtual "$before"
ok "target in no common zone" soon state $virtual $target2 blocked
ok "initiator in no zone" soon state $initiator $target1 blocked
ok "I/O in the zone" write_disk "$(path $virtual $target1)"
ok "delete the zone" sw zone delete one
ok "all paths are back" soon state $initiator $target1 running

ok "disable a port" sw port 1 disable
ok "path is lost" soon state $initiator $target1 blocked
ok "I/O on the other path" write_disk "$(path $initiator $target2)"
ok "enable the port" sw port 1 enable
ok "path comes back" soon state $initiator $target1 running

# The port of the second initiator is much too slow for the data that it reads.
# (Do not try this with a target: tcm_fc waits forever for lost write data.)
slow=$(path $initiator2 $target1)
echo 5 > "/sys/block/$slow/device/timeout"
before=$(dropped 3) before1=$(dropped 1)
tc qdisc add dev sw3 root tbf rate 1mbit burst 5000 limit 500000
dd if="/dev/$slow" of=/dev/null bs=4M count=1 iflag=direct 2>/dev/null &
sleep 0.5
ok "commands are answered while a port is slow" timeout 1 ./fcswitch -c ports
ok "I/O at another port" write_disk "$(path $initiator $target1)"
ok "the slow port drops frames" drops 3 "$before"
ok "the other port drops nothing" no_drops 1 "$before1"
tc qdisc del dev sw3 root
wait
ok "I/O at the port when it is fast again" same_data "$slow"

ip link set sw2 down
ok "link down" soon state $initiator $target2 blocked
ip link set sw2 up
ok "link up" soon state $initiator $target2 running

restart_switch
ok "virtual port logs in after a restart of the switch" soon logged_in $virtual
ok "paths come back" soon state $virtual $target2 running
ok "I/O after the restart" write_disk "$(path $virtual $target2)"

ok "take the SAN down" $san down
inventory > "$tmp/after" 2>&1
ok "nothing is left" diff "$tmp/before" "$tmp/after"

echo "$failed failed"
[ $failed = 0 ]
