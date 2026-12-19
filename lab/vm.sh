#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d "$PWD/target/vm.XXXXXX")
trap 'rm -rf "$work"' EXIT
root="$work/root"
mkdir -p "$root"/{bin,dev,sys,proc,run,tmp}
kernel=$(uname -r)
if test -r "/boot/vmlinuz-$kernel";then
 cat "/boot/vmlinuz-$kernel" >"$work/linux"
else
 # The private output file must be owned by the unprivileged caller.
 # shellcheck disable=SC2024
 sudo -n cat "/boot/vmlinuz-$kernel" >"$work/linux"
fi
cp /usr/bin/busybox "$root/bin"
for file in /usr/sbin/ip /usr/sbin/nft /usr/bin/{setpriv,curl} target/debug/gateway; do
 dest="$root"
 if [[ "$file" == /usr/sbin/nft ]];then dest="$root/bin"; fi
 cp "$file" "$dest/"
 while read -r lib;do cp -L --parents "$lib" "$root/"; done < <(ldd "$file" |awk '/=> \//{print $3} $1 ~ /^\//{print $1}')
done
for name in nfnetlink nf_tables;do
 zstd -qd -c "/lib/modules/$kernel/kernel/net/netfilter/$name.ko.zst" >"$root/$name.ko"
done
cp -r target/static "$root/"
cp lab/guest-init "$root/init"
chmod +x "$root/init"
chmod -R a+rX "$root"
cp lab/guest-network "$root/"
zstd -qd -c "/lib/modules/$kernel/kernel/drivers/net/veth.ko.zst" >"$root/veth.ko"
cp lab/deny.nft "$root/"
(cd "$root";find . -print0 |cpio --null -o --format=newc --owner=0:0 --quiet |gzip -1 >"$work/initramfs")
timeout 90 qemu-system-x86_64 -machine accel=kvm:tcg -m 384M -smp 2 -nodefaults -display none -serial stdio -no-reboot -nic none -kernel "$work/linux" -initrd "$work/initramfs" -append 'console=ttyS0 quiet panic=1 gateway_lab=1' >"$work/serial" 2>&1 || { tail -18 "$work/serial";exit 1; }
tail -16 "$work/serial"
grep -q '^GUEST_DUAL_STACK_DENY_PASS' "$work/serial"
grep -q '^GUEST_PASS' "$work/serial"
