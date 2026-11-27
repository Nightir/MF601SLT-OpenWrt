#!/usr/bin/env python3
"""Modify ONLY a disposable upstream checkout for a RAM diagnostic build."""
from pathlib import Path
import re
import sys

repo = Path(sys.argv[1]).resolve()
mk = repo / "msm89xx/image/msm8916.mk"
cfg = repo / "diffconfigs/mf601slt"
patches = list((repo / "msm89xx/patches").glob("*-arm64-dts-qcom-add-msm8916-generic-mf601slt.patch"))
assert len(patches) == 1
p = patches[0]
dts = p.read_text()
extra = """
/* RAM probe only: do not expose eMMC or start radio processors. */
&sdhc_1 { status = "disabled"; };
&sdhc_2 { status = "disabled"; };
&mpss { status = "disabled"; };
&wcnss { status = "disabled"; };
&bam_dmux { status = "disabled"; };
&bam_dmux_dma { status = "disabled"; };
&venus { status = "disabled"; };
&{/leds} { status = "disabled"; };
&{/gpio-keys} { status = "disabled"; };
"""
lines = extra.splitlines()
h = re.search(r"@@ -0,0 \+1,(\d+) @@", dts)
assert h
dts = dts.replace(h.group(0), f"@@ -0,0 +1,{int(h[1])+len(lines)} @@", 1)
p.write_text(dts + "".join("+" + line + "\n" for line in lines))

s = mk.read_text()
pattern = r"(define Device/generic-mf601slt\n)(.*?)(\nendef)"
m = re.search(pattern, s, re.S)
assert m
body = m[2] + """
	# RAM diagnostic only: no migration/flash artifacts.
	CMDLINE := "earlycon console=ttyMSM0,115200 rdinit=/init"
	KERNEL_INITRAMFS := kernel-bin | gzip | append-dtb | aboot-img
	KERNEL_INITRAMFS_SUFFIX := -boot.img
	IMAGES :=
	ARTIFACTS :="""
mk.write_text(s[:m.start()] + m[1] + body + m[3] + s[m.end():])

c = cfg.read_text()
assert "CONFIG_TARGET_ROOTFS_INITRAMFS=" not in c
cfg.write_text(c.rstrip() + """
CONFIG_TARGET_ROOTFS_INITRAMFS=y
CONFIG_TARGET_INITRAMFS_COMPRESSION_XZ=y
CONFIG_TARGET_INITRAMFS_FORCE=y
""")

# OpenWrt's Kernel/CompileImage/Initramfs copies this file as /init.
# Override that path in the disposable upstream overlay, not normal firmware.
init = repo / "openwrt-overlay/target/linux/generic/other-files/init"
init.parent.mkdir(parents=True, exist_ok=True)
assert not init.exists(), "Unexpected upstream init override; review manually"
init.write_text(r'''#!/bin/sh
# MF601SLT_RAM_PROBE_V1 -- never start procd, mount_root, rmtfs, or hotplug.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /sys/kernel/config
mount -t configfs configfs /sys/kernel/config
report() {
    echo MF601SLT_RAM_PROBE_V1
    uname -a
    cat /proc/cmdline
    tr '\000' '\n' < /proc/device-tree/model
    cat /proc/partitions
    head -n 8 /proc/meminfo
    echo "NO FLASH; normal OpenWrt services not started"
}
usb_setup() {
    g=/sys/kernel/config/usb_gadget/mf601slt_probe
    mkdir "$g" || return 1
    echo 0x1d6b > "$g/idVendor" || return 1
    echo 0x0104 > "$g/idProduct" || return 1
    echo 0x02 > "$g/bDeviceClass" || return 1
    mkdir "$g/strings/0x409" || return 1
    echo "MF601SLT RAM probe" > "$g/strings/0x409/product" || return 1
    echo "OpenWrt diagnostic" > "$g/strings/0x409/manufacturer" || return 1
    mkdir "$g/configs/c.1" "$g/functions/acm.usb0" || return 1
    ln -s "$g/functions/acm.usb0" "$g/configs/c.1/acm.usb0" || return 1
    for udc in /sys/class/udc/*; do
        [ -e "$udc" ] || continue
        basename "$udc" > "$g/UDC" && return 0
    done
    return 1
}
report
# If a storage controller unexpectedly appears, do not offer any service.
if [ -e /sys/block/mmcblk0 ] || [ -e /sys/block/mmcblk1 ]; then
    echo "UNEXPECTED MMC: STOP"
    while :; do sleep 30; done
fi
# Diagnostic output only, no interactive shell, no disk access.
usb_setup || echo "USB ACM setup failed; UART diagnostic only"
while :; do
    if [ -c /dev/ttyGS0 ]; then
        report > /dev/ttyGS0
    fi
    sleep 5
done
''')
init.chmod(0o755)
print("RAM probe draft integrated into disposable checkout; no flash.")
