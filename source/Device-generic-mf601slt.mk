# Experimental profile: not flash-ready.
define Device/generic-mf601slt
	$(Device/msm8916)
	DEVICE_VENDOR := Generic
	DEVICE_MODEL := MF601SLT_CT_V01 (experimental)
	DEVICE_DTS := msm8916-generic-mf601slt
	SUPPORTED_DEVICES := mf601slt,generic
	FILESYSTEMS := squashfs
	# Stock /proc/partitions: 3817472 KiB = 7634944 sectors.
	GPT_TOT_SECTORS := 7634944
	GPT_RECOVERY := 0
	DEVICE_PACKAGES := msm89xx-scripts wpad-basic-wolfssl rmtfs uci-usb-gadget \
		block-mount f2fs-tools tar \
		msm-firmware-dumper reboot-edl qcom-carrier-autocfg \
		464xlat kmod-nat46 \
		diag-efs diag-logtool msm89xx-firmware-upgrade luci-app-update-notify luci-app-led-setup
endef
TARGET_DEVICES += generic-mf601slt
