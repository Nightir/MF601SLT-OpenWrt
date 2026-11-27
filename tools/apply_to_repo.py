#!/usr/bin/env python3
"""Integrate the draft MF601SLT board profile into an upstream checkout. NO FLASH."""
from pathlib import Path
import sys
import re
import subprocess

BASE = Path(__file__).resolve().parents[1]
if len(sys.argv) != 2:
    sys.exit("Usage: python3 tools/apply_to_repo.py /path/to/msm8916-openwrt")
repo = Path(sys.argv[1]).resolve()
mkfile = repo / "msm89xx/image/msm8916.mk"
patchfile = repo / "msm89xx/patches/801-arm64-dts-qcom-add-devices-makefile.patch"
diffconfig = repo / "diffconfigs/uf02"
buildyaml = repo / ".github/workflows/build.yml"
required = (mkfile, patchfile, diffconfig, buildyaml)
if not (repo / ".git").is_dir() or not all(p.is_file() for p in required):
    sys.exit("ERROR: upstream repository layout not recognized")
result = subprocess.run(["git", "status", "--porcelain"], cwd=repo,
                        capture_output=True, text=True, check=True)
if result.stdout.strip():
    sys.exit("ERROR: upstream checkout must be clean")
mk = mkfile.read_text()
p801 = patchfile.read_text()
dc = diffconfig.read_text()
by = buildyaml.read_text()
if "Device/generic-mf601slt" in mk or (repo / "diffconfigs/mf601slt").exists():
    sys.exit("ERROR: MF601SLT profile already present")
needle = "+dtb-$(CONFIG_ARCH_QCOM)\t+= msm8916-generic-mifid.dtb\n"
header = re.search(r"@@ -(\d+),(\d+) \+(\d+),(\d+) @@", p801)
choice = "          - mifid\n"
old = "CONFIG_TARGET_msm89xx_msm8916_DEVICE_generic-uf02=y"
if p801.count(needle) != 1 or header is None or by.count(choice) != 1 or dc.count(old) != 1:
    sys.exit("ERROR: upstream changed, manual review needed")
if not re.search(r"\nendif\s*$", mk):
    sys.exit("ERROR: msm8916.mk structure unexpected")
patches = repo / "msm89xx/patches"
used = {int(p.name[:3]) for p in patches.glob("8??-*.patch") if p.name[:3].isdigit()}
newid = next((i for i in range(880, 900) if i not in used), None)
if newid is None:
    sys.exit("ERROR: no free DTS patch number 880..899")
dts = (BASE / "source/msm8916-generic-mf601slt.dts").read_text()
device = (BASE / "source/Device-generic-mf601slt.mk").read_text()
if "define Device/generic-mf601slt" not in device:
    sys.exit("ERROR: invalid board profile")
dtslines = dts.splitlines()
dts_patch = ("--- /dev/null\n+++ b/arch/arm64/boot/dts/qcom/msm8916-generic-mf601slt.dts\n"
             f"@@ -0,0 +1,{len(dtslines)} @@\n"
             + "".join("+" + line + "\n" for line in dtslines))
newpatch = patches / f"{newid}-arm64-dts-qcom-add-msm8916-generic-mf601slt.patch"
new801 = p801.replace(needle, needle + "+dtb-$(CONFIG_ARCH_QCOM)\t+= msm8916-generic-mf601slt.dtb\n", 1)
newheader = f"@@ -{header[1]},{header[2]} +{header[3]},{int(header[4])+1} @@"
new801 = new801.replace(header[0], newheader, 1)
newmk = re.sub(r"\nendif\s*$", "\n" + device + "\nendif\n", mk)
newdc = dc.replace(old, "CONFIG_TARGET_msm89xx_msm8916_DEVICE_generic-mf601slt=y", 1)
newby = by.replace(choice, choice + "          - mf601slt\n", 1)
# Writes happen only after all validation checks above.
newpatch.write_text(dts_patch)
patchfile.write_text(new801)
mkfile.write_text(newmk)
(repo / "diffconfigs/mf601slt").write_text(newdc)
buildyaml.write_text(newby)
print("MF601SLT source profile integrated for CI. NO DEVICE FLASHING.")
