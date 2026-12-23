#!/usr/bin/env bash
# Builds VenSniffer for 64-bit Windows on Linux: vensniffer.exe, the installer (.msi) and a
# portable .zip, all in the folder given as the first argument (default: dist/windows).
#
# Needs: rustup target add x86_64-pc-windows-gnu
#        apt install gcc-mingw-w64-x86-64 msitools wixl zip
#        the Npcap SDK from https://npcap.com/#download, unpacked, with its folder in NPCAP_SDK
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
out="$(mkdir -p "${1:-$root/dist/windows}" && cd "${1:-$root/dist/windows}" && pwd)"
sdk="${NPCAP_SDK:?set NPCAP_SDK to the folder of the Npcap SDK}"
target=x86_64-pc-windows-gnu
cd "$root"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# An import library that loads wpcap.dll on first use, so the program starts without Npcap
{
    printf 'LIBRARY wpcap.dll\nEXPORTS\n'
    x86_64-w64-mingw32-nm "$sdk/Lib/x64/wpcap.lib" 2>/dev/null | awk '$2 == "T" && $3 ~ /^[A-Za-z_]/ { print $3 }' | sort -u
} > "$work/wpcap.def"
mkdir "$work/lib"
x86_64-w64-mingw32-dlltool -m i386:x86-64 -d "$work/wpcap.def" -y "$work/lib/libwpcap.a"

export LIBPCAP_LIBDIR="$work/lib" LIBPCAP_VER=1.9.1
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
# no paths of the build machine in the program. The last rule that fits wins, so the widest is first
crates="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$root=/src/vensniffer --remap-path-prefix=$crates=/cargo"
export CFLAGS_x86_64_pc_windows_gnu="-ffile-prefix-map=$HOME=/build -ffile-prefix-map=$root=/src/vensniffer -ffile-prefix-map=$crates=/cargo"
export AWS_LC_SYS_PREBUILT_NASM=1
cargo build --release --target "$target"
cp "${CARGO_TARGET_DIR:-target}/$target/release/vensniffer.exe" "$out/vensniffer.exe"

# The dialogs of wixl with the pictures and the licence of VenSniffer
msi="$out/VenSniffer_${version}_x64.msi"
data="${WIXL_DATA:-$(ls -d /usr/share/wixl-*/ | tail -1)}"
art=resources/packaging/windows
cp -r "$data/ext" "$work/ext"
cp "$art/graphics/banner.bmp" "$work/ext/ui/bitmaps/bannrbmp.bmp"
cp "$art/graphics/dialog.bmp" "$work/ext/ui/bitmaps/dlgbmp.bmp"
cp "$art/EULA.rtf" "$work/ext/ui/License.rtf"
cp "$art/EULA.rtf" "$work/ext/License.rtf"
rm -f "$msi"
wixl --arch x64 --ext ui --extdir "$work/ext" -D Version="$version" -D Exe="$out/vensniffer.exe" -o "$msi" "$art/setup.wxs"
msibuild "$msi" \
    -q 'CREATE TABLE `Environment` (`Environment` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL LOCALIZABLE, `Value` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Environment`)' \
    -q "INSERT INTO \`Environment\` (\`Environment\`, \`Name\`, \`Value\`, \`Component_\`) VALUES ('PATH', '=-*PATH', '[~];[APPLICATIONFOLDER]', 'Path')" \
    -q "INSERT INTO \`InstallExecuteSequence\` (\`Action\`, \`Sequence\`) VALUES ('WriteEnvironmentStrings', 5200)" \
    -q "INSERT INTO \`InstallExecuteSequence\` (\`Action\`, \`Sequence\`) VALUES ('RemoveEnvironmentStrings', 3300)"

name="VenSniffer_${version}_x64_portable"
mkdir "$work/$name"
cp "$out/vensniffer.exe" "$work/$name/"
cp resources/packaging/LICENSE "$work/$name/LICENSE.txt"
rm -f "$out/$name.zip"
(cd "$work" && zip -q -9 -r -X "$out/$name.zip" "$name")
(cd "$out" && sha256sum "VenSniffer_${version}_x64.msi" "$name.zip")
