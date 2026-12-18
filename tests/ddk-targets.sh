#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p module kernel build/out home/.ddk ddk ndk
cp "$root/build.sh" .
cp "$root/module/module.prop" module/
touch build/out/viola ndk/source.properties
export HOME="$PWD/home" DDK_ROOT="$PWD/ddk" ANDROID_NDK="$PWD/ndk"
export VIOLA_PYTHON=true DDK_RELEASE=20261202

ddk() {
	if [[ "$1" == list ]]; then
		read -r mode
		printf '%s\n' "$mode" >"$HOME/.ddk/mode"
		return
	fi
	[[ "$2" == --target ]]
	if [[ ! -f "$HOME/.ddk/source" ]]; then
		read -r choice
		printf '%s\n' "$choice" >"$HOME/.ddk/source"
	fi
	printf '%s %s\n' "$1" "$3" >>calls
	if [[ "$1" == build ]]; then
		touch kernel/yukizygisk.ko
	fi
}
export -f ddk

check_target() {
	local kmi="$1" expected="$2"
	bash ./build.sh kernel --skip-viola --no-strip -k "$kmi"
	test -f "build/out/lkm/${kmi}_yukizygisk.ko"
	bash ./build.sh clean -k "$kmi"
	diff -u <(printf 'build %s\nclean %s\n' "$expected" "$expected") calls
	: >calls
	mkdir -p build/out
	touch build/out/viola
}

touch "$HOME/.ddk/source"
check_target android16-6.12 android16-6.12 <<<local
check_target android17-6.18-kg5 android17-6.18-kg5
printf 'docker\n' >"$HOME/.ddk/mode"
check_target android17-6.18-kg6 android17-6.18-kg6-20261202
DDK_RELEASE=20990101 check_target android16-6.12 android16-6.12-20990101

rm "$HOME/.ddk/mode" "$HOME/.ddk/source"
DDK_ROOT="$PWD/absent" bash ./build.sh kernel --all-kmis --skip-viola --no-strip <<<2
[[ "$(<"$HOME/.ddk/source")" == 2 ]]
[[ "$(grep -c '^build ' calls)" == 9 && "$(grep -c '^clean ' calls)" == 9 ]]
grep -qx 'build android13-5.10-20261202' calls
