#!/bin/bash
# Package a built PiNT.app as a disk image with an Applications shortcut, then
# mount it read-only and check that the app inside is still validly signed.
# Usage: make_dmg.sh path/to/PiNT.app path/to/output.dmg
set -euo pipefail

app=$1
output=$2
version=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$app/Contents/Info.plist")
work=$(mktemp -d)
mounted=""
cleanup() {
    [[ -z "$mounted" ]] || hdiutil detach "$work/mount" -force -quiet || true
    rm -rf "$work"
}
trap cleanup EXIT

mkdir "$work/image" "$work/mount"
ditto "$app" "$work/image/PiNT.app"
ln -s /Applications "$work/image/Applications"

# hdiutil can briefly report "Resource busy" on shared build machines.
for attempt in 1 2 3; do
    if hdiutil create -volname "PiNT $version" -srcfolder "$work/image" \
            -fs HFS+ -format UDZO -ov "$output"; then
        break
    fi
    [[ $attempt -lt 3 ]] || exit 1
    sleep 5
done

hdiutil verify -quiet "$output"
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$work/mount" "$output" >/dev/null
mounted=1
codesign --verify --deep --strict "$work/mount/PiNT.app"
[[ "$(readlink "$work/mount/Applications")" == /Applications ]]
echo "Built and checked $output (PiNT $version)"
