#!/bin/sh

set -eu

ARCH=$(uname -m)
export ARCH
export OUTPATH=./dist
export ADD_HOOKS="self-updater.hook"
export UPINFO="gh-releases-zsync|${GITHUB_REPOSITORY%/*}|${GITHUB_REPOSITORY#*/}|latest|*$ARCH.AppImage.zsync"
export DESKTOP=/usr/share/applications/ai.opencode.desktop.desktop
export ICON=/usr/share/icons/hicolor/256x256/apps/opencode.png
export DEPLOY_OPENGL=1
export DEPLOY_VULKAN=1
# avoid bundling /usr/share/opencode a second time; the icons are still needed
export DEPLOY_DATADIR=0

# Deploy dependencies
quick-sharun /usr/bin/opencode /usr/share/opencode/opencode-cli /usr/share/icons/hicolor
echo 'OPENCODE_DISABLE_AUTOUPDATE=1' >> ./AppDir/.env
cp -v /usr/share/opencode/opencode-cli.version ./AppDir/bin

cc -shared -fPIC -O2 -o ./AppDir/lib/sharun-preload/appdir-env.so appdir-env.c -ldl

# Turn AppDir into AppImage
quick-sharun --make-appimage
