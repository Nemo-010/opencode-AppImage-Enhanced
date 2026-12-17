#!/bin/sh

set -eu

ARCH=$(uname -m)
export ARCH
export OUTPATH=./dist
export ADD_HOOKS="self-updater.hook"
export UPINFO="gh-releases-zsync|${GITHUB_REPOSITORY%/*}|${GITHUB_REPOSITORY#*/}|latest|*$ARCH.AppImage.zsync"
export DEPLOY_OPENGL=1
export DEPLOY_VULKAN=1

# Deploy dependencies
quick-sharun ./usr/bin/opencode ./usr/share/opencode/opencode-cli
echo 'OPENCODE_DISABLE_AUTOUPDATE=1' >> ./AppDir/.env

cc -shared -fPIC -O2 -o ./AppDir/lib/appdir-env.so appdir-env.c -ldl
echo 'appdir-env.so' >> ./AppDir/.preload

# Turn AppDir into AppImage
quick-sharun --make-appimage
