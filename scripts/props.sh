#!/bin/bash
for p in ro.product.model ro.build.fingerprint ro.build.version.security_patch \
  ro.boot.verifiedbootstate ro.boot.flash.locked ro.boot.vbmeta.device_state ro.boot.vbmeta.digest; do
  echo "$p=$(adb shell getprop $p)"
done | tee "$1_props.txt"
