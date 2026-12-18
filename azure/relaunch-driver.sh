#!/usr/bin/env bash
set -euo pipefail
R=~/aegis/azure
echo "### build code bundle"; bash "$R/build-deploy.sh" >/dev/null
echo "### remount target (host uploads dir)"; bash "$R/runcmd.sh" "$R/reinstrument-target.sh"
echo "### instrument detection (auditd + FIM)"; bash "$R/runcmd.sh" "$R/instrument-detect.sh"
echo "### deploy aegis code"; bash "$R/runcmd.sh" "$R/deploy-remote.sh" | grep -E "signed pact|DEPLOY_DONE"
echo "### fill config"; bash "$R/runcmd.sh" "$R/fill-config.sh"
echo "### wire decrypted key"; bash "$R/decrypt-and-wire.sh"
echo "### compile check"; bash "$R/runcmd.sh" "$R/compile-check.sh"
echo "### restart live service"; bash "$R/runcmd.sh" "$R/install-live.sh"
echo "### DONE"
