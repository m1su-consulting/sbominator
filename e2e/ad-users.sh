#!/usr/bin/env bash
# Users and groups in the test Active Directory. Runs once after Samba starts.
set -u
until samba-tool user list >/dev/null 2>&1; do sleep 2; done
if samba-tool user show erik >/dev/null 2>&1; then exit 0; fi
B="DC=demo,DC=example"
samba-tool ou create "OU=SBOM,$B"
samba-tool ou create "OU=Users,OU=SBOM,$B"
samba-tool ou create "OU=Groups,OU=SBOM,$B"
samba-tool ou create "OU=Service,OU=SBOM,$B"
for g in "SBOM Owners" "SBOM Admins" "SBOM Reporters" "AppSec" "Other Team"; do
  samba-tool group add "$g" --groupou="OU=Groups,OU=SBOM"
done
samba-tool user create svc-sbominator 'E2e-Service-Pass-1' --userou="OU=Service,OU=SBOM"
for u in erik frida gustav helga; do samba-tool user create "$u" 'E2e-User-Pass-1' --userou="OU=Users,OU=SBOM"; done
samba-tool group addmembers "SBOM Owners" AppSec,helga   # AppSec is nested in SBOM Owners
samba-tool group addmembers AppSec erik
samba-tool group addmembers "SBOM Admins" frida
samba-tool group addmembers "Other Team" gustav
samba-tool user disable helga
touch /tmp/ad-ready
echo "[ad] test users and groups created"
