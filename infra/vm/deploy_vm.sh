#!/usr/bin/env bash
# Create the Azure VM that runs the whole application and the monitoring stack in Docker
# (trainer's v1.1 instruction: Ubuntu VM, Docker, everything in containers, continuously).
# Run in Azure Cloud Shell (Bash), from the repository root:
#
#   SSH_PUBLIC_KEY="ssh-ed25519 AAAA... you@pc" MY_IP=203.0.113.7 \
#     RG=Azure SUFFIX=maulic bash infra/vm/deploy_vm.sh
#
# SSH_PUBLIC_KEY: the public key from your PC (type $HOME\.ssh\id_ed25519.pub), so you can
#   reach the VM from your PC after this Cloud Shell session is gone.
# MY_IP: your PC's public IP (https://ifconfig.me): SSH, the UI and Grafana are open to it
#   only. The GitHub webhook (/webhooks/github) and /health are public over HTTPS.
# Creates (only if missing): NSG nsg-codeguard-<suffix>, public IP with a DNS name
# codeguard-<suffix>.<region>.cloudapp.azure.com, VM vm-codeguard-<suffix> (Ubuntu 24.04,
# Docker installed on first boot by cloud-init, repository cloned).
set -euo pipefail
RG=${RG:-Azure}
LOCATION=${LOCATION:-eastus}
SUFFIX=${SUFFIX:-maulic}
VM_SIZE=${VM_SIZE:-Standard_B2ms}     # 2 vCPU, 8 GB RAM: app (9) + monitoring (10) containers
DISK_GB=${DISK_GB:-64}
: "${SSH_PUBLIC_KEY:?set SSH_PUBLIC_KEY (the public key from your PC)}"
: "${MY_IP:?set MY_IP (the public IP of your PC, from https://ifconfig.me)}"
VM=vm-codeguard-$SUFFIX
NSG=nsg-codeguard-$SUFFIX
DNS=codeguard-$SUFFIX

step() { printf '\n== %s\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }

step "network security group $NSG"
exists az network nsg show -g "$RG" -n "$NSG" || az network nsg create -g "$RG" -n "$NSG" -l "$LOCATION" -o none
az network nsg rule create -g "$RG" --nsg-name "$NSG" -n ssh-from-my-ip --priority 100 \
  --access Allow --protocol Tcp --direction Inbound --source-address-prefixes "$MY_IP" \
  --destination-port-ranges 22 -o none
az network nsg rule create -g "$RG" --nsg-name "$NSG" -n https --priority 110 \
  --access Allow --protocol Tcp --direction Inbound --source-address-prefixes Internet \
  --destination-port-ranges 80 443 -o none
echo "  SSH from $MY_IP; 80/443 public (Caddy restricts the UI and Grafana to $MY_IP)"

step "virtual machine $VM ($VM_SIZE)"
if ! exists az vm show -g "$RG" -n "$VM"; then
  az vm create -g "$RG" -n "$VM" -l "$LOCATION" \
    --image Ubuntu2404 --size "$VM_SIZE" --os-disk-size-gb "$DISK_GB" \
    --admin-username azureuser --ssh-key-values "$SSH_PUBLIC_KEY" \
    --nsg "$NSG" --public-ip-sku Standard --public-ip-address-dns-name "$DNS" \
    --custom-data infra/vm/cloud-init.yaml -o none
fi
FQDN=$(az vm show -d -g "$RG" -n "$VM" --query fqdns -o tsv)

step "done"
cat <<MSG
VM:   $VM   ($FQDN)
Wait 2-3 minutes for first-boot setup, then from your PC (PowerShell):

  scp .env azureuser@$FQDN:codeguardian-capstone/.env
  ssh azureuser@$FQDN "cd codeguardian-capstone && CADDY_DOMAIN=$FQDN MY_IP=$MY_IP bash infra/vm/start.sh"

Then: UI https://$FQDN   Grafana https://$FQDN/grafana/
GitHub webhook URL: https://$FQDN/webhooks/github
Stop the VM when idle (keeps everything, stops compute cost):  az vm deallocate -g $RG -n $VM
MSG
