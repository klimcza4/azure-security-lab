# Lab 1: Azure network baseline

**Date:** December 13, 2026
**Tools:** Azure portal, Azure Cloud Shell (PowerShell), Azure CLI, Network Watcher

## Goal

Build a small, private-by-default Azure network, restrict SSH to a single host with a network security group (NSG), then prove the rule order works by blocking and restoring access.

## Environment

| Item | Value |
|------|-------|
| Resource group | `rg-learning-lab` (Central US) |
| Virtual network | `vnet-lab`, 10.10.0.0/16 |
| Subnets | `snet-web` 10.10.1.0/24, `snet-app` 10.10.2.0/24 (both private: no default outbound access) |
| NSG | `nsg-web`, attached to `snet-web` |
| VM | `vm-web01`, Ubuntu 24.04 on Arm (`Standard_B2pts_v2`), private IP 10.10.1.4 |
| Guardrails | $20 monthly budget with alerts; VM auto-shutdown at 9 PM Central |

## Build steps

1. Turned on MFA, confirmed the subscription and tenant, and created a $20 budget with actual and forecast alerts **before** building anything.
2. Created the resource group and VNet in the portal, with two private subnets and Bastion, Firewall and DDoS Protection left off to avoid cost.
3. Created `nsg-web` and attached it to `snet-web`.
4. Switched to Cloud Shell (PowerShell) and allowed SSH from the Cloud Shell IP only:

```powershell
$myIp = (Invoke-RestMethod https://ifconfig.me/ip).Trim()
az network nsg rule create -g rg-learning-lab --nsg-name nsg-web `
  -n Allow-SSH-CloudShell --priority 110 --direction Inbound --access Allow `
  --protocol Tcp --source-address-prefixes "$myIp/32" --destination-port-ranges 22
```

5. Deployed the VM with no NIC-level NSG, so the subnet NSG is the only filter:

```powershell
$vm = az vm create -g rg-learning-lab -n vm-web01 `
  --image Canonical:ubuntu-24_04-lts:server-arm64:latest --size Standard_B2pts_v2 `
  --security-type Standard `
  --vnet-name vnet-lab --subnet snet-web --nsg "" `
  --public-ip-sku Standard `
  --admin-username azureuser --generate-ssh-keys | ConvertFrom-Json
az vm auto-shutdown -g rg-learning-lab -n vm-web01 --time 0300
```

## Verification

From inside the VM:

| Check | Result | Meaning |
|-------|--------|---------|
| `uname -m` | `aarch64` | Running on Arm |
| `ip -4 addr show eth0` | `10.10.1.4/24` | VM sees only its private IP; .1-.3 are reserved by Azure |
| `curl -s ifconfig.me` | VM's public IP | Outbound works through the VM's own public IP, even in a private subnet |

## NSG deny test

Added a deny rule above the allow rule, confirmed the block, identified the deciding rule, then restored access.

```powershell
az network nsg rule create -g rg-learning-lab --nsg-name nsg-web `
  -n Deny-SSH-Test --priority 100 --direction Inbound --access Deny `
  --protocol Tcp --source-address-prefixes "$myIp/32" --destination-port-ranges 22

az network watcher test-ip-flow -g rg-learning-lab --vm vm-web01 `
  --direction Inbound --protocol TCP `
  --local "10.10.1.4:22" --remote "$($myIp):50000"
```

| Step | Result |
|------|--------|
| SSH with deny at priority 100 | `Connection timed out` (NSG drops silently) |
| IP flow verify | `Access: Deny`, rule `Deny-SSH-Test` |
| Deny rule deleted, IP flow verify again | `Access: Allow`, rule `Allow-SSH-CloudShell` |
| SSH again | Connected |

## Problems hit and how I solved them

- **Priority 90 was rejected.** Custom NSG rules must use 100-4096. I moved the allow rule to 110 to make room. Lesson: number rules in gaps (100, 200, 300).
- **`Standard_B1s` deployment failed with no deployment record.** Pre-flight validation rejected it. `az vm list-skus` showed only Arm B-series sizes were available to this subscription in Central US, so I switched to `Standard_B2pts_v2` with an Arm64 image.
- **Resource providers not registered.** Registered `Microsoft.CloudShell` manually; the CLI registered `Microsoft.DevTestLab` automatically for auto-shutdown.

## Lessons learned

- Subnets in one VNet can reach each other by default (rule 65000), unlike VLANs. Segmentation has to be written into NSG rules.
- NSGs are stateful and match on the 5-tuple; the first match wins, lowest number first.
- Private subnets have no hidden internet path. Outbound access must be granted on purpose (public IP, NAT gateway or firewall).
- A timeout points to an NSG or firewall drop; "connection refused" means the traffic reached the host.
- Azure Resource Manager writes are idempotent: re-running a create with the same name updates in place.

## Cost

$0 for the network. The VM was deallocated after the lab and auto-shutdown is set as a backstop.
