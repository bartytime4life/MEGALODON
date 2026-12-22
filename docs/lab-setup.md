# Building the isolated lab

**Status: guide only, December 15, 2026.** No lab built from this guide has
produced a receipt yet. It describes how an owner can build an isolated
virtual-machine lab for the [lab scenario tools](lab-scenarios.md) on their
own hardware. Following it does not create the owner authorization that
[M06](lab-gateway-response.md) requires; you record that yourself.

## What you are building

Three small virtual machines on a private virtual network that has **no
route to your home network, the internet, or the computer hosting the
VMs**:

| VM | Lab address | Role |
| --- | --- | --- |
| `lab-attacker` | 10.77.0.10 | Runs `tools/lab_runner.py execute` for scan and SYN cases |
| `lab-client` | 10.77.0.11 | Runs connection and DNS cases |
| `lab-target` | 10.77.0.20 and 10.77.0.53 | Target services, a lab DNS resolver, the packet capture and MEGALODON |

The target VM is also the sensor. Every scenario sends to a target or the
resolver, so a capture on that VM sees the whole run without mirroring
ports on a virtual switch.

To try an AI agent with [guardian requests](guardian-connection.md), add a
fourth VM, `lab-guardian` at 10.77.0.30, that runs only the agent and its
local model. It needs far more memory than the others, and a graphics card for
most models.

These addresses match
[`lab-config.example.json`](../contracts/lab-scenarios/v1/lab-config.example.json).
Cases with more sources than you have VMs (for example
`syn-distributed-25x6`) are refused by `plan` with `ADDRESS_NOT_MAPPED` or
`ADDRESS_COLLISION_IN_CASE`; that is intended. The runner never fakes
source addresses.

**Which computer:** not a machine that anything on the internet can reach.
If a website or tunnel reaches a model or service on a computer, build the
lab on a different one.

**Size:** each VM needs about 1 CPU, 1–2 GB RAM and 15 GB disk. Ubuntu
Server 24.04 LTS works for all three.

## 1. Create the VMs while they still have internet

Install the operating system and every package first, then cut the
network. Give each VM one ordinary NAT adapter for now.

On every VM:

```bash
sudo apt update && sudo apt install -y python3 git tcpdump
git clone https://github.com/bartytime4life/MEGALODON.git ~/MEGALODON
```

On `lab-attacker` also: `sudo apt install -y hping3` (needed for SYN-only
cases).

On `lab-target` also: `sudo apt install -y dnsmasq nginx socat`, then
install MEGALODON as [INSTALL.md](../INSTALL.md) describes.

Take a snapshot of each VM named `base-online`.

## 2. Move every VM onto a private network

Remove the NAT adapter and attach the VM to a network that only the lab
VMs share. Pick the section for your hypervisor.

### VirtualBox

Use **Internal Network**, not Host-only, NAT or Bridged. An internal network
connects only the VMs attached to it; the host has no address on it.

```bash
for vm in lab-attacker lab-client lab-target; do
  VBoxManage modifyvm "$vm" --nic1 intnet --intnet1 megalodon-lab --nic2 none
done
```

([VirtualBox networking modes](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/networkingdetails.html))

### Hyper-V (Windows)

Create a **Private** switch. A private switch connects only the VMs on it;
the Windows host has no adapter on it (an Internal switch would add one).

```powershell
New-VMSwitch -Name megalodon-lab -SwitchType Private
foreach ($vm in "lab-attacker","lab-client","lab-target") {
  Get-VMNetworkAdapter -VMName $vm | Remove-VMNetworkAdapter
  Add-VMNetworkAdapter -VMName $vm -SwitchName megalodon-lab
}
```

([New-VMSwitch](https://learn.microsoft.com/powershell/module/hyper-v/new-vmswitch))

### KVM / libvirt (Linux)

Define a network with **no `<forward>` and no `<ip>` element**. Without
`<forward>` nothing is routed out; without `<ip>` the host gets no address
on the bridge.

```bash
cat > megalodon-lab.xml <<'XML'
<network>
  <name>megalodon-lab</name>
  <bridge name="virbr-mlab" stp="on" delay="0"/>
</network>
XML
virsh net-define megalodon-lab.xml && virsh net-start megalodon-lab
# then in each VM's definition, point its only interface at network 'megalodon-lab'
```

([libvirt network XML](https://www.libvirt.org/formatnetwork.html))

## 3. Give each VM its lab address

There is no DHCP on the lab network. On each VM, edit
`/etc/netplan/01-lab.yaml` (the interface name may differ; check `ip link`),
then `sudo netplan apply`:

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: false
      addresses: [10.77.0.10/24]   # .11 on lab-client; [10.77.0.20/24, 10.77.0.53/24] on lab-target
```

Leave out `routes` and `nameservers`: the VMs must have no default route.

On `lab-target`, make dnsmasq answer only on the lab and only for itself:

```bash
printf 'listen-address=10.77.0.53\nbind-interfaces\nno-resolv\naddress=/lab.test/10.77.0.20\n' \
  | sudo tee /etc/dnsmasq.d/lab.conf && sudo systemctl restart dnsmasq
```

Connection cases need something listening on every port they connect to,
or their sends are recorded as `no_connection` and the run is refused when
the case is built. nginx already listens on 80. For the other ports the
scenarios use (25, 143, 443, 587, 993), start plain TCP listeners on
`lab-target` before a run:

```bash
for port in 25 143 443 587 993; do
  sudo socat TCP-LISTEN:$port,bind=10.77.0.20,fork,reuseaddr /dev/null &
done
```

## 4. Prove the lab is isolated

Run these on **every** VM and keep the output with your lab notes. Do not
send any scenario until all of them pass.

| Check | Command | Must show |
| --- | --- | --- |
| No default route | `ip route` | Only `10.77.0.0/24`, no `default` line |
| No internet | `ping -c 2 -W 2 1.1.1.1` | `Network is unreachable` or 100% loss |
| No home network | `ping -c 2 -W 2 192.168.1.1` (your router's address) | Unreachable or 100% loss |
| Lab reachable | `ping -c 2 10.77.0.20` | Replies |

From a computer on your home network, `ping 10.77.0.20` must also fail.

Take a snapshot of each VM named `lab-isolated`. Revert to it after any run
you are unsure about.

## 5. Record your authorization

On `lab-attacker` and `lab-client`, copy the example lab config and add who
authorized the lab, when, and what it covers. The runner refuses to send
without it.

```bash
cp ~/MEGALODON/contracts/lab-scenarios/v1/lab-config.example.json ~/lab.json
python3 - <<'PY'
import json, pathlib
path = pathlib.Path.home() / "lab.json"
config = json.loads(path.read_text())
config["lab_id"] = "home-isolated-lab"
config["owner_authorization"] = {"by": "YOUR NAME", "date": "2026-12-20",
    "statement": "My own isolated VM lab on 10.77.0.0/24, with no route to any other network."}
path.write_text(json.dumps(config, indent=2))
PY
```

The config file must be byte-identical on every VM (the runner pins its
digest), so copy it rather than editing each one separately.

## 6. Run one case end to end

The example uses `scan-30-ports-every-5s`, a slow scan the current rule
misses in the synthetic sweep.

1. **Plan** (on `lab-attacker`; no traffic):

   ```bash
   cd ~/MEGALODON
   python3 tools/lab_runner.py plan contracts/lab-scenarios/v1/edge-sweep.json ~/lab.json \
     scan-30-ports-every-5s ~/runs/scan-5s
   ```

   Write down the `labels_sha256` it prints, somewhere off the lab.

2. **Start the capture** (on `lab-target`), a few minutes before the start time:

   ```bash
   sudo tcpdump -i enp0s3 -w ~/scan-5s.pcap
   ```

3. **Send** (on `lab-attacker`), with a start time a few minutes ahead:

   ```bash
   sudo python3 tools/lab_runner.py execute ~/runs/scan-5s ~/lab.json --source 10.77.0.10 \
     --i-own-this-lab --labels-sha256 DIGEST --start-at 2026-12-20T18:00:00Z
   ```

   Cases with sources on `lab-client` need the same run directory copied
   there and the same command with `--source 10.77.0.11` and the same
   `--start-at`. Keep the VM clocks in sync before the run.

4. **Stop the capture** with Ctrl-C about 20 seconds after the last send.
   Note the `packets dropped by kernel` line tcpdump prints.

5. **Build the case** (on `lab-target`, after copying the run directory and
   every `sent-*.jsonl` into it):

   ```bash
   python3 tools/lab_capture_case.py ~/runs/scan-5s ~/scan-5s.pcap ~/lab.json ~/lab-corpus \
     --labels-sha256 DIGEST --dropped 0 --drop-basis "tcpdump: 0 packets dropped by kernel"
   ```

6. **Score it:**

   ```bash
   mkdir -p ~/megalodon-receipts
   megalodon-evaluate accuracy-receipt --corpus ~/lab-corpus \
     --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')" \
     --out ~/megalodon-receipts
   ```

The receipt's origin is `owner_authorized_real`. Compare it with the
synthetic sweep result for the same case in [lab scenarios](lab-scenarios.md).

## What to keep and what to publish

* Keep the run directory, the pcap, the lab config and the isolation check
  output together. The receipt names their digests.
* Publish only receipts and summaries. Lab captures contain only lab
  addresses, but review them before sharing anyway.
* Never commit lab configs with real names, captures, or anything from
  your home network to this repository.

## Limits

* Each source address needs its own VM; distributed cases need more VMs.
* Timing across VMs depends on their clock sync and on `sleep` scheduling;
  the sent logs record what actually happened.
* Virtual NICs do not behave exactly like physical networks. A lab receipt
  says how MEGALODON did on this lab, not on your home network.
