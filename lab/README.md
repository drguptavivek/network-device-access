# Lab: try the gateway without real hardware

Emulators for most device types the gateway supports, so you can try it (or test a change) on a laptop
or a home-lab box. They run on `127.0.0.1` only. The passwords in [lab.env](lab.env) protect nothing
real; never reuse them.

| Device | Emulator | Gateway device | Reached through |
|---|---|---|---|
| vCenter | VMware **vcsim** (govmomi), vCenter mode | `lab-vcenter` | vSphere API (pyVmomi), govc (changes allowed) |
| ESXi | VMware **vcsim** `-esx` | `lab-esxi` | vSphere API, govc (read-only) |
| Cisco IOS | **FakeNOS** `cisco_ios` | `lab-cisco` | SSH (Netmiko) |
| Arista EOS | **FakeNOS** `arista_eos` | `lab-arista` | SSH (Netmiko) |
| iLO / iDRAC style BMC | OpenStack **sushy-tools** (fake driver) | `lab-bmc` | Redfish (HTTPS) |
| Linux | any real host you have (optional) | `lab-linux` | SSH |

Not emulated: Proxmox VE, Hyper-V / Windows (WinRM), Aruba AOS-CX, Dell Unity, NetBox and vCenter's
REST API (vcsim implements only part of it). For those, use a spare real device or a nested VM.

## Run it

You need `uv`, `openssl` and the `vcsim` binary on your `PATH`. Get vcsim from the
[govmomi releases](https://github.com/vmware/govmomi/releases) (the `vcsim` archive for your platform),
or build it with Go:

```bash
git clone --depth 1 https://github.com/vmware/govmomi && (cd govmomi/vcsim && go build -o ~/.local/bin/vcsim .)
```

Then, with the gateway running:

```bash
lab/start.sh                           # emulators (FakeNOS and sushy-tools go into lab/.work/venv)
uv run python lab/register.py          # registers and tests the devices, prints an agent token
export GATEWAY_URL=... GATEWAY_TOKEN=...   # as printed
cgw devices
cgw vsphere lab-vcenter VirtualMachine name runtime.powerState
cgw govc lab-vcenter find / -type m                    # needs govc on the gateway (see ../README.md#govc)
cgw govc lab-vcenter vm.power -off DC0_H0_VM0          # allowed: lab-vcenter allows changes
cgw govc lab-esxi vm.power -off ha-host-vm             # refused: lab-esxi is read-only
cgw exec lab-cisco 'show ip interface brief' --parse
cgw request lab-bmc /redfish/v1/Systems
uv run python lab/special_chars.py --cli lab-cisco      # quoting / recovery test (add --linux ID)
lab/stop.sh
```

To include a Linux host, set `LAB_LINUX_HOST`, `LAB_LINUX_USER`, `LAB_LINUX_PASSWORD` (and
`LAB_LINUX_PORT`) before `register.py`. Use a read-only account.

Emulator quirks worth knowing:

* vcsim in vCenter mode splits the login at `@`, so `start.sh` gives it the bare name `ro`; you log in as
  `ro@vsphere.local`, as on a real vCenter.
* FakeNOS answers a fixed set of commands with canned output. Several, such as `show version`, work only
  after `enable`, and it has no `| include` filters. Anything else gets `% Invalid input`, which the
  gateway reports as `error_type: cli_error`.
* The sushy-tools BMC has no Redfish SessionService, so the gateway uses HTTP Basic authentication for
  it, as it does for any BMC without one.
