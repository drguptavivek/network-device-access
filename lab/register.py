"""Register the lab emulators (and optionally a real Linux host) in a running gateway, test each one,
and issue an agent token for them. Lab use only.

    uv run python lab/register.py                 # asks for the admin passphrase
    LAB_LINUX_HOST=192.168.1.20 LAB_LINUX_USER=ro LAB_LINUX_PASSWORD=... uv run python lab/register.py

GATEWAY_URL defaults to http://127.0.0.1:8000. On a fresh gateway the passphrase you enter becomes the
master passphrase."""

import getpass
import os
import re
import shlex
from pathlib import Path

import httpx

URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000").rstrip("/")
ENV = {k: shlex.split(v)[0] for k, v in (line.split("=", 1) for line in
       (Path(__file__).parent / "lab.env").read_text().splitlines() if line and not line.startswith("#"))}

DEVICES = [
    dict(id="lab-vcenter", name="vCenter (vcsim)", host="127.0.0.1", device_type="vcenter",
         protocols=["vsphere", "govc"], allow_changes="on",  # the lab vCenter allows govc changes
         base_url="https://127.0.0.1:8989", username="ro@vsphere.local", password=ENV["LAB_VCENTER_PASSWORD"]),
    dict(id="lab-esxi", name="ESXi (vcsim)", host="127.0.0.1", device_type="esxi", protocols=["vsphere", "govc"],
         base_url="https://127.0.0.1:8990", username="root", password=ENV["LAB_ESXI_PASSWORD"]),
    dict(id="lab-cisco", name="Cisco IOS (FakeNOS)", host="127.0.0.1", device_type="cisco_ios", protocols=["ssh"],
         port="6001", username="ro", password=ENV["LAB_SWITCH_PASSWORD"]),
    dict(id="lab-arista", name="Arista EOS (FakeNOS)", host="127.0.0.1", device_type="switch", protocols=["ssh"],
         platform="arista_eos", port="6002", username="ro", password=ENV["LAB_SWITCH_PASSWORD"]),
    dict(id="lab-bmc", name="Redfish BMC (sushy-tools)", host="127.0.0.1", device_type="redfish_bmc",
         protocols=["https"], base_url="https://127.0.0.1:8443", username="admin", password=ENV["LAB_BMC_PASSWORD"]),
]
if os.environ.get("LAB_LINUX_HOST"):
    DEVICES.append(dict(id="lab-linux", name="Linux host", host=os.environ["LAB_LINUX_HOST"], device_type="linux",
                        protocols=["ssh"], port=os.environ.get("LAB_LINUX_PORT", "22"),
                        username=os.environ["LAB_LINUX_USER"], password=os.environ["LAB_LINUX_PASSWORD"]))


def main() -> None:
    c = httpx.Client(base_url=URL, headers={"Origin": URL}, follow_redirects=True, timeout=120)
    passphrase = os.environ.get("GATEWAY_ADMIN_PASSPHRASE") or getpass.getpass("Gateway admin passphrase: ")
    initialized = c.get("/api/status").json()["initialized"]
    c.post("/unlock" if initialized else "/setup", data={"passphrase": passphrase, "confirm": passphrase})
    page = c.get("/admin/tokens")
    if "/unlock" in str(page.url):
        raise SystemExit("Wrong passphrase")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    existing = c.get("/admin/devices").text
    for d in DEVICES:
        target = f"/admin/devices/{d['id']}" if f"/admin/devices/{d['id']}/" in existing else "/admin/devices"
        r = c.post(target, data={"csrf": csrf, "enabled": "on", **d})
        errors = re.findall(r'class="error"[^>]*>([^<]+)', r.text)
        t = c.post(f"/admin/devices/{d['id']}/test", data={"csrf": csrf}, headers={"HX-Request": "true"})
        result = " ".join(re.sub(r"<[^>]+>", " ", t.text).split()).replace("&#39;", "'").replace("&gt;", ">")
        print(f"{d['id']:<12} {errors[0] if errors else result}")
    r = c.post("/admin/tokens", data={"csrf": csrf, "name": "lab", "ttl_minutes": 480,
                                     "device_ids": [d["id"] for d in DEVICES]})
    token = re.search(r"GATEWAY_TOKEN=(cgw_[A-Za-z0-9_-]+)", r.text).group(1)
    print(f"\nAgent token for the lab devices (8 hours):\n  export GATEWAY_URL={URL}\n  export GATEWAY_TOKEN={token}")


if __name__ == "__main__":
    main()
