"""Read-only vSphere SDK access via VMware's pyVmomi: a property-collector query and nothing else.

Agents name a managed object type and the property paths they want; the gateway returns the
values as JSON. No vSphere method can be invoked, so this cannot change the environment.
Works against vCenter and directly against ESXi hosts.
"""

from __future__ import annotations

import json
import re
import threading
from urllib.parse import urlsplit

from .devices import scrub_output

TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)*$")
PROP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*$")
MOREF_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
MAX_PROPERTIES = 64


class QueryRejected(ValueError):
    pass


def resolve_type(name: str):
    from pyVmomi import vim

    if not isinstance(name, str) or not TYPE_RE.match(name):
        raise QueryRejected("type must look like 'HostSystem' or 'dvs.VmwareDistributedVirtualSwitch'")
    obj = vim
    for part in name.split("."):
        obj = getattr(obj, part, None)
        if obj is None:
            raise QueryRejected(f"Unknown vSphere type {name!r}")
    if not (isinstance(obj, type) and issubclass(obj, vim.ManagedEntity)):
        raise QueryRejected(f"{name!r} is not a managed entity type (e.g. VirtualMachine, HostSystem)")
    return obj


def validate_properties(props) -> list[str]:
    if not isinstance(props, list) or not 1 <= len(props) <= MAX_PROPERTIES:
        raise QueryRejected(f"properties must be a list of 1-{MAX_PROPERTIES} property paths")
    for p in props:
        if not isinstance(p, str) or not PROP_RE.match(p):
            raise QueryRejected(f"Invalid property path {p!r}")
    return props


def _encoder():
    """pyVmomi's JSON encoder, except that references to other managed objects become
    'Type:moref' strings instead of being expanded (which would fetch more properties)."""
    from pyVmomi.VmomiJSONEncoder import VmomiJSONEncoder
    from pyVmomi.VmomiSupport import ManagedObject

    class Encoder(VmomiJSONEncoder):
        def default(self, obj):
            if isinstance(obj, ManagedObject):
                return f"{obj._wsdlName}:{obj._moId}"
            if isinstance(obj, type):
                return getattr(obj, "_wsdlName", obj.__name__)
            return super().default(obj)

    return Encoder


class VSphereGateway:
    def __init__(self, max_output_bytes: int, tls=None):
        from .tls import Pinning

        self.max_bytes = max_output_bytes
        self.tls = tls or Pinning(False)
        self._sessions: dict[str, tuple[str | None, object]] = {}  # device_id -> (updated_at, si)
        self._lock = threading.Lock()

    def _connect(self, device: dict, secrets: dict, timeout: int):
        from pyVim.connect import SmartConnect

        parts = urlsplit(device["base_url"])
        return SmartConnect(host=parts.hostname, port=parts.port or 443, user=device.get("username") or "",
                            pwd=secrets.get("password") or "",
                            sslContext=self.tls.url_context(device, device["base_url"]),
                            disableSslCertValidation=False, httpConnectionTimeout=timeout)

    def _si(self, device: dict, secrets: dict, timeout: int, fresh: bool = False):
        with self._lock:
            cached = self._sessions.get(device["id"])
            if cached and (fresh or cached[0] != device.get("updated_at")):
                self._disconnect(cached[1])
                cached = None
            if cached is None:
                cached = (device.get("updated_at"), self._connect(device, secrets, timeout))
                self._sessions[device["id"]] = cached
            return cached[1]

    @staticmethod
    def _disconnect(si) -> None:
        try:
            from pyVim.connect import Disconnect
            Disconnect(si)
        except Exception:  # noqa: BLE001
            pass

    def close_all(self) -> None:
        with self._lock:
            sessions, self._sessions = list(self._sessions.values()), {}
        for _, si in sessions:
            self._disconnect(si)

    def forget(self, device_id: str) -> None:
        with self._lock:
            cached = self._sessions.pop(device_id, None)
        if cached:
            self._disconnect(cached[1])

    def test(self, device: dict, secrets: dict, timeout: int = 15) -> tuple[bool, str]:
        si = self._si(device, secrets, timeout, fresh=True)
        return True, f"Connected to {si.content.about.fullName}"

    def query(self, device: dict, secrets: dict, type_name: str, properties, moref: str | None,
              limit: int, timeout: int) -> dict:
        from pyVmomi import vim

        obj_type = resolve_type(type_name)
        properties = validate_properties(properties)
        if moref is not None and not (isinstance(moref, str) and MOREF_RE.match(moref)):
            raise QueryRejected("moref must look like 'host-42' or 'vm-1001'")
        limit = max(1, min(int(limit), 5000))
        si = self._si(device, secrets, timeout)
        try:
            objects = self._retrieve(si, obj_type, properties, moref, limit)
        except vim.fault.NotAuthenticated:
            si = self._si(device, secrets, timeout, fresh=True)
            objects = self._retrieve(si, obj_type, properties, moref, limit)
        return self._serialise(objects, secrets)

    @staticmethod
    def _retrieve(si, obj_type, properties, moref, limit) -> list[dict]:
        from pyVmomi import vmodl

        PC = vmodl.query.PropertyCollector
        content = si.RetrieveContent()
        view = None
        if moref:
            obj_spec = PC.ObjectSpec(obj=obj_type(moref, si._stub), skip=False)
        else:
            view = content.viewManager.CreateContainerView(content.rootFolder, [obj_type], True)
            traverse = PC.TraversalSpec(name="view", path="view", skip=False, type=type(view))
            obj_spec = PC.ObjectSpec(obj=view, skip=True, selectSet=[traverse])
        spec = PC.FilterSpec(objectSet=[obj_spec], propSet=[PC.PropertySpec(type=obj_type, pathSet=properties)])
        pc = content.propertyCollector
        results: list[dict] = []
        try:
            page = pc.RetrievePropertiesEx([spec], PC.RetrieveOptions(maxObjects=min(limit, 500)))
            while page:
                for oc in page.objects:
                    results.append({
                        "moref": oc.obj._moId,
                        "type": oc.obj._wsdlName,
                        "properties": {p.name: p.val for p in (oc.propSet or [])},
                        "missing": [m.path for m in (oc.missingSet or [])],
                    })
                if len(results) >= limit or not page.token:
                    if page.token:
                        pc.CancelRetrievePropertiesEx(page.token)
                    break
                page = pc.ContinueRetrievePropertiesEx(page.token)
        finally:
            if view is not None:
                view.Destroy()
        return results[:limit]

    def _serialise(self, objects: list[dict], secrets: dict) -> dict:
        out, size, truncated = [], 0, False
        encoder = _encoder()
        for obj in objects:
            text = scrub_output(json.dumps(obj, cls=encoder), secrets)
            if size + len(text) > self.max_bytes:
                truncated = True
                break
            size += len(text)
            out.append(json.loads(text))
        return {"count": len(out), "objects": out, "truncated": truncated}
