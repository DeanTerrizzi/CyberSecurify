---
id: containers-and-kubernetes
title: Containers and Kubernetes Security
summary: What container isolation really provides, building safe images, the Kubernetes attack surface, Pod Security Standards and admission control.
minutes: 20
xp: 120
tags: containers, kubernetes, docker, cloud native, pod security
---

Containers package an application with its dependencies, and Kubernetes runs them at scale. Both are now standard infrastructure, so attackers target them routinely: exposed dashboards and API servers, vulnerable images, and over-privileged pods that let a compromised app take over the node.

## What a container is (and isn't)

A container is an ordinary process isolated with Linux **namespaces** (its own view of processes, network and filesystem) and limited by **cgroups**, **capabilities** and **seccomp** filters. All containers on a host **share its kernel**, so a kernel exploit or a dangerous configuration can break out. Containers are a packaging and isolation convenience, not a strong security boundary like a virtual machine. Untrusted multi-tenant workloads need stronger isolation (sandboxed runtimes such as gVisor, or microVMs).

## Building safe images

- Start from **minimal base images** (distroless or slim), so there's less to patch and less for an attacker to use.
- **Scan** images for vulnerable packages in CI and in the registry; rebuild often.
- **Never bake secrets into layers**: anything in a layer can be extracted, even if a later layer deletes it.
- **Pin and sign** images (by digest, with signatures verified at deploy time).
- Run as a **non-root user**, with a read-only root filesystem.

## The Kubernetes attack surface

- The **API server** is the crown jewel: whoever controls it controls the cluster. Never expose it or the kubelet to the internet without strong authentication.
- **RBAC**: watch for broad roles, especially permissions to create pods, read secrets, or `escalate`/`bind`/`impersonate`.
- **Service account tokens** are mounted into pods by default; a compromised pod can use them against the API server. Disable automounting where it isn't needed.
- **Secrets** are only base64-encoded by default, not encrypted; enable encryption at rest and restrict who can read them.
- **Network policies**: by default every pod can talk to every other pod. Add default-deny policies.

## Pod Security Standards

Kubernetes defines three profiles, enforced per namespace by Pod Security Admission:

- **Privileged**: unrestricted (only for trusted system components).
- **Baseline**: blocks known privilege escalations, such as privileged containers, host namespaces and hostPath volumes.
- **Restricted**: hardened best practice: non-root, no privilege escalation, all capabilities dropped, seccomp on.

Admission controllers such as OPA Gatekeeper or Kyverno enforce custom rules; runtime tools such as Falco detect suspicious behaviour (a shell spawning in a container, reads of sensitive files).

:::exercise
id: pod-violations
title: Audit a pod spec
--- prompt
Write `violations(pod)` for a simplified pod spec (dicts as in Kubernetes YAML). Return a sorted list of strings:

- `"pod: hostNetwork"` / `"pod: hostPID"` if those are `True`; `"pod: hostPath <volume name>"` for each hostPath volume;
- for each container `<name>`: `"<name>: privileged"` if `securityContext.privileged` is true; `"<name>: runAsNonRoot"` unless `runAsNonRoot` is true in the container's securityContext **or**, if the container doesn't set it, the pod's; `"<name>: allowPrivilegeEscalation"` unless the container sets it to `False`; `"<name>: capabilities"` unless `capabilities.drop` includes `"ALL"`; `"<name>: image tag"` if the image has no tag or uses `latest` (a `@sha256:` digest counts as pinned).
--- starter
def violations(pod: dict) -> list:
    pass
--- solution
def _image_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[1] == "latest"

def violations(pod: dict) -> list:
    out = []
    if pod.get("hostNetwork"):
        out.append("pod: hostNetwork")
    if pod.get("hostPID"):
        out.append("pod: hostPID")
    for v in pod.get("volumes", []):
        if "hostPath" in v:
            out.append(f'pod: hostPath {v["name"]}')
    pod_sc = pod.get("securityContext", {})
    for c in pod.get("containers", []):
        sc = c.get("securityContext", {})
        name = c["name"]
        if sc.get("privileged"):
            out.append(f"{name}: privileged")
        non_root = sc["runAsNonRoot"] if "runAsNonRoot" in sc else pod_sc.get("runAsNonRoot", False)
        if non_root is not True:
            out.append(f"{name}: runAsNonRoot")
        if sc.get("allowPrivilegeEscalation") is not False:
            out.append(f"{name}: allowPrivilegeEscalation")
        if "ALL" not in sc.get("capabilities", {}).get("drop", []):
            out.append(f"{name}: capabilities")
        if _image_unpinned(c.get("image", "")):
            out.append(f"{name}: image tag")
    return sorted(out)
--- tests
good = {
    "securityContext": {"runAsNonRoot": True},
    "containers": [{"name": "api", "image": "registry.larkspur.example/api:2.4.1", "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}],
}
assert violations(good) == [], "Pod-level runAsNonRoot applies to the container"
bad = {
    "hostNetwork": True,
    "volumes": [{"name": "docker-sock", "hostPath": {"path": "/var/run/docker.sock"}}, {"name": "cache", "emptyDir": {}}],
    "securityContext": {"runAsNonRoot": True},
    "containers": [
        {"name": "miner", "image": "xmrig", "securityContext": {"privileged": True, "runAsNonRoot": False}},
        {"name": "sidecar", "image": "registry.larkspur.example:5000/proxy@sha256:" + "ab" * 32, "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}},
        {"name": "web", "image": "nginx:latest", "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["NET_RAW"]}}},
    ],
}
assert violations(bad) == sorted([
    "pod: hostNetwork", "pod: hostPath docker-sock",
    "miner: privileged", "miner: runAsNonRoot", "miner: allowPrivilegeEscalation", "miner: capabilities", "miner: image tag",
    "web: capabilities", "web: image tag",
]), "Container settings override the pod's; registry ports aren't tags; digests are pinned"
--- hint
For the image check, look only at the part after the last `/` (so a registry port like `:5000` isn't mistaken for a tag). For runAsNonRoot, use the container's value if it sets one, otherwise the pod's.
:::

:::quiz
Q: Why isn't a container a strong security boundary on its own?
+ All containers on a host share the same kernel
- Containers have no isolation at all
- Containers always run as root
- Containers can't use the network
E: Namespaces and cgroups isolate, but a kernel flaw or dangerous configuration can break out.

Q: A pod mounts the host's /var/run/docker.sock. Why is that dangerous?
+ Control of the Docker socket means control of the host: you can start a privileged container
- It slows the pod down
- It exposes the pod's logs
- It's harmless
E: The container runtime socket is effectively root on the node.

Q: How are Kubernetes Secrets protected by default?
+ They're only base64-encoded; encryption at rest must be enabled and access restricted by RBAC
- They're encrypted with AES-256 automatically
- They're stored only in memory
- They can't be read by anyone
E: base64 is an encoding, not encryption.
:::
