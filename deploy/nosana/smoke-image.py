"""Run the loaded OCI image without command overrides and record observed checks."""
import json
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4


def docker(*args, timeout=30):
    return subprocess.check_output(["docker", *args], text=True, timeout=timeout).strip()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def observe(container, expected):
    info, = json.loads(docker("inspect", container))
    state = info["State"]
    require(info["Image"] == expected["oci_export_digest"]
            and info["ImageManifestDescriptor"]["digest"] == expected["platform_manifest_digest"],
            "Container index or selected image manifest differs from the verified OCI archive")
    require(info["Config"]["Cmd"] == expected["command"] and not info["Config"]["Entrypoint"]
            and [info["Path"], *info["Args"]] == expected["command"],
            "Container did not run the default command")
    require(info["Config"]["StopSignal"] == "SIGINT", "Unexpected container STOP signal")
    host = info["HostConfig"]
    require(host["NetworkMode"] == "none" and host["ReadonlyRootfs"]
            and "ALL" in host["CapDrop"]
            and "no-new-privileges" in host["SecurityOpt"], "Container isolation mismatch")
    require(not info["NetworkSettings"].get("Ports"), "Unexpected published ports")
    return state


def start_probe(container):
    for attempt in range(30):
        result = subprocess.run(
            ["docker", "exec", container, "python", "/opt/aioa/smoke-probe.py"],
            capture_output=True, text=True, timeout=20,
        )
        if result.returncode == 0:
            return json.loads(result.stdout)
        if "ConnectionRefusedError" not in result.stderr and "is not running" not in result.stderr:
            raise RuntimeError(result.stderr)
        if attempt == 29:
            raise RuntimeError(result.stderr)
        time.sleep(1)


def stop(container, expected):
    docker("stop", "--timeout", "8", container)
    state = observe(container, expected)
    require(not state["Running"] and state["ExitCode"] == 0 and not state["OOMKilled"]
            and not state["Error"], "Core did not stop gracefully")
    return {"running": state["Running"], "exit_code": state["ExitCode"],
            "oom_killed": state["OOMKilled"], "finished_at": state["FinishedAt"]}


def qualify(root):
    expected = json.loads((root / "oci-identity.json").read_text())
    docker("load", "-i", str(root / "aioa-qualification.oci.tar"), timeout=180)
    image = "aioa-nosana-qualification:" + expected["source_sha"]
    config, = json.loads(docker("image", "inspect", "--platform", "linux/amd64", image))
    require(config["Id"] == expected["platform_manifest_digest"] and config["Config"]["User"] == "10001:10001",
            "Loaded image identity mismatch")
    volume = docker("volume", "create", "aioa-nosana-evidence-" + uuid4().hex)
    container = None
    isolation = ("--pull", "never", "--platform", "linux/amd64", "--network", "none", "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:uid=10001,gid=10001,mode=0700")
    try:
        container = docker("run", "-d", *isolation,
                           "--mount", f"type=volume,source={volume},destination=/opt/aioa/state", image)
        first = start_probe(container)
        first_state = observe(container, expected)
        first["started_at"] = first_state["StartedAt"]
        first["stop"] = stop(container, expected)
        docker("start", container)
        second = start_probe(container)
        second_state = observe(container, expected)
        second["started_at"] = second_state["StartedAt"]
        require(second["started_at"] != first["started_at"] and
                second["core"]["lease_inode"] == first["core"]["lease_inode"],
                "Restart did not reacquire the same persisted state lease")
        second["stop"] = stop(container, expected)
        with (root / "smoke-log.txt").open("w") as stream:
            stream.write(docker("logs", container) + "\n")
        logs = (root / "smoke-log.txt").read_text().splitlines()
        ready_events = [json.loads(line) for line in logs]
        require(len(ready_events) == 2 and
                all(event["status"] == "BOUNDED_CORE_READY" and event["port"] == 4317
                    for event in ready_events), "Expected two launcher readiness events")
        outage = json.loads(docker("run", "--rm", *isolation, image,
                                   "python", "/opt/aioa/smoke-probe.py", "unavailable"))
        require(outage["unavailable_code"] == 503, "Ingress did not fail closed")
        receipt = {"schema": "aioa.nosana-runtime-smoke.v1", "identity": expected,
                   "first_boot": first, "restart": second, "ready_events": ready_events,
                   "ingress_without_core": outage,
                   "network": "none", "rootfs_readonly": True, "published_ports": []}
        (root / "smoke-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    finally:
        if container:
            docker("rm", "-f", container)
        docker("volume", "rm", volume)


if __name__ == "__main__":
    qualify(Path(sys.argv[1]))
