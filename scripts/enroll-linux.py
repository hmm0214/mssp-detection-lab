"""Install Elastic Agent on a lab Linux host and enroll it in a Fleet policy.

    python scripts/enroll-linux.py web01 mekong-linux

Copies the lab CA to /opt/elastic-agent-install/ca.crt, downloads the agent and enrolls with the policy's
active enrollment token (passed over SSH, never printed).
"""
import importlib.util
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "9.6.0"
FLEET_URL = "https://10.20.30.10:8220"


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "scripts", file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    host, policy_name = sys.argv[1], sys.argv[2]
    es = load("elastic_setup", "elastic-setup.py")
    ssh = load("labssh", "labssh.py")
    policy = es.find_policy(policy_name)
    keys = es.kb("GET", "/api/fleet/enrollment_api_keys", params={"perPage": 100})["items"]
    token = next(k for k in keys if k["policy_id"] == policy["id"] and k["active"])["api_key"]

    c = ssh.connect(host)
    d = "/opt/elastic-agent-install"
    c.exec_command(f"sudo mkdir -p {d} && sudo chown $USER: {d}")[1].channel.recv_exit_status()
    sftp = c.open_sftp()
    sftp.put(os.path.join(REPO, "configs", "elastic", "ca.crt"), f"{d}/ca.crt")
    sftp.close()
    pkg = f"elastic-agent-{VERSION}-linux-x86_64"
    cmd = (f"set -e; cd {d}; "
           f"if systemctl is-active --quiet elastic-agent; then echo 'elastic agent: already installed'; exit 0; fi; "
           f"curl -sSLO https://artifacts.elastic.co/downloads/beats/elastic-agent/{pkg}.tar.gz; tar xzf {pkg}.tar.gz; "
           f"sudo ./{pkg}/elastic-agent install --non-interactive --url={FLEET_URL} "
           f"--enrollment-token=\"$(cat)\" --certificate-authorities={d}/ca.crt 2>&1 | grep -E 'Successfully|rror' ; "
           f"rm -rf {pkg} {pkg}.tar.gz; systemctl is-active elastic-agent")
    stdin, stdout, stderr = c.exec_command(cmd, timeout=900)
    stdin.write(token)
    stdin.channel.shutdown_write()
    print(stdout.read().decode().replace(token, "***"), stderr.read().decode().replace(token, "***")[-500:])
    return stdout.channel.recv_exit_status()


if __name__ == "__main__":
    sys.exit(main())
