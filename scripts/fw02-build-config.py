"""Turn a fresh OPNsense 26.x config.xml into the lab 2 (MSSP) firewall config for FW02.

usage: python fw02-build-config.py IN.xml OUT.xml

Applies docs/ip-plan.md:
  - hostname fw02.mssp.internal, timezone Asia/Ho_Chi_Minh
  - WAN: allow private upstream (VMware NAT is 192.168.x)
  - LAN=SOC 10.20.30.254, OPT1=LOTUS 10.21.10.254, OPT2=MEKONG 10.22.10.254, OPT3=ATTACK 10.20.40.254
  - aliases RFC1918, SOC_COLLECTORS, LOG_PORTS, WEB_PORTS
  - zone rules from the firewall matrix (tenant isolation: LOTUS and MEKONG never reach each other)
  - log every block, but not the default pass rules (noise)
Rules are cloned from the stock "Default allow LAN" rule so every field the model expects is present.
Adapted from lab 1 (wazuh-soc-lab) scripts/opnsense-build-config.py.
"""
import copy
import sys
import uuid
import xml.etree.ElementTree as ET

ZONES = {  # interface key -> (description, address)
    "lan": ("SOC", "10.20.30.254"),
    "opt1": ("LOTUS", "10.21.10.254"),
    "opt2": ("MEKONG", "10.22.10.254"),
    "opt3": ("ATTACK", "10.20.40.254"),
}

ALIASES = [  # name, type, content, description
    ("RFC1918", "network", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", "Private address space"),
    ("SOC_COLLECTORS", "host", "10.20.30.10\n10.20.30.20", "SOC-ELK01 (Elastic/Fleet), SOC-SVC01 (Splunk)"),
    ("LOG_PORTS", "port", "9200\n8220\n9997\n8089",
     "Elasticsearch, Fleet Server, Splunk forwarder, Splunk deployment server"),
    ("WEB_PORTS", "port", "80\n443", "HTTP/HTTPS"),
]

# (sequence, interface, action, protocol, destination, dest_not, dest_port, description)
# OPNsense evaluates per interface, top to bottom, first match wins; anything not passed is blocked.
RULES = [
    (5, "lan", "block", "any", "opt3", "0", "", "SOC must not reach ATTACK"),
    (100, "opt1", "pass", "TCP", "SOC_COLLECTORS", "0", "LOG_PORTS", "LOTUS -> SOC log collectors"),
    (110, "opt1", "pass", "any", "RFC1918", "1", "", "LOTUS -> Internet"),
    (200, "opt2", "pass", "TCP", "SOC_COLLECTORS", "0", "LOG_PORTS", "MEKONG -> SOC log collectors"),
    (210, "opt2", "pass", "any", "RFC1918", "1", "", "MEKONG -> Internet"),
    (300, "opt3", "block", "any", "lan", "0", "", "ATTACK must not reach SOC"),
    (310, "opt3", "pass", "TCP", "opt2", "0", "WEB_PORTS", "ATTACK -> MEKONG web (public portal)"),
    (320, "opt3", "pass", "any", "opt1", "0", "", "ATTACK -> LOTUS (assume breach)"),
    (330, "opt3", "pass", "any", "RFC1918", "1", "", "ATTACK -> Internet"),
]


def set_text(parent: ET.Element, tag: str, value: str) -> None:
    el = parent.find(tag)
    if el is None:
        el = ET.SubElement(parent, tag)
    el.text = value


def main(src: str, dst: str) -> None:
    tree = ET.parse(src)
    root = tree.getroot()

    system = root.find("system")
    set_text(system, "hostname", "fw02")
    set_text(system, "domain", "mssp.internal")
    set_text(system, "timezone", "Asia/Ho_Chi_Minh")

    # Default pass rules (the firewall's own DNS/NTP/updates) flood the log and push the blocks we care
    # about out of the live view; keep logging every block, drop logging of the default passes.
    syslog = root.find("syslog")
    if syslog is None:
        syslog = ET.SubElement(root, "syslog")
    set_text(syslog, "nologdefaultpass", "1")

    ifaces = root.find("interfaces")
    wan = ifaces.find("wan")
    for tag in ("blockpriv", "blockbogons"):
        el = wan.find(tag)
        if el is not None:
            wan.remove(el)
    for key, (descr, addr) in ZONES.items():
        node = ifaces.find(key)
        if node is None:
            raise SystemExit(f"interface {key} missing - assign em1..em4 on the console first")
        set_text(node, "enable", "1")
        set_text(node, "descr", descr)
        set_text(node, "ipaddr", addr)
        set_text(node, "subnet", "24")

    fw = root.find("OPNsense/Firewall")
    aliases = fw.find("Alias/aliases")
    for name, typ, content, descr in ALIASES:
        if any(a.findtext("name") == name for a in aliases):
            continue
        a = ET.SubElement(aliases, "alias", uuid=str(uuid.uuid4()))
        for tag, val in (("enabled", "1"), ("name", name), ("type", typ), ("proto", ""),
                         ("interface", ""), ("counters", "0"), ("updatefreq", ""),
                         ("content", content), ("categories", ""), ("description", descr)):
            set_text(a, tag, val)

    rules = fw.find("Filter/rules")
    template = next(r for r in rules if r.findtext("ipprotocol") == "inet"
                    and r.findtext("interface") == "lan")
    # Stock "allow LAN to any" is sequence 1; move it below our SOC block rule (5)
    template.find("sequence").text = "10"
    existing = {r.findtext("description") for r in rules}
    for seq, iface, action, proto, dest, dest_not, port, descr in RULES:
        if descr in existing:
            continue
        r = copy.deepcopy(template)
        r.set("uuid", str(uuid.uuid4()))
        for tag, val in (("sequence", str(seq)), ("interface", iface), ("action", action),
                         ("protocol", proto), ("source_net", iface), ("destination_net", dest),
                         ("destination_not", dest_not), ("destination_port", port),
                         ("log", "1" if action == "block" else "0"), ("description", descr)):
            set_text(r, tag, val)
        rules.append(r)

    ET.indent(tree, space="  ")
    tree.write(dst, encoding="utf-8", xml_declaration=True)
    print(f"wrote {dst}: {len(ALIASES)} aliases, {len(RULES)} rules")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
