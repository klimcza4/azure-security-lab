"""
nsg_evaluator.py - a mini Azure NSG rule evaluator.

Checks a packet against inbound rules the way an Azure network security
group does: lowest priority number first, first match wins, then the
default rules, ending in an implicit deny.
"""

import ipaddress

# Custom rules (priority 100-4096), like the ones built in rg-learning-lab.
CUSTOM_RULES = [
    {"name": "Allow-SSH-CloudShell", "priority": 110, "source": "23.98.205.240/32",
     "port": 22, "protocol": "TCP", "access": "Allow"},
    {"name": "Deny-SSH-Test", "priority": 100, "source": "23.98.205.240/32",
     "port": 22, "protocol": "TCP", "access": "Deny"},
]

# Azure's default inbound rules (simplified: VirtualNetwork = our VNet range).
DEFAULT_RULES = [
    {"name": "AllowVnetInBound", "priority": 65000, "source": "10.10.0.0/16",
     "port": "*", "protocol": "*", "access": "Allow"},
    {"name": "DenyAllInBound", "priority": 65500, "source": "0.0.0.0/0",
     "port": "*", "protocol": "*", "access": "Deny"},
]


def rule_matches(rule, src_ip, port, protocol):
    """Return True if the packet matches every field of the rule."""
    in_source = ipaddress.ip_address(src_ip) in ipaddress.ip_network(rule["source"])
    port_ok = rule["port"] == "*" or rule["port"] == port
    proto_ok = rule["protocol"] == "*" or rule["protocol"] == protocol
    return in_source and port_ok and proto_ok


def evaluate(src_ip, port, protocol, rules):
    """Check rules from lowest priority number up; the first match decides."""
    for rule in sorted(rules, key=lambda r: r["priority"]):
        if rule_matches(rule, src_ip, port, protocol):
            return rule["access"], rule["name"]
    return "Deny", "no match"


if __name__ == "__main__":
    all_rules = CUSTOM_RULES + DEFAULT_RULES

    test_packets = [
        ("23.98.205.240", 22, "TCP"),   # Cloud Shell SSH
        ("10.10.2.4", 22, "TCP"),       # snet-app to snet-web
        ("203.0.113.50", 22, "TCP"),    # random internet host
        ("23.98.205.240", 443, "TCP"),  # Cloud Shell, wrong port
    ]

    print(f"{'Source':<16} {'Port':<6} {'Proto':<6} {'Result':<7} Rule")
    print("-" * 60)
    for src, port, proto in test_packets:
        access, name = evaluate(src, port, proto, all_rules)
        print(f"{src:<16} {port:<6} {proto:<6} {access:<7} {name}")
