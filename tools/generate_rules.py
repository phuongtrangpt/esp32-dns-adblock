import argparse
from ipaddress import ip_address
from pathlib import Path
import re

DOMAIN = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9][a-z0-9-]{0,62}")
MAX_BYTES = 1_500_000
MAX_DOMAINS = 60000


def load_rules(path):
    result = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        try:
            ip_address(fields[0])
        except ValueError:
            if len(fields) != 1:
                raise ValueError(f"{path}:{line_number}: expected a domain or hosts entry")
        else:
            fields.pop(0)
        for field in fields:
            field = field.rstrip(".")
            if "." not in field and field.lower() in {"localhost", "localhost6", "ip6-localhost",
                                                     "ip6-loopback", "broadcasthost"}:
                continue
            name = field.encode("idna").decode("ascii").lower()
            if not DOMAIN.fullmatch(name) or len(name) > 253:
                raise ValueError(f"{path}:{line_number}: invalid domain {field!r}")
            if name.endswith((".localhost", ".local")):
                continue
            result.add(name)
    return result


def generate(root, output):
    block = load_rules(root / "lists" / "block.txt")
    exact = set()
    for path in sorted((root / "lists").glob("block-*.txt")):
        exact.update(load_rules(path))
    exact.difference_update(block)
    allow = load_rules(root / "lists" / "allow.txt")
    groups = (("BlockRules", block), ("ExactBlockRules", exact), ("AllowRules", allow))
    total_bytes = sum(len(name) + 5 for _, rules in groups for name in rules)
    if sum(len(rules) for _, rules in groups) > MAX_DOMAINS or total_bytes > MAX_BYTES:
        raise ValueError("Rule lists exceed the firmware budget. Select a smaller list.")
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = ["#pragma once", "namespace dns {"]
    for label, rules in groups:
        lines.append(f"constexpr const char* {label}[] = {{")
        lines.extend(f'    "{name}",' for name in sorted(rules))
        lines.append("    nullptr,")
        lines.append("};")
    lines.extend((f"constexpr unsigned BlockRuleCount = {len(block) + len(exact)};",
                  f"constexpr unsigned StarterRuleCount = {len(block)};",
                  f"constexpr unsigned AllowRuleCount = {len(allow)};", "}", ""))
    contents = "\n".join(lines)
    if not output.exists() or output.read_text(encoding="utf-8") != contents:
        output.write_text(contents, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    generate(Path(__file__).resolve().parents[1], args.output)
