#!/usr/bin/env python3
"""Build the network-only WAF data from an exact, attributed DB-IP City Lite CSV."""
import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import re
from pathlib import Path


def record(row):
    if len(row) != 8:
        raise ValueError("DB-IP City Lite must contain eight fields")
    first, last = [ipaddress.ip_address(text) for text in row[:2]]
    country = row[3]
    if first.version != last.version or first > last or not re.fullmatch("[A-Z]{2}", country):
        raise ValueError("invalid upstream address range")
    province, city = (field.strip() for field in row[4:6]) if country == "CN" else ("", "")
    if any(len(field) > 160 or any(ord(c) < 32 for c in field) for field in (province, city)):
        raise ValueError("invalid upstream place name")
    return first.version, int(first), int(last), (country, province, city if province else "")


def convert(source, target):
    previous = {}
    emitted = set()
    logical_limit = 15_000_000
    count = 0
    with gzip.open(source, "rt", encoding="utf-8", newline="") as stream:
        with target.open("xb") as raw:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
                with io.TextIOWrapper(compressed, encoding="utf-8", newline="") as text:
                    out = csv.writer(text, lineterminator="\n")

                    def flush(version):
                        start, end, place = previous.pop(version)
                        addr = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
                        out.writerow((addr(start), addr(end), *place))

                    for row in csv.reader(stream):
                        count += 1
                        if count > logical_limit:
                            raise ValueError("upstream rows exceed the bounded import")
                        version, first, last, place = record(row)
                        if version in emitted and version not in previous:
                            raise ValueError("upstream address families must stay grouped")
                        for family in list(previous):
                            if family != version:
                                emitted.add(family)
                                flush(family)
                        candidate = previous.get(version)
                        if candidate:
                            start, previous_last, previous_place = candidate
                            if first <= previous_last:
                                raise ValueError("upstream ranges overlap or are unsorted")
                            if first == previous_last + 1 and place == previous_place:
                                previous[version] = (start, last, place)
                                continue
                            flush(version)
                        previous[version] = (first, last, place)
                    for family in list(previous):
                        flush(family)
    print(f"Checked {count:,} upstream ranges; wrote {target.stat().st_size:,} compressed bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    digest = hashlib.sha256()
    with args.source.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != args.sha256:
        raise ValueError("DB-IP source SHA-256 mismatch")
    staged = args.target.with_name(args.target.name + ".staging")
    try:
        convert(args.source, staged)
        staged.replace(args.target)
    finally:
        staged.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
