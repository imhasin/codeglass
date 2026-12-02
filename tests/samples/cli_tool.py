#!/usr/bin/env python3
"""Small helper that downloads a file and unpacks it."""
import argparse
import base64
import os
import tarfile
import requests

BANNER = base64.b64decode("ZmxhZ3tiNjRfYmFubmVyfQ==")


def fetch(url, out):
    r = requests.get(url, verify=False, timeout=5)
    with open(out, "wb") as fh:
        fh.write(r.content)
    return out


def unpack(path, dest):
    with tarfile.open(path) as t:
        t.extractall(dest)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("url")
    p.add_argument("--dest", default="/tmp/x")
    args = p.parse_args()
    path = fetch(args.url, "/tmp/dl.tar")
    unpack(path, args.dest)
    os.system("ls -la " + args.dest)


if __name__ == "__main__":
    main()
