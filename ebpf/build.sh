#!/bin/sh
# Rebuild the BPF object. Needs clang. The result is committed, so normal
# users never run this.
set -e
cd "$(dirname "$0")"
clang -O2 -target bpf -mcpu=v3 -c connect.bpf.c -o connect.bpf.o
echo "built connect.bpf.o ($(wc -c < connect.bpf.o) bytes)"
