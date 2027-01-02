#!/bin/bash

# This test is meant to be run after building osdtrace, radostrace, and rgwtrace.
# This generates new dwarf files and compares to the respective
# reference dwarf files in the repository.
# This version is for CentOS Stream.

set -ex

# Install the ceph package
curl --silent --remote-name --location https://download.ceph.com/rpm-squid/el9/noarch/cephadm
chmod +x cephadm
./cephadm add-repo --version 19.2.3

# Install ceph packages and debug symbols needed for DWARF parsing.
# Fall back to downloading and installing the exact packages with --nodeps if
# unrelated EPEL runtime dependency splits (e.g. thrift vs thrift0.25) break
# dnf's full runtime closure, since DWARF comparison only reads ELF/debuginfo
# files and RPM metadata.
CEPH_PKGS="ceph-osd ceph-osd-debuginfo ceph-common ceph-common-debuginfo librados2 librbd1 librados2-debuginfo librbd1-debuginfo ceph-radosgw ceph-radosgw-debuginfo ceph-debuginfo"
if ! dnf install -y $CEPH_PKGS; then
    dnf download --destdir=/tmp/ceph-rpms $CEPH_PKGS
    rpm -ivh --nodeps /tmp/ceph-rpms/*.rpm
    rm -rf /tmp/ceph-rpms
fi

# Get the ceph version for reference file lookup
matching_ref_version=$(rpm -q ceph-osd --queryformat '%{EPOCH}:%{VERSION}-%{RELEASE}')

# Test osdtrace dwarf json generation
echo "Testing osdtrace dwarf json generation..."
osd_new_dwarf="generated-osd-dwarf.json"
./osdtrace -j $osd_new_dwarf
osd_ref_file="./files/centos-stream/osdtrace/osd-${matching_ref_version}_dwarf.json"
./tests/compare_dwarf_json.py $osd_ref_file $osd_new_dwarf
echo "osdtrace dwarf json comparison passed!"

# Test radostrace dwarf json generation
echo "Testing radostrace dwarf json generation..."
rados_new_dwarf="generated-rados-dwarf.json"
./radostrace -j $rados_new_dwarf
rados_ref_file="./files/centos-stream/radostrace/rados-${matching_ref_version}_dwarf.json"
./tests/compare_dwarf_json.py $rados_ref_file $rados_new_dwarf
echo "radostrace dwarf json comparison passed!"

# Test rgwtrace dwarf json generation
echo "Testing rgwtrace dwarf json generation..."
rgw_new_dwarf="generated-rgw-dwarf.json"
./rgwtrace -j $rgw_new_dwarf
rgw_ref_file="./files/centos-stream/rgwtrace/rgw-${matching_ref_version}_dwarf.json"
./tests/compare_dwarf_json.py $rgw_ref_file $rgw_new_dwarf
echo "rgwtrace dwarf json comparison passed!"

echo "All dwarf json comparisons passed successfully!"
