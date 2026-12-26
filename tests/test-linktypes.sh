#!/bin/sh
#
# test the same short connection in three link types:
#   linux-sll2.pcap: Linux cooked v2 (276), as written by "tcpdump -i any"
#   raw-ipv4.pcap, raw-ipv6.pcap: raw IP packets (228 and 229), as written by Scapy
#

. $srcdir/test-subs.sh

checktext()
{
  if [ x"`cat "$1"`" != x"$2" ] ; then
    echo "failure: $1 does not contain '$2'"
    ls -l out-linktypes
    exit 1
  fi
}

testlink()
{
  rm -rf out-linktypes
  cmd "$TCPFLOW -o out-linktypes -r $DMPDIR/$1"
  checktext "out-linktypes/$2.36198-$2.09999" "hello from the client"
  checktext "out-linktypes/$2.09999-$2.36198" "hello from the server"
}

testlink linux-sll2.pcap 127.000.000.001
testlink raw-ipv4.pcap 127.000.000.001
testlink raw-ipv6.pcap ::1

rm -rf out-linktypes
exit 0
