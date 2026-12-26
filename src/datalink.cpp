/**
 *
 * This file is part of tcpflow. Originally by Jeremy Elson
 * <jelson@circlemud.org>, rewritten by Simson Garfinkel.
 *
 * Initial Release: 7 April 1999.
 *
 * This source code is under the GNU Public License (GPL).  See
 * COPYING for details.
 *
 * This file contains datalink handlers which are called by the pcap callback.
 * The purpose of each handler is to make a packet_info() object and then call
 * process_packet. The packet_info() object contains both the original
 * MAC-layer (with some of the fields broken out) and the packet data layer.
 *
 * For wifi datalink handlers, please see datalink_wifi.cpp
 */

#include <stddef.h>
#include "tcpflow.h"

/* The DLT_NULL packet header is 4 bytes long. It contains a network
 * order 32 bit integer that specifies the family, e.g. AF_INET.
 * DLT_NULL is used by the localhost interface.
 */
#define	NULL_HDRLEN 4

/* Some systems hasn't defined ETHERTYPE_IPV6 */
#ifndef ETHERTYPE_IPV6
# define ETHERTYPE_IPV6 0x86DD
#endif

#ifndef ETH_P_QINQ1
# define ETH_P_QINQ1	0x9100		/* deprecated QinQ VLAN [ NOT AN OFFICIALLY REGISTERED ID ] */
#endif

#ifndef ETH_P_8021AD
# define ETH_P_8021AD	0x88A8          /* 802.1ad Service VLAN		*/
#endif


int32_t datalink_tdelta = 0;

#pragma GCC diagnostic ignored "-Wcast-align"
static bool null_family_is_ip(uint32_t family)
{
    return family == 2 || family == 10 || family == 24 || family == 28 || family == 30;
}

void dl_null(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    u_int caplen = h->caplen;
    u_int length = h->len;

    if (length != caplen) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte null frame",
		  caplen, length);
    }

    if (caplen < NULL_HDRLEN) {
	DEBUG(6) ("warning: received incomplete null frame");
	return;
    }

    /* The family is in the byte order of the capturing host, which uses its own
     * AF_INET6 value: 10 (Linux), 24 (NetBSD, OpenBSD), 28 (FreeBSD) or 30 (macOS).
     */
    uint32_t family;
    memcpy(&family, p, sizeof(family));
    uint32_t swapped = ((family & 0xff) << 24) | ((family & 0xff00) << 8) |
                       ((family >> 8) & 0xff00) | (family >> 24);
    if (!null_family_is_ip(family) && !null_family_is_ip(swapped)) {
	DEBUG(6)("warning: received null frame with unknown type (type 0x%x)", family);
	return;
    }
    struct timeval tv;
    be13::packet_info pi(DLT_NULL,h,p,tvshift(tv,h->ts),p+NULL_HDRLEN,caplen - NULL_HDRLEN);
    be13::plugin::process_packet(pi);
}
#pragma GCC diagnostic warning "-Wcast-align"

/* OpenBSD has it's own DLT_LOOP which similar to old DLT_NULL_BROKEN */
#ifdef DLT_LOOP

#define	LOOP_HDRLEN 4

void dl_loop(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    u_int caplen = h->caplen;
    u_int length = h->len;

    if (length != caplen) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte null frame",
		  caplen, length);
    }

    if (caplen < LOOP_HDRLEN) {
	DEBUG(6) ("warning: received incomplete null frame");
	return;
    }

    struct timeval tv;
    be13::packet_info pi(DLT_LOOP,h,p,tvshift(tv,h->ts),p+LOOP_HDRLEN,caplen - LOOP_HDRLEN);
    be13::plugin::process_packet(pi);
}

#endif

static uint64_t counter=0;

#ifdef DLT_PPP_ETHER

#define	PPP_ETHER_HDRLEN 8

void dl_ppp_ether(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
  u_int caplen = h->caplen;
  u_int length = h->len;

  if (length != caplen) {
    DEBUG(6) ("warning: only captured %d bytes of %d byte PPPoE frame",
	  caplen, length);
  }

  if (caplen < PPP_ETHER_HDRLEN) {
    DEBUG(6) ("warning: received incomplete PPP frame");
    return;
  }

  struct timeval tv;
  be13::packet_info pi(DLT_PPP_ETHER,h,p,tvshift(tv,h->ts),p+PPP_ETHER_HDRLEN,caplen - PPP_ETHER_HDRLEN);
  be13::plugin::process_packet(pi);
}
#endif

/* DLT_RAW: just a raw IP packet, no encapsulation or link-layer
 * headers.  Used for PPP connections under some OSs including Linux
 * and IRIX. */
void dl_raw(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    if (h->caplen != h->len) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte raw frame",
		  h->caplen, h->len);
    }
    struct timeval tv;
    be13::packet_info pi(DLT_RAW,h,p,tvshift(tv,h->ts),p, h->caplen);
    counter++;
    be13::plugin::process_packet(pi);
}

/* Ethernet datalink handler; used by all 10 and 100 mbit/sec
 * ethernet.  We are given the entire ethernet header so we check to
 * make sure it's marked as being IP.
 */
#pragma GCC diagnostic ignored "-Wcast-align"
void dl_ethernet(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    u_int caplen = h->caplen;
    u_int length = h->len;
    u_int ether_type_offset = offsetof(struct be13::ether_header, ether_type);

    /* Variables to support VLAN */
    const u_char *ether_data = NULL;

    if (caplen < sizeof(struct be13::ether_header)) {
        DEBUG(0) ("error: the captured packet header bytes are shorter than the ether_type offset");
        return;
    }

    auto read_type = [](const u_char *bytes) -> uint16_t {
        return (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1];
    };
    uint16_t ether_type = read_type(p + ether_type_offset);
    ether_data = p+sizeof(struct be13::ether_header); /* where the data is located */

    if (length != caplen) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte ether frame",
		  caplen, length);
    }

    /* Handle basic VLAN packets */
    while (ether_type == ETHERTYPE_VLAN
#ifdef ETH_P_QINQ1
           || ether_type == ETH_P_QINQ1
#endif
#ifdef ETH_P_8021AD
           || ether_type == ETH_P_8021AD
#endif
           ) {
	if (caplen < sizeof(struct be13::ether_header) + 4) return;
	ether_type = read_type(ether_data + 2);
	ether_data += 4;			/* skip past VLAN header */
	caplen     -= 4;
    }

    if (caplen < sizeof(struct be13::ether_header)) {
	DEBUG(6) ("warning: received incomplete ethernet frame");
	return;
    }

    /* Create a packet_info structure with ip data and data length  */
    try {
        struct timeval tv;
        be13::packet_info pi(DLT_EN10MB,h,p,tvshift(tv,h->ts),
                             ether_data, caplen - sizeof(struct be13::ether_header));
        switch (ether_type){
        case ETHERTYPE_IP:
        case ETHERTYPE_IPV6:
            be13::plugin::process_packet(pi);
            break;

#ifdef ETHERTYPE_ARP
        case ETHERTYPE_ARP:
            /* What should we do for ARP? */
            break;
#endif
#ifdef ETHERTYPE_LOOPBACK
        case ETHERTYPE_LOOPBACK:
            /* What do do for loopback? */
            break;
#endif
#ifdef ETHERTYPE_REVARP
        case ETHERTYPE_REVARP:
            /* What to do for REVARP? */
            break;
#endif
        default:
            /* Unknown Ethernet Frame Type */
            DEBUG(6) ("warning: received ethernet frame with unknown type 0x%x", ether_type);
            break;
        }
    } catch( std::logic_error e){
        DEBUG(6)("Warning: caught std::logic_error %s in packet",e.what());
    }
}

#pragma GCC diagnostic warning "-Wcast-align"

/* The DLT_PPP packet header is 4 bytes long.  We just move past it
 * without parsing it.  It is used for PPP on some OSs (DLT_RAW is
 * used by others; see below)
 */
#define	PPP_HDRLEN 4

void dl_ppp(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    u_int caplen = h->caplen;
    u_int length = h->len;

    if (length != caplen) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte PPP frame",
		  caplen, length);
    }

    if (caplen < PPP_HDRLEN) {
	DEBUG(6) ("warning: received incomplete PPP frame");
	return;
    }

    struct timeval tv;
    be13::packet_info pi(DLT_PPP,h,p,tvshift(tv,h->ts),p + PPP_HDRLEN, caplen - PPP_HDRLEN);
    be13::plugin::process_packet(pi);
}


/* Linux cooked captures, made with "tcpdump -i any". The protocol is in the
 * last two bytes of the 16-byte v1 header and in the first two bytes of the
 * 20-byte v2 header, which tcpdump writes by default since version 4.99.
 */
#define SLL_HDR_LEN         16
#define SLL_PROTOCOL        14
#define SLL2_HDR_LEN        20
#define SLL2_PROTOCOL       0

/* Not every system defines these, but the files can come from another one */
#ifndef DLT_LINUX_SLL
#define DLT_LINUX_SLL       113
#endif
#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2      276
#endif

#ifndef ETHERTYPE_MPLS
#define ETHERTYPE_MPLS      0x8847
#endif
#ifndef ETHERTYPE_MPLS_MULTI
#define ETHERTYPE_MPLS_MULTI    0x8848
#endif

static void linux_cooked(int dlt, u_int hdr_len, u_int protocol_offset,
                         const struct pcap_pkthdr *h, const u_char *p)
{
    u_int caplen = h->caplen;
    u_int length = h->len;

    if (length != caplen) {
	DEBUG(6) ("warning: only captured %d bytes of %d byte Linux cooked frame",
		  caplen, length);
    }

    if (caplen < hdr_len) {
	DEBUG(6) ("warning: received incomplete Linux cooked frame");
	return;
    }

    u_int protocol = (p[protocol_offset] << 8) | p[protocol_offset + 1];
    u_int mpls_sz = 0;
    if (protocol == ETHERTYPE_MPLS) {
        // unwind MPLS stack
        do {
            if(caplen < hdr_len + mpls_sz + 4){
                DEBUG(6) ("warning: MPLS stack overrun");
                return;
            }
            mpls_sz += 4;
            caplen -= 4;
        } while ((p[hdr_len + mpls_sz - 2] & 1) == 0 );
    }

    struct timeval tv;
    be13::packet_info pi(dlt,h,p,tvshift(tv,h->ts),p + hdr_len + mpls_sz, caplen - hdr_len);
    be13::plugin::process_packet(pi);
}

void dl_linux_sll(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    linux_cooked(DLT_LINUX_SLL, SLL_HDR_LEN, SLL_PROTOCOL, h, p);
}

void dl_linux_sll2(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    linux_cooked(DLT_LINUX_SLL2, SLL2_HDR_LEN, SLL2_PROTOCOL, h, p);
}

#ifndef DLT_IEEE802_11_RADIO
#define DLT_IEEE802_11_RADIO    127  /* 802.11 plus radiotap radio header */
#endif

/* List of callbacks for each data link type */
dlt_handler_t handlers[] = {
    { dl_null,	   DLT_NULL },
/* OpenBSD uses 12 at DLT_LOOP, so, it should be before constans */
#ifdef DLT_LOOP
    { dl_loop,	   DLT_LOOP },
#endif
/* Some systems define DLT_RAW as 12, some as 14, and some as 101.
 * So it is hard-coded here.
 */
    { dl_raw,      12 },
    { dl_raw,      14 },
    { dl_raw,     101 },
/* LINKTYPE_IPV4 and LINKTYPE_IPV6: raw IP packets of one version */
    { dl_raw,     228 },
    { dl_raw,     229 },
    { dl_ethernet, DLT_EN10MB },
    { dl_ethernet, DLT_IEEE802 },
    { dl_ppp,           DLT_PPP },
#ifdef DLT_PPP_ETHER
    { dl_ppp_ether,     DLT_PPP_ETHER },
#endif
    { dl_linux_sll,        DLT_LINUX_SLL },
    { dl_linux_sll2,       DLT_LINUX_SLL2 },
#if defined(USE_WIFI) && !defined(WIN32)
    { dl_ieee802_11,       DLT_IEEE802_11 },
    { dl_ieee802_11_radio, DLT_IEEE802_11_RADIO },
#ifdef DLT_PRISM_HEADER
    { dl_prism,            DLT_PRISM_HEADER},
#endif
#endif
    { NULL, 0 }
};

pcap_handler find_handler(int datalink_type, const char *device)
{
    int i;

    DEBUG(3) ("looking for handler for datalink type %d for interface %s",
	      datalink_type, device);

    for (i = 0; handlers[i].handler != NULL; i++){
	if (handlers[i].type == datalink_type){
            return handlers[i].handler;
        }
    }

    die("sorry - unknown datalink type %d on interface %s", datalink_type, device);
    return NULL;    /* NOTREACHED */
}
