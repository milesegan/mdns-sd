#if defined(__APPLE__)
#define __APPLE_USE_RFC_3542 1
#endif
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    MDNS_IF_REC_SIZE = 108,
    MDNS_FLAG_IPV6 = 1u << 0,
    MDNS_FLAG_LOOPBACK = 1u << 1,
    MDNS_FLAG_UP = 1u << 2,
    MDNS_FLAG_P2P = 1u << 3
};

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

int32_t mdns_net_get_ifaddrs(uint8_t *buf, size_t cap) {
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        return -1;
    }

    int32_t count = 0;
    size_t max_recs = cap / MDNS_IF_REC_SIZE;

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_name == NULL) {
            continue;
        }
        int family = ifa->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) {
            continue;
        }
        uint32_t if_index = if_nametoindex(ifa->ifa_name);
        if (if_index == 0) {
            continue;
        }
        if ((size_t)count < max_recs) {
            uint8_t *rec = buf + ((size_t)count * MDNS_IF_REC_SIZE);
            memset(rec, 0, MDNS_IF_REC_SIZE);

            uint32_t flags = 0;
            if (family == AF_INET6) {
                flags |= MDNS_FLAG_IPV6;
            }
            if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) {
                flags |= MDNS_FLAG_LOOPBACK;
            }
            if ((ifa->ifa_flags & IFF_UP) != 0 && (ifa->ifa_flags & IFF_RUNNING) != 0) {
                flags |= MDNS_FLAG_UP;
            }
            if ((ifa->ifa_flags & IFF_POINTOPOINT) != 0) {
                flags |= MDNS_FLAG_P2P;
            }

            write_u32_le(rec + 0, if_index);
            write_u32_le(rec + 4, flags);

            if (family == AF_INET) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
                memcpy(rec + 8, &sin->sin_addr, 4);
                if (ifa->ifa_netmask != NULL) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
                    size_t slen = ifa->ifa_netmask->sa_len;
                    size_t off = offsetof(struct sockaddr_in, sin_addr);
                    if (slen > off) {
                        size_t avail = slen - off;
                        if (avail > 4) avail = 4;
                        memcpy(rec + 24, ((const uint8_t *)ifa->ifa_netmask) + off, avail);
                    }
#else
                    if (ifa->ifa_netmask->sa_family == AF_INET) {
                        const struct sockaddr_in *nm = (const struct sockaddr_in *)ifa->ifa_netmask;
                        memcpy(rec + 24, &nm->sin_addr, 4);
                    }
#endif
                }
            } else {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
                uint8_t ip6[16];
                memcpy(ip6, &sin6->sin6_addr, 16);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
                /* Clear KAME embedded scope ID in link-local unicast/multicast addresses. */
                if ((ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80) ||
                    (ip6[0] == 0xff && (ip6[1] & 0x0f) == 0x02)) {
                    ip6[2] = 0;
                    ip6[3] = 0;
                }
#endif
                memcpy(rec + 8, ip6, 16);
                if (ifa->ifa_netmask != NULL) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
                    size_t slen = ifa->ifa_netmask->sa_len;
                    size_t off = offsetof(struct sockaddr_in6, sin6_addr);
                    if (slen > off) {
                        size_t avail = slen - off;
                        if (avail > 16) avail = 16;
                        memcpy(rec + 24, ((const uint8_t *)ifa->ifa_netmask) + off, avail);
                    }
#else
                    if (ifa->ifa_netmask->sa_family == AF_INET6) {
                        const struct sockaddr_in6 *nm6 = (const struct sockaddr_in6 *)ifa->ifa_netmask;
                        memcpy(rec + 24, &nm6->sin6_addr, 16);
                    }
#endif
                }
            }

            size_t nlen = strlen(ifa->ifa_name);
            if (nlen > 63) {
                nlen = 63;
            }
            rec[40] = (uint8_t)nlen;
            memcpy(rec + 41, ifa->ifa_name, nlen);
        }
        count++;
    }

    freeifaddrs(ifap);
    return count;
}

int32_t mdns_net_open_multicast_socket(int32_t is_ipv6, uint16_t port) {
    int domain = is_ipv6 ? AF_INET6 : AF_INET;
    int fd = socket(domain, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        return -1;
    }

    int saved_errno = 0;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

#if defined(SO_REUSEPORT) && !defined(__linux__)
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    if (is_ipv6) {
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
#ifdef IPV6_RECVPKTINFO
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
#endif
        int hops = 255;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
        unsigned int loop = 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop));

        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        addr6.sin6_addr = in6addr_any;
        if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    } else {
        if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        unsigned char ttl = 255;
        (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
        unsigned char loop = 1;
        (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

        struct sockaddr_in addr4;
        memset(&addr4, 0, sizeof(addr4));
        addr4.sin_family = AF_INET;
        addr4.sin_port = htons(port);
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, (struct sockaddr *)&addr4, sizeof(addr4)) < 0) {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }

    return fd;
}

int32_t mdns_net_close_fd(int32_t fd) {
    if (fd < 0) {
        return 0;
    }
    return close(fd);
}

int32_t mdns_net_join_multicast_v4(int32_t fd, uint32_t group_host, uint32_t if_ip_host) {
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = htonl(group_host);
    mreq.imr_interface.s_addr = htonl(if_ip_host);
    return setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
}

int32_t mdns_net_leave_multicast_v4(int32_t fd, uint32_t group_host, uint32_t if_ip_host) {
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = htonl(group_host);
    mreq.imr_interface.s_addr = htonl(if_ip_host);
    return setsockopt(fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
}

int32_t mdns_net_join_multicast_v6(
    int32_t fd,
    const uint8_t *group,
    size_t group_len,
    uint32_t if_index
) {
    if (group_len < 16) {
        errno = EINVAL;
        return -1;
    }
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.ipv6mr_multiaddr, group, 16);
    mreq.ipv6mr_interface = if_index;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq));
}

int32_t mdns_net_leave_multicast_v6(
    int32_t fd,
    const uint8_t *group,
    size_t group_len,
    uint32_t if_index
) {
    if (group_len < 16) {
        errno = EINVAL;
        return -1;
    }
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.ipv6mr_multiaddr, group, 16);
    mreq.ipv6mr_interface = if_index;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &mreq, sizeof(mreq));
}

int32_t mdns_net_set_multicast_if_v4(int32_t fd, uint32_t if_ip_host) {
    struct in_addr addr;
    addr.s_addr = htonl(if_ip_host);
    return setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &addr, sizeof(addr));
}

int32_t mdns_net_set_multicast_if_v6(int32_t fd, uint32_t if_index) {
    unsigned int idx = (unsigned int)if_index;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &idx, sizeof(idx));
}

int32_t mdns_net_set_multicast_loop_v4(int32_t fd, int32_t on) {
    unsigned char val = on ? 1 : 0;
    return setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &val, sizeof(val));
}

int32_t mdns_net_set_multicast_loop_v6(int32_t fd, int32_t on) {
    unsigned int val = on ? 1u : 0u;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &val, sizeof(val));
}

int64_t mdns_net_recv_pktinfo(
    int32_t fd,
    int32_t is_ipv6,
    uint8_t *payload,
    size_t payload_len,
    uint8_t *meta,
    size_t meta_len
) {
    if (meta_len < 38) {
        errno = EINVAL;
        return -1;
    }

    struct sockaddr_storage src;
    memset(&src, 0, sizeof(src));

    struct iovec iov;
    iov.iov_base = payload;
    iov.iov_len = payload_len;

    union {
        struct cmsghdr align;
        uint8_t buf[256];
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &src;
    msg.msg_namelen = sizeof(src);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(fd, &msg, 0);
    if (n < 0) {
        return -1;
    }

    memset(meta, 0, 38);
    if (!is_ipv6 && src.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&src;
        memcpy(meta + 0, &sin->sin_addr, 4);
        write_u16_be(meta + 16, ntohs(sin->sin_port));
    } else if (is_ipv6 && src.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&src;
        memcpy(meta + 0, &sin6->sin6_addr, 16);
        write_u16_be(meta + 16, ntohs(sin6->sin6_port));
    }

    uint32_t if_index = 0;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (!is_ipv6 && cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo pi;
            if (cmsg->cmsg_len >= CMSG_LEN(sizeof(pi))) {
                memcpy(&pi, CMSG_DATA(cmsg), sizeof(pi));
                memcpy(meta + 18, &pi.ipi_addr, 4);
                if_index = (uint32_t)pi.ipi_ifindex;
                break;
            }
        }
#ifdef IPV6_PKTINFO
        if (is_ipv6 && cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo pi6;
            if (cmsg->cmsg_len >= CMSG_LEN(sizeof(pi6))) {
                memcpy(&pi6, CMSG_DATA(cmsg), sizeof(pi6));
                memcpy(meta + 18, &pi6.ipi6_addr, 16);
                if_index = (uint32_t)pi6.ipi6_ifindex;
                break;
            }
        }
#endif
    }
    write_u32_le(meta + 34, if_index);
    return (int64_t)n;
}

int64_t mdns_net_send_to(
    int32_t fd,
    int32_t is_ipv6,
    const uint8_t *dst_ip,
    size_t dst_ip_len,
    uint16_t dst_port,
    uint32_t scope_id,
    const uint8_t *payload,
    size_t payload_len
) {
    if (!is_ipv6) {
        if (dst_ip_len < 4) {
            errno = EINVAL;
            return -1;
        }
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(dst_port);
        memcpy(&sin.sin_addr, dst_ip, 4);
        ssize_t n = sendto(fd, payload, payload_len, 0, (struct sockaddr *)&sin, sizeof(sin));
        return (int64_t)n;
    } else {
        if (dst_ip_len < 16) {
            errno = EINVAL;
            return -1;
        }
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(dst_port);
        sin6.sin6_scope_id = scope_id;
        memcpy(&sin6.sin6_addr, dst_ip, 16);
        ssize_t n = sendto(fd, payload, payload_len, 0, (struct sockaddr *)&sin6, sizeof(sin6));
        return (int64_t)n;
    }
}
