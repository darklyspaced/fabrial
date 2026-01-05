#include <cstddef>
#include <cstdint>
#include <format>
#include <iostream>
#include <net/if_utun.h>
#include <ostream>
#include <span>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#include <stdlib.h>
#include <unordered_map>

#include "include/ipv4.hpp"
#include "include/tcp.hpp"

// originally by by Jonathan Levin, then modified.
int tun(void) {
    struct sockaddr_ctl sc;
    struct ctl_info ctlInfo;
    int fd;

    memset(&ctlInfo, 0, sizeof(ctlInfo));
    if (strlcpy(ctlInfo.ctl_name, UTUN_CONTROL_NAME, sizeof(ctlInfo.ctl_name)) >=
        sizeof(ctlInfo.ctl_name)) {
        fprintf(stderr, "UTUN_CONTROL_NAME too long");
        return -1;
    }
    fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);

    if (fd == -1) {
        perror("socket(SYSPROTO_CONTROL)");
        return -1;
    }
    if (ioctl(fd, CTLIOCGINFO, &ctlInfo) == -1) {
        perror("ioctl(CTLIOCGINFO)");
        close(fd);
        return -1;
    }

    sc.sc_id = ctlInfo.ctl_id;
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_unit = 21;

    // If the connect is successful, a tun%d device will be created, where "%d"
    // is our unit number -1

    if (connect(fd, (struct sockaddr*)&sc, sizeof(sc)) == -1) {
        perror("connect(AF_SYS_CONTROL)");
        close(fd);
        return -1;
    }
    return fd;
}

int main() {
    int utunfd = tun();

    if (utunfd == -1) {
        fprintf(stderr, "Unable to establish UTUN descriptor - aborting\n");
        exit(1);
    }

    std::cout << "Successfully established UTUN interface" << "\n";

    while (true) {
        const size_t ETHERNET_MTU = 1500;
        unsigned char buf[ETHERNET_MTU];
        int len;

        len = read(utunfd, buf, ETHERNET_MTU);

        // First 4 bytes of read data are the AF: 2 for AF_INET, 1E for
        // AF_INET6, etc.. MacOS uses little endian by default.
        int le_protocol = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
        std::cout << "transmission protocol: " << le_protocol << "\n";

        if (le_protocol != 2) {
            std::cout << "received non ipv4 packet, ignoring...\n";
            continue;
        }

        std::span<uint8_t> s{reinterpret_cast<uint8_t*>(buf), ETHERNET_MTU};
        IPv4Packet packet = IPv4Packet(s);
        if (packet.get_protocol() != 6) {
            std::cout << "received non TCP packet, ignoring...";
            continue;
        }
        TcpPacket tcp = TcpPacket(packet.get_body());
        std::cout << std::format("{}:{} -> {}:{} {}b of TCP\n", packet.source(),
                                 tcp.get_source_port(), packet.destination(),
                                 tcp.get_destination_port(), tcp.get_data().size());
        tcp.print_seq();

        for (int i{4}; i < len; i++) {
            printf("%02x ", buf[i]);
            if ((i - 4) % 16 == 15)
                printf("\n");
        }
        printf("\n");
    }

    return (0);
}
