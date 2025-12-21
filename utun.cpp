#include <iostream>
#include <net/if_utun.h>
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

// Originally by by Jonathan Levin, then modified.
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
    sc.sc_unit = 21; /* Only have one, in this example... */

    // If the connect is successful, a tun%d device will be created, where "%d"
    // is our unit number -1

    if (connect(fd, (struct sockaddr*)&sc, sizeof(sc)) == -1) {
        perror("connect(AF_SYS_CONTROL)");
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char** argv) {
    int utunfd = tun();

    if (utunfd == -1) {
        fprintf(stderr, "Unable to establish UTUN descriptor - aborting\n");
        exit(1);
    }

    std::cout << "Successfully established UTUN interface" << "\n";

    while (true) {
        unsigned char buf[1500];
        int len;
        int i;

        len = read(utunfd, buf, 1500);

        // First 4 bytes of read data are the AF: 2 for AF_INET, 1E for
        // AF_INET6, etc.. MacOS uses little endian by default.
        int le_protocol = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
        std::cout << "protocol: " << le_protocol << "\n";

        if (le_protocol != 2) {
            std::cout << "received non ipv4 packet, ignoring...\n";
            continue;
        }

        for (i = 4; i < len; i++) {
            printf("%02x ", buf[i]);
            if ((i - 4) % 16 == 15)
                printf("\n");
        }
        printf("\n");
    }

    return (0);
}
