#define WIN32
#define _CRT_SECURE_NO_WARNINGS
#include<iostream>
#include "pcap.h"
#include "tool.h"

struct tm* ltime;
char timestr[32];

void gettime(char* buffer) {
    time_t local_time_sec;
    local_time_sec = time(nullptr);
    ltime = localtime(&local_time_sec);
    strftime(buffer, 32, "%Y-%m-%d %H:%M:%S", ltime);
}

void packet_handler(u_char* param, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    std::ofstream& file = *(std::ofstream*)param;

    EthernetHeader* eth = (EthernetHeader*)pkt_data;
    if (ntohs(eth->etherType) != 0x0800) return;

    IPHeader* ip = (IPHeader*)(pkt_data + sizeof(EthernetHeader));
    int ipHeaderLen = (ip->versionAndHeaderLength & 0x0F) * 4;
    if (ip->protocol != 6) return;

    TCPHeader* tcp = (TCPHeader*)(pkt_data + sizeof(EthernetHeader) + ipHeaderLen);
    int tcpHeaderLen = ((tcp->doff_res >> 4) & 0x0F) * 4;
    unsigned short srcPort = ntohs(tcp->srcPort);
    unsigned short dstPort = ntohs(tcp->destPort);

    int totalHeadersLen = sizeof(EthernetHeader) + ipHeaderLen + tcpHeaderLen;
    int tcpDataLen = (int)header->len - totalHeadersLen;
    if (tcpDataLen <= 0 || tcpDataLen > 4096) return;

    const char* tcpData = (const char*)(pkt_data + totalHeadersLen);

    char srcMac[18];
    sprintf_s(srcMac, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->srcMac[0], eth->srcMac[1], eth->srcMac[2],
        eth->srcMac[3], eth->srcMac[4], eth->srcMac[5]);

    char destMac[18];
    sprintf_s(destMac, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->destMac[0], eth->destMac[1], eth->destMac[2],
        eth->destMac[3], eth->destMac[4], eth->destMac[5]);

    char srcIP[16];
    sprintf_s(srcIP, "%d.%d.%d.%d",
        (ip->srcIP >> 24) & 0xFF, (ip->srcIP >> 16) & 0xFF,
        (ip->srcIP >> 8) & 0xFF, ip->srcIP & 0xFF);

    char destIP[16];
    sprintf_s(destIP, "%d.%d.%d.%d",
        (ip->destIP >> 24) & 0xFF, (ip->destIP >> 16) & 0xFF,
        (ip->destIP >> 8) & 0xFF, ip->destIP & 0xFF);

    static char currentUser[128] = { 0 };
    static char currentPass[128] = { 0 };
    static bool hasUser = false;

    if (strstr(tcpData, "USER ") == tcpData) {
        const char* userStart = tcpData + 5;
        const char* userEnd = strchr(userStart, '\r');
        if (userEnd && userEnd - userStart < 127) {
            strncpy(currentUser, userStart, userEnd - userStart);
            currentUser[userEnd - userStart] = '\0';
            hasUser = true;
        }
    }
    else if (strstr(tcpData, "PASS ") == tcpData) {
        const char* passStart = tcpData + 5;
        const char* passEnd = strchr(passStart, '\r');
        if (passEnd && passEnd - passStart < 127) {
            strncpy(currentPass, passStart, passEnd - passStart);
            currentPass[passEnd - passStart] = '\0';
        }
    }

    if (strstr(tcpData, "230 ")) {
        if (hasUser && strlen(currentUser) > 0) {
            gettime(timestr);
            csv_write(file, timestr, srcMac, srcIP, destMac, destIP,
                currentUser, currentPass, "SUCCEED");
            memset(currentUser, 0, 128);
            memset(currentPass, 0, 128);
            hasUser = false;
        }
    }
    else if (strstr(tcpData, "530 ")) {
        if (hasUser && strlen(currentUser) > 0) {
            gettime(timestr);
            csv_write(file, timestr, srcMac, srcIP, destMac, destIP,
                currentUser, currentPass, "FAILED");
            memset(currentUser, 0, 128);
            memset(currentPass, 0, 128);
            hasUser = false;
        }
    }
}

int main() {
    pcap_if_t* alldevs;
    pcap_if_t* d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0, inum;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::cerr << "Error in pcap_findalldevs: " << errbuf << std::endl;
        return -1;
    }

    for (d = alldevs; d != nullptr; d = d->next) {
        std::cout << ++i << ". " << d->name;
        if (d->description) std::cout << " (" << d->description << ")";
        std::cout << std::endl;
    }
    if (i == 0) {
        std::cout << "No interfaces found!" << std::endl;
        return -1;
    }

    std::cout << "Enter the interface number (1-" << i << "): ";
    std::cin >> inum;

    if (inum < 1 || inum > i) {
        std::cerr << "Interface number out of range." << std::endl;
        pcap_freealldevs(alldevs);
        return -1;
    }

    for (d = alldevs, i = 0; i < inum - 1; d = d->next, i++);

    pcap_t* dev = pcap_open_live(d->name, 65536, 1, 1000, errbuf);
    if (!dev) {
        std::cerr << "Couldn't open device: " << errbuf << std::endl;
        pcap_freealldevs(alldevs);
        return -1;
    }

    pcap_freealldevs(alldevs);

    std::ofstream cfile = Csv_open("./resource/ftp_login_log.csv",
        "Time", "MAC-src", "IP-src", "MAC-dest", "IP-dest",
        "Login", "Password", "Result");

    std::cout << "Listening on FTP (port 21)..." << std::endl;
    pcap_loop(dev, 0, packet_handler, (u_char*)&cfile);

    pcap_close(dev);
    cfile.close();
    std::cout << "Capture complete! Log saved to ./resource/ftp_login_log.csv" << std::endl;
    return 0;
}