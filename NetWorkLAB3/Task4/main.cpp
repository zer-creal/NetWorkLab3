#define WIN32
//#define DEBUG
#define _CRT_SECURE_NO_WARNINGS
#include<iostream>
#include<vector>
#include<chrono>
#include <codecvt>  
#include<iomanip>
#include"pcap.h"
#include"tool.h"


void Getpacket(u_char* param, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    std::ofstream& file = *(std::ofstream*)param;
    struct tm* ltime;
    char date[32];
    char timer[32];
    time_t local_time_sec;

    char srcMac[18];
    char destMac[18];
    char srcIP[16];
    char destIP[16];

    // 处理时间戳
    local_time_sec = header->ts.tv_sec;
    ltime = localtime(&local_time_sec);
    strftime(date, sizeof(date), "%Y-%m-%d", ltime);
    strftime(timer, sizeof(timer), "%H:%M:%S", ltime);

    // 处理MAC地址
    EthernetHeader* eth = (struct EthernetHeader*)pkt_data;
    sprintf_s(srcMac, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->srcMac[0], eth->srcMac[1], eth->srcMac[2], eth->srcMac[3], eth->srcMac[4], eth->srcMac[5]);
    sprintf_s(destMac, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->destMac[0], eth->destMac[1], eth->destMac[2], eth->destMac[3], eth->destMac[4], eth->destMac[5]);

    // 只处理 IPv4
    if (ntohs(eth->etherType) == 0x0800)
    {
        IPHeader* ip = (struct IPHeader*)(pkt_data + sizeof(EthernetHeader));

       
        sprintf_s(srcIP, "%d.%d.%d.%d",
            (ip->srcIP >> 24) & 0xFF,
            (ip->srcIP >> 16) & 0xFF,
            (ip->srcIP >> 8) & 0xFF,
            ip->srcIP & 0xFF);
        sprintf_s(destIP, "%d.%d.%d.%d",
            (ip->destIP >> 24) & 0xFF,
            (ip->destIP >> 16) & 0xFF,
            (ip->destIP >> 8) & 0xFF,
            ip->destIP & 0xFF);

        // 处理 TCP
        if (ip->protocol == 6)
        {
            int ipHeaderLen = (ip->versionAndHeaderLength & 0x0F) * 4;
            TCPHeader* tcp = (struct TCPHeader*)(pkt_data + sizeof(EthernetHeader) + ipHeaderLen);
            int tcpHeaderLen = ((tcp->doff_res >> 4) & 0x0F) * 4;

            int totalHeadersLen = sizeof(EthernetHeader) + ipHeaderLen + tcpHeaderLen;
            int tcpDataLen = (int)header->len - totalHeadersLen;

            if (tcpDataLen <= 0 || tcpDataLen > 65535) {
                return;
            }

            const char* tcpData = (const char*)(pkt_data + totalHeadersLen);
            char tempBuf[4096] = { 0 };
            if (tcpDataLen < 4096) {
                memcpy(tempBuf, tcpData, tcpDataLen);
            } else {
                memcpy(tempBuf, tcpData, 4095);
            }
            const char* safeData = tempBuf;

            unsigned short dstPort = ntohs(tcp->destPort);
            unsigned short srcPort = ntohs(tcp->srcPort);

            bool isHttp = (dstPort == 80 || srcPort == 80);
            if (!isHttp) {
                return;
            }

            bool isResponse = (strstr(safeData, "HTTP/") != nullptr && dstPort == 80);

            char user[128] = { 0 };
            char pass[128] = { 0 };

            if (!isResponse) {
                const char* bodyStart = strstr(safeData, "\r\n\r\n");
                if (bodyStart) {
                    bodyStart += 4;
                    int bodyLen = tcpDataLen - (int)(bodyStart - safeData);
                    if (bodyLen > 0 && bodyLen < 4096) {
                        const char* userPatterns[] = { "username=", "user=", "login=", "uname=" };
                        const char* passPatterns[] = { "password=", "pass=", "pwd=" };

                        for (int i = 0; i < 4 && strlen(user) == 0; i++) {
                            const char* u = strstr(bodyStart, userPatterns[i]);
                            if (u && u < bodyStart + bodyLen) {
                                u += strlen(userPatterns[i]);
                                if (*u == '"' || *u == ' ') u++;
                                const char* uEnd = u;
                                while (uEnd < bodyStart + bodyLen && *uEnd != '&' && *uEnd != '"' && *uEnd != ' ' && *uEnd != '\r' && *uEnd != '\n' && *uEnd != '\0') uEnd++;
                                int len = (int)(uEnd - u);
                                if (len > 0 && len < 127) {
                                    strncpy(user, u, len);
                                    user[len] = '\0';
                                }
                            }
                        }

                        for (int i = 0; i < 3 && strlen(pass) == 0; i++) {
                            const char* p = strstr(bodyStart, passPatterns[i]);
                            if (p && p < bodyStart + bodyLen) {
                                p += strlen(passPatterns[i]);
                                if (*p == '"' || *p == ' ') p++;
                                const char* pEnd = p;
                                while (pEnd < bodyStart + bodyLen && *pEnd != '&' && *pEnd != '"' && *pEnd != ' ' && *pEnd != '\r' && *pEnd != '\n' && *pEnd != '\0') pEnd++;
                                int len = (int)(pEnd - p);
                                if (len > 0 && len < 127) {
                                    strncpy(pass, p, len);
                                    pass[len] = '\0';
                                }
                            }
                        }
                    }
                }
            }

            bool success = false;
            if (isResponse) {
                const char* statusCode = strstr(safeData, "HTTP/");
                if (statusCode) {
                    statusCode += 5;
                    if (strncmp(statusCode, "200", 3) == 0) {
                        if (strstr(safeData, "Set-Cookie") || strstr(safeData, "Location:") ||
                            strstr(safeData, "success") || strstr(safeData, "token") ||
                            strstr(safeData, "session") || !strstr(safeData, "error")) {
                            success = true;
                        }
                    } else if (strncmp(statusCode, "302", 3) == 0 && !strstr(safeData, "error")) {
                        success = true;
                    }
                }
            }

            if (strlen(user) > 0 || strlen(pass) > 0) {
                csv_write(file,
                    std::string(date) + " " + std::string(timer),
                    srcMac, srcIP,
                    destMac, destIP,
                    (strlen(user) > 0 ? user : "---"),
                    (strlen(pass) > 0 ? pass : "---"),
                    (isResponse ? (success ? "SUCCEED" : "FAILED") : "---"));
            }
            else if (isHttp && tcpDataLen > 0) {
                csv_write(file,
                    std::string(date) + " " + std::string(timer),
                    srcMac, srcIP,
                    destMac, destIP,
                    "---",
                    "---",
                    (isResponse ? "HTTP-RESP" : "HTTP-REQ"));
            }
#ifdef DEBUG
            if (strlen(user) > 0 || strlen(pass) > 0) {
                std::cout << ">>> CAPTURED: " << date << " " << timer << " | "
                    << srcIP << ":" << srcPort << " -> " << destIP << ":" << dstPort
                    << " | User: " << (strlen(user) > 0 ? user : "---")
                    << " | Pass: " << (strlen(pass) > 0 ? pass : "---")
                    << " | " << (isResponse ? "RESP" : "REQ") << std::endl;
            }
            else {
                static int printCount = 0;
                if (printCount < 5 && tcpDataLen > 0) {
                    std::cout << ">>> HTTP (no creds): " << destIP << ":" << dstPort
                        << " len=" << tcpDataLen << " data=";
                    for (int i = 0; i < (tcpDataLen < 64 ? tcpDataLen : 64); i++) {
                        if (safeData[i] >= 32 && safeData[i] < 127) std::cout << safeData[i];
                        else std::cout << '.';
                    }
                    std::cout << std::endl;
                    printCount++;
                }
            }
#endif
        }

    }

}

int main()
{
    // parameters to capture
    // Find all available devices 
    pcap_if_t* alldevs;
    pcap_if_t* d;

    // get all devices count 
    int i = 0;
    int inum;

    // error buffer 
    char errbuff[PCAP_ERRBUF_SIZE];

    // the device to get information
    pcap_t* dev;



    // get all devices 
    if (pcap_findalldevs(&alldevs, errbuff) == -1)
    {
        std::cerr << "Error in pcap_findalldevs: " << errbuff << std::endl;
        return -1;
    }
#ifdef DEBUG
    else std::cout << "success!!" << std::endl;
#endif 

    //  print the list   
    for (d = alldevs; d != nullptr;d = d->next) {
        std::cout << ++i << "." << d->name;
        if (d->description) {
            std::cout << d->description << std::endl;;
        }
        else std::cout << "No description" << std::endl;
    }
    if (i == 0) {
        std::cout << "No interfaces found! Make sure WinPcap is installed." << std::endl;
        pcap_freealldevs(alldevs);
        return -1;
    }


    // select a device to capture   
    std::cin >> inum;
    if (inum < 1 || inum >i) {
        std::cerr << "Interface number out of range." << std::endl;
        pcap_freealldevs(alldevs);
        return -1;
    }
    for (d = alldevs, i = 0;i < inum - 1;i++, d = d->next);
#ifdef DEBUG
    std::cout << "get device: " << d->name << std::endl;
#endif 
    if ((dev = pcap_open_live(
        d->name, //name of device
        65536, // portion of packet to capture
        1, // promiscuous mode
        1000, // read timeout
        errbuff // error buffer
    )) == nullptr) {
        std::cerr << "Couldn't open device " << d->name << ": " << errbuff << std::endl;
        pcap_freealldevs(alldevs);
        return -1;
    }
    pcap_freealldevs(alldevs);

#ifdef DEBUG
    std::cout << "open-device success!!" << std::endl;
#endif 

    std::ofstream cfile = Csv_open("./resource/captureLog.csv", "Time", "MAC-src", "IP-src", "MAC-dest", "IP-dest", "User", "Password", "Login-Result");


    std::cout << "Listening on...." << std::endl;
    pcap_loop(dev, 0, Getpacket, (u_char*)&cfile);

    pcap_close(dev);
    cfile.close();
    std::cout << "capture complete!!  the capture file is saved as ./resource/captureLog.csv" << std::endl;
    return 0;

}