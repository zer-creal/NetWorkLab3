#define WIN32
//#define DEBUG
#define _CRT_SECURE_NO_WARNINGS
#include<iostream>
#include<vector>
#include<chrono>
#include <codecvt> 
#include<iomanip>
#include "pcap.h"
#include"tool.h"

Bag g_bag;
long long  cnt = 0;

auto g_start_time = std::chrono::steady_clock::now();  
void Getpacket(u_char* param, const struct pcap_pkthdr* header, const u_char* pkt_data) {
	std::ofstream& file = *(std::ofstream*)param;
    // time
    struct tm *ltime;
    char timer[64];
    time_t local_time_sec; 

    // MAC
    EthernetHeader * eth = (struct EthernetHeader*)pkt_data;
	char srcMac[18];
	sprintf((char*)srcMac, "%02X:%02X:%02X:%02X:%02X:%02X", eth->srcMac[0], eth->srcMac[1], eth->srcMac[2], eth->srcMac[3], eth->srcMac[4], eth->srcMac[5]);
	char destMac[18];
	sprintf((char*)destMac, "%02X:%02X:%02X:%02X:%02X:%02X", eth->destMac[0], eth->destMac[1], eth->destMac[2], eth->destMac[3], eth->destMac[4], eth->destMac[5]);
    // IP
	IPHeader* ip = (struct IPHeader*)(pkt_data + sizeof(EthernetHeader));
	char srcIP[16];
	sprintf((char*)srcIP, "%d.%d.%d.%d", (ip->srcIP & 0xFF), ((ip->srcIP >> 8) & 0xFF), ((ip->srcIP >> 16) & 0xFF), ((ip->srcIP >> 24) & 0xFF));
	char destIP[16];
	sprintf((char*)destIP, "%d.%d.%d.%d", (ip->destIP & 0xFF), ((ip->destIP >> 8) & 0xFF), ((ip->destIP >> 16) & 0xFF), ((ip->destIP >> 24) & 0xFF));


    // 获取时间戳
	local_time_sec = header->ts.tv_sec;
    ltime = localtime(&local_time_sec);
    strftime(timer, sizeof(timer), "%Y-%m-%d %H:%M:%S", ltime);
	std::string Time = std::string(timer) + "." + std::to_string(header->ts.tv_usec);

    // 写入文件
    csv_write(file, Time, srcMac, srcIP, destMac, destIP, header->len);
    
    BagItem item1 = { srcMac, srcIP, SOURCE };
	BagItem item2 = { destMac, destIP, DESTINATION };
    if(g_bag.count(item1)==0) {
        g_bag[item1] = header->len;
    } else {
        g_bag[item1] += header->len;
    }
    if (g_bag.count(item2) == 0) {
        g_bag[item2] = header->len;
    }
    else {
        g_bag[item2] += header->len;
    }
    

    // 流量统计表输出
    auto now = std::chrono::steady_clock::now();
    auto cost = std::chrono::duration_cast<std::chrono::seconds> (now - g_start_time).count();
    if (cost >= 5) {
        cnt++;
        std::cout << "------------------  " << cnt * 10 << "s  ------------------" << std::endl;

        // 输出 SRC（左对齐，宽度固定）
        std::cout << std::left;
        std::cout << "SRC:" << std::endl
            << std::setw(20) << "MAC"
            << std::setw(20) << "IP"
            << std::setw(10) << "SUM_LEN" << std::endl;

        for (const auto& [item, sum] : g_bag) {
            if (item.pattern == SOURCE) {
            std::cout<< std::setw(20) << item.mac
                    << std::setw(20) << item.ip
                    << std::setw(10) << sum << std::endl;
            }
        }

        std::cout << std::endl;
        // 输出 DST
        std::cout << "DST:" << std::endl
            << std::setw(20) << "MAC"
            << std::setw(20) << "IP"
            << std::setw(10) << "SUM_LEN" << std::endl;

        for (const auto& [item, sum] : g_bag) {
            if (item.pattern == DESTINATION) {
                
           std::cout<< std::setw(20) << item.mac
                    << std::setw(20) << item.ip
                    << std::setw(10) << sum << std::endl;
            }
        }

        g_bag.clear();
        g_start_time = now;
    }
    



//#ifdef DEBUG
//    std::cout << "Time: " << Time << "  "
//        << "MAC-SRC: "<< srcMac << " "
//        << "MAC-DEST: " << destMac << " "
//		<< "IP-SRC: " << srcIP << " "
//		<< "IP-DEST: " << destIP << " "
//        << "len: " << header->len << std::endl;
//#endif 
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
    else std:: cout << "success!!" << std::endl;
#endif 

    //  print the list   
    for (d = alldevs; d != nullptr;d = d->next) {
        std::cout << ++i << "." << d->name;
        if (d->description) {
            std::cout << d->description << std::endl;;
		}
		else std:: cout << "No description"   << std::endl;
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
    std::cout<<"get device: " << d->name << std::endl;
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

	std::ofstream cfile = Csv_open("./resource/captureLog.csv", "Time","MAC-src","IP-src","MAC-dest","IP-dest","frame-len");


    std::cout << "Listening on...." << std::endl;
    pcap_loop(dev, 0, Getpacket,(u_char*)&cfile);

    pcap_close(dev);
	cfile.close();
	std::cout << "capture complete!!  the capture file is saved as ./resource/captureLog.csv" << std::endl;
	return 0;

}

