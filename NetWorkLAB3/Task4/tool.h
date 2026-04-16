#pragma once
#include<iostream>
#include<vector>
#include<iomanip>
#include<fstream>
#include<string>
#include <codecvt>  
#include<cstring>
#include <locale>  
#include<cstdint>
#include<unordered_map>
#define SOURCE true
#define DESTINATION false

template<typename... Arg>
inline std::ofstream Csv_open(std::string filepath, Arg... title) {
	std::ofstream cfile(filepath, std::ios::binary | std::ios::trunc);

	const char bom[] = { 0xEF, 0xBB, 0xBF };
	cfile.write(bom, 3);


	bool is_first = true;
	((cfile << (is_first ? "" : ",") << title, is_first = false), ...);
	cfile << std::endl;
	return cfile;
}

template<typename... Arg>
inline void csv_write(std::ofstream& cfile, Arg... data) {
	bool is_first = true;
	((cfile << (is_first ? "" : ",") << data, is_first = false), ...);
	cfile << std::endl;
}

// 定义以太网帧头部和IP数据包头部的结构体
struct EthernetHeader {
	unsigned char destMac[6];
	unsigned char srcMac[6];
	unsigned short etherType;
};


// IP数据包头部结构体
struct IPHeader {
	unsigned char versionAndHeaderLength;
	unsigned char typeOfService;
	unsigned short totalLength;
	unsigned short identification;
	unsigned short flagsAndFragmentOffset;
	unsigned char timeToLive;
	unsigned char protocol;
	unsigned short headerChecksum;
	unsigned int srcIP;
	unsigned int destIP;
};

// TCP数据包头部结构体
struct TCPHeader
{
	unsigned short srcPort;       
	unsigned short destPort;      
	unsigned int   seq;           
	unsigned int   ack;           
	unsigned char  doff_res;      
	unsigned char  flags;         
	unsigned short window;        
	unsigned short checksum;      
	unsigned short urgentPtr;     
};


