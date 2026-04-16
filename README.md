# NetWorkLab3

## 项目简介

本项目是一个网络实验室项目，包含 WpdPack 库和 NetWorkLAB3 实验代码。WpdPack 是一个用于网络数据包捕获和分析的库，而 NetWorkLAB3 包含了三个网络实验任务的实现。

## 项目结构

```
├── Include/           # 头文件目录
│   ├── pcap/          # pcap 相关头文件
│   ├── Packet32.h     # 网络数据包捕获头文件
│   ├── Win32-Extensions.h # Windows 扩展头文件
│   └── 其他头文件
├── Lib/               # 库文件目录
│   ├── x64/           # 64位库文件
│   │   ├── Packet.lib
│   │   └── wpcap.lib
│   ├── Packet.lib     # 32位库文件
│   └── wpcap.lib
├── NetWorkLAB3/       # 网络实验室项目
│   ├── Task3/         # 实验任务3
│   ├── Task4/         # 实验任务4
│   ├── Task5/         # 实验任务5
│   └── NetWorkLAB3.slnx # 解决方案文件
└── README.md          # 项目说明文件
```

## 环境要求

- Windows 操作系统
- Visual Studio 2019 或更高版本
- C++ 编译环境

## 如何编译和运行

1. 打开 `NetWorkLAB3/NetWorkLAB3.slnx` 解决方案文件
2. 选择目标平台（x64）
3. 构建解决方案（Build Solution）
4. 运行生成的可执行文件（位于 `NetWorkLAB3/x64/Debug/` 目录）

## 功能说明

### Task3
- 网络数据包捕获功能
- 分析网络流量
- 生成捕获日志

### Task4
- 网络数据包分析
- 协议解析
- 数据统计

### Task5
- FTP 登录分析
- 网络安全检测
- 日志分析

## 许可证

本项目基于 WpdPack 库，WpdPack 的许可证信息请参考相关文档。

## 贡献

如有问题或建议，请提交 issue 或 pull request。

## 联系方式

项目维护者：[zer-creal](https://github.com/zer-creal)

---

*最后更新：2026年4月16日*