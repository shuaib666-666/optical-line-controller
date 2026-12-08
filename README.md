# Optical Line Controller (精密光学产线多工位上位机与安全验证平台)

[![Industrial Core CI & Security Verification](https://github.com/shuaib666-666/optical-line-controller/actions/workflows/ci.yml/badge.svg)](https://github.com/shuaib666-666/optical-line-controller/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)
![MFC](https://img.shields.io/badge/UI-Windows%20MFC-0078D6.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

一个面向精密制造 / 光学组装产线的开源 Demo，展示 **C++ / MFC Windows 上位机工程实现**、**Python 虚拟产线与安全模糊测试平台**，以及 **AI 辅助编码 + 人工 Code Review + 安全性验证** 的完整工程闭环。

## 实机联调效果

下图为 Windows MFC 上位机连接 Python 虚拟产线 PLC（开启 `--fault-mode corrupt` 畸形/超长包故障注入模式）的实机运行效果——在持续注入 144 字节噪声与 16 个恶意超长伪造帧的工况下，上位机保持零崩溃，正常完成 Token 鉴权、心跳保活与 3 次 AOI 检测（良率 `3/3 (100.0%)`）：

![MFC Industrial Host Live Demo](docs/images/mfc_host_demo.jpg)

## 项目架构

```text
optical-line-controller/
├── core/                         # 纯 C++17 核心通信与安全引擎（无 UI 耦合）
│   ├── include/
│   │   ├── ring_buffer.h         # 固定容量环形缓冲区（防高并发 OOM / 越界）
│   │   ├── protocol.h            # 二进制工业帧协议（粘包/断包状态机 + CRC16）
│   │   ├── command_validator.h   # 指令白名单、防注入校验、机械软限位、IP/Token 鉴权
│   │   ├── safe_queue.h          # 有界线程安全队列（工作线程 <-> MFC UI 解耦）
│   │   ├── tcp_client.h          # WinSock2 RAII 异步客户端（心跳 + 指数退避断线重连）
│   │   └── yield_logger.h        # AOI 良率统计 + 防公式注入与按大小轮转 CSV 日志
│   ├── src/                      # 对应实现
│   ├── tests/test_core.cpp       # C++ 核心单元测试
│   └── CMakeLists.txt            # CMake 构建配置
├── mfc_ui/                       # Windows MFC 上位机工程（Visual Studio 2022）
│   ├── OpticalLineHost.vcxproj   # VS2022 MFC 工程文件（Unicode / Dynamic MFC / W4）
│   ├── OpticalLineHost.rc        # 对话框资源（连接、状态、解析统计、运动控制、AOI、E-STOP）
│   ├── MainDlg.h / MainDlg.cpp   # PostMessage 异步 UI 刷新 + 有界日志防内存泄漏
│   └── OpticalLineHostApp.*      # Debug 模式自动启用 CRT 内存泄漏检测
├── python_sim/                   # Python 虚拟产线仿真与自动化安全验证（零第三方依赖）
│   ├── protocol.py               # 与 C++ 字节级对齐的协议编解码与校验器
│   ├── virtual_plc_server.py     # asyncio 虚拟三轴/AOI 下位机（支持 5 种故障注入模式）
│   ├── security_fuzzer.py        # 自动化安全与稳定性测试套件（6 大核心场景）
│   └── soak_benchmark.py         # 高并发长稳压测与安全拦截报告生成器
├── .github/workflows/ci.yml      # GitHub Actions：MSVC 编译单测 + Python 压测 + cppcheck
└── docs/
    ├── AI_CODE_REVIEW_AUDIT.md   # AI 辅助开发与人工逐行 Code Review 缺陷修复实录
    └── examples/
        └── ai_vulnerable_draft.cpp  # AI 初版典型漏洞对照样本（供 Code Review 比对）
```

## 核心安全与稳定性特性

1. **工业通信防粘包 / 断包 / 缓冲区溢出**：
   - 采用 `0xAA 0x55 | CmdID(1B) | Seq(2B) | Length(2B) | Payload(N) | CRC16-Modbus(2B)` 二进制帧。
   - 强制限制 `kMaxPayloadSize = 1024`，遇到恶意超长长度字段直接丢弃同步头并计数，杜绝 Buffer Overflow 与 OOM。
2. **MFC 跨线程安全与零内存泄漏**：
   - Socket 收发完全运行在独立工作线程，绝不直接操作 `CWnd`/UI 控件；通过 `SafeQueue` + `::PostMessage(WM_APP_DEVICE_EVENT)` 异步刷新，并在 `OnDestroy` 阶段原子关闭回调防止野指针。
   - 日志列表严格限制上限（500 行），Debug 构建启用 `_CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_LEAK_CHECK_DF)`。
3. **产线指令防注入与越权防护**：
   - 运动指令采用严格字符白名单与数值范围校验（例如光学 Z 轴对焦软限位 `[0, 80mm]`），拦截 `\r\n`、`|`、`&`、`;` 等注入字符。
   - 默认仅绑定/放行白名单 IP（`127.0.0.1`），并采用常量时间比较校验会话 Token，防止未授权端口访问。
4. **异常断线自愈**：
   - Socket 设置收发超时（1000ms），避免断线或退出时线程卡死；支持心跳探测与指数退避自动重连（500ms ~ 8000ms）。

## 快速运行

### 1. 运行 Python 安全与稳定性自动化测试（无需任何第三方库）
```powershell
python python_sim\security_fuzzer.py
python python_sim\soak_benchmark.py --duration 3 --clients 6 --report docs\SOAK_REPORT.md
```

### 2. 启动虚拟产线 PLC（支持故障注入模式）
```powershell
# 正常模式
python python_sim\virtual_plc_server.py --host 127.0.0.1 --port 9000 --fault-mode normal

# 故障注入模式（可选：sticky 粘包 / fragment 断包 / corrupt 畸形包 / drop 随机断线）
python python_sim\virtual_plc_server.py --host 127.0.0.1 --port 9000 --fault-mode corrupt
```

### 3. 编译运行 C++ 核心测试与 MFC 上位机
需要安装 **Visual Studio 2026（工具集 `v145`）** 或 **Visual Studio 2022（重定目标为 `v143`）**，勾选「使用 C++ 的桌面开发」及单个组件「C++ MFC (x86 和 x64)」：
- **MFC 上位机**：直接用 Visual Studio 打开 `mfc_ui\OpticalLineHost.vcxproj`，选择 `Debug | x64` 或 `Release | x64` 生成并运行。
- **C++ 核心单测**：在 `core/` 目录使用 CMake 构建并运行 `test_core`。

## 人工 Code Review 记录
详见 [docs/AI_CODE_REVIEW_AUDIT.md](docs/AI_CODE_REVIEW_AUDIT.md)，完整记录了使用 AI 工具生成初版代码后，人工逐行审查发现并修复的 6 类高危工业代码隐患。
