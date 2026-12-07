# AI 辅助开发与人工 Code Review 安全审计实录

本文档记录在本项目开发过程中，使用 AI 辅助编码工具（如 Antigravity / Copilot / Codex）快速生成模块骨架后，通过**人工逐行 Code Review + 静态分析 + Python 故障注入验证**拦截并修复的 6 类典型高危问题。

> 典型漏洞对照代码已保留在 [docs/examples/ai_vulnerable_draft.cpp](examples/ai_vulnerable_draft.cpp)，可直接与 `core/`、`mfc_ui/` 的加固版本逐行比对。

---

## 审查清单（Industrial C++/MFC Code Review Checklist）

| 序号 | 风险类别 | AI 初版常见隐患 | 人工审查后的安全实现 | 代码位置 |
|---|---|---|---|---|
| 1 | **MFC 跨线程 UI 冲突** | 在工作线程回调中直接调用 `m_listLog.AddString()` / `SetDlgItemText()`，或使用 `SendMessage` 导致关闭窗口时死锁 | 工作线程仅向 `SafeQueue` 投递事件并调用 `::PostMessage`，配合 `std::atomic<bool> ui_alive_` 与 `::IsWindow(hwnd)` 守卫；UI 线程批量消费 | `mfc_ui/MainDlg.cpp` |
| 2 | **TCP 粘包/断包与缓冲区溢出** | `recv()` 返回后直接强转结构体指针，未校验 `payload_len` 上限即 `memcpy` 到固定栈数组 | 引入固定容量 `RingBuffer` + 帧头/长度/CRC16 状态机；强制校验 `payload_len <= 1024`，超限直接丢弃同步头并重同步 | `core/src/protocol.cpp` |
| 3 | **指针越界与内存泄漏** | 手写 `new char[len]` / 裸指针偏移解析，异常分支遗漏 `delete[]` 或漏 `closesocket()`；日志列表无限追加导致 7×24 运行内存泄漏 | 全面使用 `std::vector`、RAII `WinSockGuard` 与锁保护 `CloseSocketLocked()`；UI 日志上限裁剪（500 行）；Debug 启用 `_CrtSetDbgFlag` 自动泄漏检测 | `core/src/tcp_client.cpp`, `mfc_ui/OpticalLineHostApp.cpp` |
| 4 | **工业指令注入与机械越界** | 直接字符串拼接下发控制指令，未过滤 `\r\n`、`|`、`;` 等控制字符，未校验光学 Z 轴行程与速度上限 | 采用严格正则/字符白名单 + `std::strtod` 有限值检查 + 分轴机械软限位（如 Z 轴 `[0, 80mm]`），客户端与服务端双端校验 | `core/src/command_validator.cpp`, `python_sim/protocol.py` |
| 5 | **未授权端口访问** | 服务端默认监听 `0.0.0.0` 且无身份校验，局域网任意主机均可下发运动指令 | 默认仅监听 `127.0.0.1`，强制 IP 白名单 + 常量时间比较（`hmac.compare_digest` / `ConstantTimeEquals`）的会话 Token 握手 | `core/src/command_validator.cpp`, `python_sim/virtual_plc_server.py` |
| 6 | **断线卡死与高并发 OOM** | 阻塞式 `recv()` 无超时导致退出/断线挂死；无界队列在产线突发报警时撑爆内存 | 配置 `SO_RCVTIMEO` / `SO_SNDTIMEO` 超时 + 指数退避重连（500ms~8000ms）；`SafeQueue` 设置固定上限（丢弃最旧遥测保最新状态） | `core/include/safe_queue.h`, `core/src/tcp_client.cpp` |

---

## 自动化验证证据

运行 `python python_sim\security_fuzzer.py` 对上述安全边界进行回归验证：
- `test_01_normal_motion_and_aoi_flow`：正常鉴权、Z 轴移动、AOI 触发与 E-STOP 流程通过。
- `test_02_tcp_sticking_and_single_byte_fragmentation`：5 帧粘包 + 噪声前缀 + 逐字节拆包全部无损还原。
- `test_03_oversized_buffer_overflow_and_corrupted_crc_defense`：65000 字节恶意超长包与篡改 CRC 帧均被拦截，且后续正常帧自动恢复同步。
- `test_04_command_injection_and_axis_soft_limit_blocking`：`\r\nRESET`、`|whoami` 及 Z 轴超程指令全部被拒绝。
- `test_05_unauthorized_token_rejected`：错误 Token 连接被立即拒绝并断开。
- `test_06_high_concurrency_burst_and_abrupt_disconnect`：8 并发客户端高频突发 + 暴力断连无异常崩溃。
