/**
 * ============================================================================
 * AUDIT CASE STUDY ONLY — DO NOT USE IN PRODUCTION!
 * ============================================================================
 * This file preserves a representative "raw AI-generated draft" for an
 * industrial C++/MFC host receiver so reviewers can compare each defect
 * against the hardened production implementation in `core/` and `mfc_ui/`.
 */

#include <cstring>
#include <string>

// DEFECT 1 (Buffer Overflow + TCP Sticking/Fragmentation Ignored):
// Assumes every recv() returns exactly one complete frame and copies
// `hdr->payload_len` bytes directly into a fixed 256-byte stack buffer
// without bounds checking or CRC verification.
// -> Fixed in: core/src/protocol.cpp (RingBuffer + kMaxPayloadSize + CRC16)
struct RawHeader {
    unsigned char magic[2];
    unsigned char cmd_id;
    unsigned short payload_len;
};

void NaiveOnRecv_VULNERABLE(const unsigned char* rx_data, int rx_len) {
    if (rx_len < 5) return;
    const auto* hdr = reinterpret_cast<const RawHeader*>(rx_data);
    char stack_buf[256];
    // BUG: If hdr->payload_len == 4000, classic stack buffer overflow!
    // BUG: If two frames arrive together (粘包), the second frame is silently lost!
    // BUG: If one frame splits across two recv() calls (断包), reads garbage!
    std::memcpy(stack_buf, rx_data + 5, hdr->payload_len);
    (void)stack_buf;
}

// DEFECT 2 (Memory Leak on Error Path + Unbounded Allocation):
// Allocates raw heap memory from untrusted length and leaks on early return.
// -> Fixed in: core/include/ring_buffer.h & core/src/tcp_client.cpp (RAII)
char* NaiveAllocBuffer_VULNERABLE(int untrusted_len, bool peer_ok) {
    char* buf = new char[untrusted_len];  // BUG: negative or huge len -> OOM/crash
    if (!peer_ok) {
        return nullptr;  // BUG: memory leak! `buf` is never deleted.
    }
    return buf;
}

// DEFECT 3 (MFC Cross-Thread UI Access Conflict / Crash):
// Directly mutates an MFC CWnd / CListBox from a background WinSock thread.
// -> Fixed in: mfc_ui/MainDlg.cpp (SafeQueue + ::PostMessage + ui_alive_ guard)
/*
UINT WorkerThread_VULNERABLE(LPVOID pParam) {
    CMainDlg* dlg = static_cast<CMainDlg*>(pParam);
    // BUG: MFC CWnd handle maps are thread-local! Calling AddString() or
    // SetDlgItemText() from a worker thread causes assertion failures,
    // race conditions, or random crashes on production PCs.
    dlg->m_listLog.AddString(_T("Frame received"));
    return 0;
}
*/

// DEFECT 4 (Command Injection & Missing Mechanical Soft Limits):
// Directly concatenates operator/network input into a controller command string.
// -> Fixed in: core/src/command_validator.cpp (strict whitelist + axis limits)
std::string NaiveBuildAxisCommand_VULNERABLE(const std::string& axis,
                                             const std::string& pos) {
    // BUG: An input like pos = "10\r\nRESET" injects a second controller command.
    // BUG: No Z-axis [0, 80mm] travel limit check -> risk of optical lens crash!
    return "MOVE " + axis + " " + pos + "\r\n";
}
