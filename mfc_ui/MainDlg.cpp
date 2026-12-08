#include "pch.h"
#include "MainDlg.h"

#include <sstream>

BEGIN_MESSAGE_MAP(CMainDlg, CDialogEx)
    ON_WM_DESTROY()
    ON_BN_CLICKED(IDC_BTN_CONNECT, &CMainDlg::OnBnClickedConnect)
    ON_BN_CLICKED(IDC_BTN_DISCONNECT, &CMainDlg::OnBnClickedDisconnect)
    ON_BN_CLICKED(IDC_BTN_SEND_MOVE, &CMainDlg::OnBnClickedSendMove)
    ON_BN_CLICKED(IDC_BTN_TRIGGER_CAM, &CMainDlg::OnBnClickedTriggerCam)
    ON_BN_CLICKED(IDC_BTN_ESTOP, &CMainDlg::OnBnClickedEstop)
    ON_MESSAGE(WM_APP_DEVICE_EVENT, &CMainDlg::OnDeviceEvent)
END_MESSAGE_MAP()

CMainDlg::CMainDlg(CWnd* pParent)
    : CDialogEx(IDD_MAIN_DIALOG, pParent) {}

CMainDlg::~CMainDlg() {
    ui_alive_.store(false);
    tcp_client_.Stop();
}

void CMainDlg::DoDataExchange(CDataExchange* pDX) {
    CDialogEx::DoDataExchange(pDX);
    DDX_Control(pDX, IDC_LIST_LOG, log_list_);
}

BOOL CMainDlg::OnInitDialog() {
    CDialogEx::OnInitDialog();

    SetDlgItemText(IDC_EDIT_HOST, _T("127.0.0.1"));
    SetDlgItemText(IDC_EDIT_PORT, _T("9000"));
    SetDlgItemText(IDC_EDIT_CMD, _T("AXIS=Z;POS=35.5;SPD=20.0"));

    ui_alive_.store(true);

    // IMPORTANT (MFC Thread Safety):
    // This callback runs on the TCP worker thread. Never touch MFC controls here!
    // Instead, enqueue the event and post a lightweight async message to the UI thread.
    const HWND hwnd = GetSafeHwnd();
    tcp_client_.SetEventCallback([this, hwnd](olc::ClientEvent ev) {
        if (!ui_alive_.load()) {
            return;
        }
        event_queue_.Push(std::move(ev));
        if (::IsWindow(hwnd)) {
            ::PostMessage(hwnd, WM_APP_DEVICE_EVENT, 0, 0);
        }
    });

    AppendLog(_T("[INIT] Optical Line Controller Host ready. Only whitelisted peers allowed."));
    return TRUE;
}

void CMainDlg::OnDestroy() {
    ui_alive_.store(false);
    tcp_client_.Stop();
    CDialogEx::OnDestroy();
}

void CMainDlg::OnBnClickedConnect() {
    CString host_cs;
    CString port_cs;
    GetDlgItemText(IDC_EDIT_HOST, host_cs);
    GetDlgItemText(IDC_EDIT_PORT, port_cs);

    const std::string host = CStringToUtf8(host_cs);
    const int port_num = _ttoi(port_cs);
    if (port_num <= 0 || port_num > 65535) {
        AppendLog(_T("[SECURITY] Invalid port number."));
        return;
    }

    if (!tcp_client_.Start(host, static_cast<std::uint16_t>(port_num))) {
        AppendLog(_T("[WARN] Client already running or host rejected by IP whitelist."));
    }
}

void CMainDlg::OnBnClickedDisconnect() {
    tcp_client_.Stop();
    SetDlgItemText(IDC_STATIC_STATE, _T("State: Disconnected (Manual)"));
    AppendLog(_T("[INFO] Disconnected by operator."));
}

void CMainDlg::OnBnClickedSendMove() {
    CString cmd_cs;
    GetDlgItemText(IDC_EDIT_CMD, cmd_cs);
    const std::string payload = CStringToUtf8(cmd_cs);

    // Local safety gate before sending over the wire
    olc::AxisMoveRequest req{};
    const auto check = validator_.ParseAndValidateAxisMove(payload, req);
    if (!check.ok) {
        AppendLog(_T("[SECURITY BLOCK] ") + Utf8ToCString(check.reason));
        return;
    }

    olc::Frame f;
    f.cmd_id = static_cast<std::uint8_t>(olc::CommandId::kAxisMove);
    f.seq = cmd_seq_++;
    f.payload.assign(payload.begin(), payload.end());

    if (tcp_client_.SendFrame(f)) {
        AppendLog(_T("[TX] AxisMove sent: ") + cmd_cs);
    } else {
        AppendLog(_T("[WARN] Failed to send AxisMove (not connected)."));
    }
}

void CMainDlg::OnBnClickedTriggerCam() {
    olc::Frame f;
    f.cmd_id = static_cast<std::uint8_t>(olc::CommandId::kTriggerCamera);
    f.seq = cmd_seq_++;
    const std::string p = "CAM=AOI_TOP;EXP=1500";
    f.payload.assign(p.begin(), p.end());

    if (tcp_client_.SendFrame(f)) {
        AppendLog(_T("[TX] Trigger AOI camera sent."));
    } else {
        AppendLog(_T("[WARN] Failed to trigger camera (not connected)."));
    }
}

void CMainDlg::OnBnClickedEstop() {
    olc::Frame f;
    f.cmd_id = static_cast<std::uint8_t>(olc::CommandId::kEmergencyStop);
    f.seq = cmd_seq_++;
    const std::string p = "ESTOP=1";
    f.payload.assign(p.begin(), p.end());

    tcp_client_.SendFrame(f);
    AppendLog(_T("[SAFETY] E-STOP command dispatched!"));
}

LRESULT CMainDlg::OnDeviceEvent(WPARAM, LPARAM) {
    olc::ClientEvent ev;
    int processed = 0;
    // Drain bounded batch per UI message tick to keep message pump responsive under bursts
    while (processed < 64 && event_queue_.TryPop(ev)) {
        ++processed;
        switch (ev.type) {
            case olc::ClientEvent::Type::kStateChanged: {
                CString state_str = _T("State: ");
                switch (ev.state) {
                    case olc::ConnectionState::kDisconnected: state_str += _T("Disconnected"); break;
                    case olc::ConnectionState::kConnecting: state_str += _T("Connecting..."); break;
                    case olc::ConnectionState::kAuthenticated: state_str += _T("Connected && Authenticated"); break;
                    case olc::ConnectionState::kFaulted: state_str += _T("Faulted"); break;
                }
                SetDlgItemText(IDC_STATIC_STATE, state_str);
                AppendLog(_T("[STATE] ") + Utf8ToCString(ev.message));
                break;
            }
            case olc::ClientEvent::Type::kFrameReceived: {
                std::string payload_str(ev.frame.payload.begin(), ev.frame.payload.end());
                if (ev.frame.cmd_id == static_cast<std::uint8_t>(olc::CommandId::kInspectionData)) {
                    yield_logger_.RecordInspection(payload_str);
                }
                std::ostringstream oss;
                oss << "[RX] Cmd=0x" << std::hex << static_cast<int>(ev.frame.cmd_id)
                    << " Seq=" << std::dec << ev.frame.seq << " Data=" << payload_str;
                AppendLog(Utf8ToCString(oss.str()));
                break;
            }
            case olc::ClientEvent::Type::kSecurityAlert:
                AppendLog(_T("[SECURITY ALERT] ") + Utf8ToCString(ev.message));
                break;
            case olc::ClientEvent::Type::kLogInfo:
                AppendLog(_T("[INFO] ") + Utf8ToCString(ev.message));
                break;
        }
    }

    RefreshStatsDisplay();

    // If more events remain in queue, schedule another UI pump tick
    if (event_queue_.Size() > 0 && ui_alive_.load()) {
        PostMessage(WM_APP_DEVICE_EVENT, 0, 0);
    }
    return 0;
}

void CMainDlg::AppendLog(const CString& text) {
    if (!::IsWindow(log_list_.GetSafeHwnd())) {
        return;
    }
    while (log_list_.GetCount() >= kMaxLogLines) {
        log_list_.DeleteString(0);
    }
    const int idx = log_list_.AddString(text);
    if (idx >= 0) {
        log_list_.SetTopIndex(idx);
    }
}

void CMainDlg::RefreshStatsDisplay() {
    const auto st = tcp_client_.GetParserStats();
    const auto y = yield_logger_.Summary();
    CString line;
    line.Format(_T("Frames=%llu | Garb=%llu | Ovsz=%llu | BadCRC=%llu | AOI=%llu/%llu (%.1f%%)"),
                st.frames_ok, st.dropped_garbage_bytes, st.rejected_oversized, st.rejected_bad_crc,
                y.pass, y.total, y.YieldPercent());
    SetDlgItemText(IDC_STATIC_STATS, line);
}

CString CMainDlg::Utf8ToCString(const std::string& s) {
    if (s.empty()) {
        return _T("");
    }
#ifdef UNICODE
    const int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    CString out;
    if (len > 0) {
        LPWSTR buf = out.GetBuffer(len);
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), buf, len);
        out.ReleaseBuffer(len);
    }
    return out;
#else
    return CString(s.c_str());
#endif
}

std::string CMainDlg::CStringToUtf8(const CString& s) {
    if (s.IsEmpty()) {
        return {};
    }
#ifdef UNICODE
    const int len = WideCharToMultiByte(CP_UTF8, 0, s.GetString(), s.GetLength(), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(len > 0 ? len : 0), '\0');
    if (len > 0) {
        WideCharToMultiByte(CP_UTF8, 0, s.GetString(), s.GetLength(), &out[0], len, nullptr, nullptr);
    }
    return out;
#else
    return std::string(s.GetString());
#endif
}
