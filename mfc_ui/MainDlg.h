#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "pch.h"
#include "resource.h"
#include "command_validator.h"
#include "safe_queue.h"
#include "tcp_client.h"
#include "yield_logger.h"

constexpr UINT WM_APP_DEVICE_EVENT = WM_APP + 101;
constexpr int kMaxLogLines = 500;

class CMainDlg : public CDialogEx {
public:
    explicit CMainDlg(CWnd* pParent = nullptr);
    ~CMainDlg() override;

    enum { IDD = IDD_MAIN_DIALOG };

protected:
    void DoDataExchange(CDataExchange* pDX) override;
    BOOL OnInitDialog() override;
    void OnDestroy();

    afx_msg void OnBnClickedConnect();
    afx_msg void OnBnClickedDisconnect();
    afx_msg void OnBnClickedSendMove();
    afx_msg void OnBnClickedTriggerCam();
    afx_msg void OnBnClickedEstop();
    afx_msg LRESULT OnDeviceEvent(WPARAM wParam, LPARAM lParam);

    DECLARE_MESSAGE_MAP()

private:
    void AppendLog(const CString& text);
    void RefreshStatsDisplay();
    static CString Utf8ToCString(const std::string& s);
    static std::string CStringToUtf8(const CString& s);

    CListBox log_list_;
    olc::IndustrialTcpClient tcp_client_;
    olc::CommandValidator validator_;
    olc::YieldLogger yield_logger_{"aoi_yield.csv"};
    olc::SafeQueue<olc::ClientEvent> event_queue_{1024};
    std::atomic<bool> ui_alive_{false};
    std::uint16_t cmd_seq_ = 100;
};
