#include "pch.h"

#ifdef _DEBUG
#include <crtdbg.h>
#endif

#include "MainDlg.h"
#include "OpticalLineHostApp.h"

COpticalLineHostApp theApp;

BOOL COpticalLineHostApp::InitInstance() {
#ifdef _DEBUG
    // Automatically report any heap memory leaks on process exit
    _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_LEAK_CHECK_DF);
#endif

    CWinApp::InitInstance();

    CMainDlg dlg;
    m_pMainWnd = &dlg;
    dlg.DoModal();
    return FALSE;
}
