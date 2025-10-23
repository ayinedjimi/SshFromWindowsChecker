/*
 * SshFromWindowsChecker - Auditeur OpenSSH Windows
 * Auteur: Ayi NEDJIMI
 * Description: Audite la configuration OpenSSH server/client Windows,
 *              verifie les cles, permissions et fichiers de configuration
 * Version: 1.0
 * Date: 2025-10-20
 */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <aclapi.h>
#include <sddl.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <sstream>
#include <iomanip>
#include <fstream>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")

// Constantes
#define WM_SCAN_COMPLETE (WM_USER + 1)
#define ID_LISTVIEW 1001
#define ID_BTN_SCAN 1002
#define ID_BTN_EXPORT 1003
#define ID_BTN_CLEAR 1004
#define ID_STATUS 1005

// Structure pour un fichier SSH
struct SshFileInfo {
    std::wstring filePath;
    std::wstring fileType;
    std::wstring fileSize;
    std::wstring permissions;
    std::wstring notes;
};

// Variables globales
HWND g_hMainWindow = nullptr;
HWND g_hListView = nullptr;
HWND g_hStatus = nullptr;
std::vector<SshFileInfo> g_sshFiles;
std::mutex g_fileMutex;
bool g_scanning = false;

// Classe RAII pour handles
template<typename T>
class AutoHandle {
private:
    T handle;
public:
    AutoHandle(T h = nullptr) : handle(h) {}
    ~AutoHandle() {
        if (handle && handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
    }
    operator T() const { return handle; }
    T* operator&() { return &handle; }
    T get() const { return handle; }
    void reset(T h = nullptr) {
        if (handle && handle != INVALID_HANDLE_VALUE && handle != h) {
            CloseHandle(handle);
        }
        handle = h;
    }
};

// Fonction de logging
void LogMessage(const std::wstring& message) {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logFile = std::wstring(tempPath) + L"WinTools_SshFromWindowsChecker_log.txt";

    std::wofstream log(logFile, std::ios::app);
    if (log.is_open()) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        log << std::setfill(L'0')
            << std::setw(4) << st.wYear << L"-"
            << std::setw(2) << st.wMonth << L"-"
            << std::setw(2) << st.wDay << L" "
            << std::setw(2) << st.wHour << L":"
            << std::setw(2) << st.wMinute << L":"
            << std::setw(2) << st.wSecond << L" - "
            << message << std::endl;
        log.close();
    }
}

// Formater la taille de fichier
std::wstring FormatFileSize(ULONGLONG size) {
    if (size < 1024) {
        return std::to_wstring(size) + L" o";
    } else if (size < 1024 * 1024) {
        return std::to_wstring(size / 1024) + L" Ko";
    } else {
        return std::to_wstring(size / (1024 * 1024)) + L" Mo";
    }
}

// Obtenir les permissions d'un fichier
std::wstring GetFilePermissions(const std::wstring& filePath) {
    PSECURITY_DESCRIPTOR pSD = nullptr;
    PACL pDacl = nullptr;

    DWORD result = GetNamedSecurityInfoW(
        filePath.c_str(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        &pDacl,
        nullptr,
        &pSD
    );

    if (result != ERROR_SUCCESS) {
        return L"Impossible de lire";
    }

    std::wstring permissions;

    // Convertir la DACL en SDDL pour analyse
    LPWSTR sddlString = nullptr;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
            pSD, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
            &sddlString, nullptr)) {

        // Verifier si Everyone ou Users a acces
        if (wcsstr(sddlString, L"WD") || wcsstr(sddlString, L"BU")) {
            permissions = L"ATTENTION: Trop permissif";
        } else {
            permissions = L"OK (restreint)";
        }

        LocalFree(sddlString);
    } else {
        permissions = L"Analyse impossible";
    }

    if (pSD) {
        LocalFree(pSD);
    }

    return permissions;
}

// Determiner le type de fichier SSH
std::wstring GetSshFileType(const std::wstring& fileName) {
    if (fileName.find(L"sshd_config") != std::wstring::npos) {
        return L"Configuration serveur";
    } else if (fileName.find(L"ssh_config") != std::wstring::npos) {
        return L"Configuration client";
    } else if (fileName.find(L"ssh_host_") != std::wstring::npos && fileName.find(L"_key.pub") != std::wstring::npos) {
        return L"Cle publique hote";
    } else if (fileName.find(L"ssh_host_") != std::wstring::npos && fileName.find(L"_key") != std::wstring::npos) {
        return L"Cle privee hote";
    } else if (fileName.find(L"authorized_keys") != std::wstring::npos) {
        return L"Cles autorisees";
    } else if (fileName.find(L"known_hosts") != std::wstring::npos) {
        return L"Hotes connus";
    } else if (fileName.find(L".pub") != std::wstring::npos) {
        return L"Cle publique";
    } else if (fileName.find(L"id_") != std::wstring::npos) {
        return L"Cle privee";
    } else if (fileName.find(L".log") != std::wstring::npos) {
        return L"Fichier log";
    }
    return L"Autre";
}

// Analyser un fichier
void AnalyzeFile(const std::wstring& filePath) {
    WIN32_FILE_ATTRIBUTE_DATA fileInfo;
    if (!GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fileInfo)) {
        return;
    }

    // Ignorer les repertoires
    if (fileInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return;
    }

    SshFileInfo info;
    info.filePath = filePath;

    // Extraire le nom de fichier
    size_t lastSlash = filePath.find_last_of(L"\\");
    std::wstring fileName = (lastSlash != std::wstring::npos) ?
                            filePath.substr(lastSlash + 1) : filePath;

    info.fileType = GetSshFileType(fileName);

    ULARGE_INTEGER size;
    size.LowPart = fileInfo.nFileSizeLow;
    size.HighPart = fileInfo.nFileSizeHigh;
    info.fileSize = FormatFileSize(size.QuadPart);

    info.permissions = GetFilePermissions(filePath);

    // Notes specifiques
    if (info.fileType.find(L"privee") != std::wstring::npos) {
        if (info.permissions.find(L"permissif") != std::wstring::npos) {
            info.notes = L"CRITIQUE: Cle privee trop accessible!";
        } else {
            info.notes = L"Cle privee protegee";
        }
    } else if (info.fileType == L"Configuration serveur") {
        // Lire le fichier pour verifier certains parametres
        std::wifstream file(filePath);
        if (file.is_open()) {
            std::wstring line;
            bool rootLoginEnabled = false;
            bool passwordAuthEnabled = false;

            while (std::getline(file, line)) {
                if (line.find(L"PermitRootLogin yes") != std::wstring::npos) {
                    rootLoginEnabled = true;
                }
                if (line.find(L"PasswordAuthentication yes") != std::wstring::npos) {
                    passwordAuthEnabled = true;
                }
            }
            file.close();

            if (rootLoginEnabled) {
                info.notes += L"WARNING: Root login active; ";
            }
            if (passwordAuthEnabled) {
                info.notes += L"WARNING: Auth par mot de passe active";
            }
            if (info.notes.empty()) {
                info.notes = L"Configuration OK";
            }
        }
    } else {
        info.notes = L"OK";
    }

    std::lock_guard<std::mutex> lock(g_fileMutex);
    g_sshFiles.push_back(info);
}

// Scanner un repertoire
void ScanDirectory(const std::wstring& dirPath) {
    LogMessage(L"Scan du repertoire: " + dirPath);

    WIN32_FIND_DATAW findData;
    std::wstring searchPath = dirPath + L"\\*";

    HANDLE hFind = FindFirstFileW(searchPath.c_str(), &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        LogMessage(L"Impossible d'ouvrir: " + dirPath);
        return;
    }

    do {
        std::wstring fileName = findData.cFileName;
        if (fileName == L"." || fileName == L"..") {
            continue;
        }

        std::wstring fullPath = dirPath + L"\\" + fileName;

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            // Recursion dans les sous-repertoires
            ScanDirectory(fullPath);
        } else {
            AnalyzeFile(fullPath);
        }
    } while (FindNextFileW(hFind, &findData));

    FindClose(hFind);
}

// Thread de scan
void ScanThread() {
    g_scanning = true;

    {
        std::lock_guard<std::mutex> lock(g_fileMutex);
        g_sshFiles.clear();
    }

    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)L"Scan en cours...");
    LogMessage(L"Debut du scan SSH");

    // Scanner les emplacements principaux
    std::vector<std::wstring> paths = {
        L"C:\\ProgramData\\ssh",
        L"C:\\Windows\\System32\\OpenSSH"
    };

    // Ajouter le profil utilisateur
    wchar_t userProfile[MAX_PATH];
    if (GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH)) {
        paths.push_back(std::wstring(userProfile) + L"\\.ssh");
    }

    for (const auto& path : paths) {
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            ScanDirectory(path);
        } else {
            LogMessage(L"Repertoire inexistant: " + path);
        }
    }

    LogMessage(L"Scan termine");
    PostMessageW(g_hMainWindow, WM_SCAN_COMPLETE, 0, 0);
    g_scanning = false;
}

// Mettre a jour le ListView
void UpdateListView() {
    ListView_DeleteAllItems(g_hListView);

    std::lock_guard<std::mutex> lock(g_fileMutex);

    for (size_t i = 0; i < g_sshFiles.size(); i++) {
        const auto& file = g_sshFiles[i];

        LVITEMW lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);

        // Fichier
        lvi.iSubItem = 0;
        lvi.pszText = const_cast<LPWSTR>(file.filePath.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        // Type
        lvi.iSubItem = 1;
        lvi.pszText = const_cast<LPWSTR>(file.fileType.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Taille
        lvi.iSubItem = 2;
        lvi.pszText = const_cast<LPWSTR>(file.fileSize.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Permissions
        lvi.iSubItem = 3;
        lvi.pszText = const_cast<LPWSTR>(file.permissions.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Notes
        lvi.iSubItem = 4;
        lvi.pszText = const_cast<LPWSTR>(file.notes.c_str());
        ListView_SetItem(g_hListView, &lvi);
    }

    wchar_t status[256];
    swprintf_s(status, L"Scan termine - %zu fichier(s) trouve(s)", g_sshFiles.size());
    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)status);
}

// Exporter en CSV
void ExportToCSV() {
    wchar_t fileName[MAX_PATH] = L"";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFilter = L"Fichiers CSV (*.csv)\0*.csv\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"csv";
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) {
        return;
    }

    std::wofstream csv(fileName, std::ios::binary);
    if (!csv.is_open()) {
        MessageBoxW(g_hMainWindow, L"Impossible de creer le fichier CSV", L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // BOM UTF-8
    const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csv.write(reinterpret_cast<const wchar_t*>(bom), sizeof(bom));

    // En-tetes
    csv << L"Fichier;Type;Taille;Permissions;Notes\n";

    std::lock_guard<std::mutex> lock(g_fileMutex);
    for (const auto& file : g_sshFiles) {
        csv << file.filePath << L";"
            << file.fileType << L";"
            << file.fileSize << L";"
            << file.permissions << L";"
            << file.notes << L"\n";
    }

    csv.close();
    LogMessage(std::wstring(L"Export CSV: ") + fileName);
    MessageBoxW(g_hMainWindow, L"Export CSV termine avec succes", L"Information", MB_OK | MB_ICONINFORMATION);
}

// Creer le ListView
void CreateListViewControl(HWND hwnd) {
    g_hListView = CreateWindowExW(
        0,
        WC_LISTVIEWW,
        L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
        10, 10, 960, 500,
        hwnd,
        (HMENU)ID_LISTVIEW,
        GetModuleHandle(nullptr),
        nullptr
    );

    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    // Colonnes
    LVCOLUMNW lvc = { 0 };
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.pszText = const_cast<LPWSTR>(L"Fichier");
    lvc.cx = 350;
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Type");
    lvc.cx = 180;
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Taille");
    lvc.cx = 80;
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Permissions");
    lvc.cx = 150;
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Notes");
    lvc.cx = 200;
    ListView_InsertColumn(g_hListView, 4, &lvc);
}

// Procedure de fenetre
LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_CREATE:
        CreateListViewControl(hwnd);

        CreateWindowExW(0, L"BUTTON", L"Scanner SSH",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       10, 520, 120, 30, hwnd, (HMENU)ID_BTN_SCAN,
                       GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Exporter CSV",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       140, 520, 120, 30, hwnd, (HMENU)ID_BTN_EXPORT,
                       GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Effacer",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       270, 520, 100, 30, hwnd, (HMENU)ID_BTN_CLEAR,
                       GetModuleHandle(nullptr), nullptr);

        g_hStatus = CreateWindowExW(0, STATUSCLASSNAMEW, L"Pret",
                                   WS_CHILD | WS_VISIBLE,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_STATUS,
                                   GetModuleHandle(nullptr), nullptr);
        break;

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case ID_BTN_SCAN:
            if (!g_scanning) {
                std::thread(ScanThread).detach();
            }
            break;
        case ID_BTN_EXPORT:
            ExportToCSV();
            break;
        case ID_BTN_CLEAR:
            ListView_DeleteAllItems(g_hListView);
            {
                std::lock_guard<std::mutex> lock(g_fileMutex);
                g_sshFiles.clear();
            }
            SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)L"Liste effacee");
            break;
        }
        break;

    case WM_SCAN_COMPLETE:
        UpdateListView();
        break;

    case WM_SIZE:
        SendMessageW(g_hStatus, WM_SIZE, 0, 0);
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        break;

    default:
        return DefWindowProcW(hwnd, uMsg, wParam, lParam);
    }
    return 0;
}

// Point d'entree
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icc = { 0 };
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    LogMessage(L"Demarrage de SshFromWindowsChecker");

    // Enregistrer la classe de fenetre
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"SshFromWindowsCheckerClass";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    RegisterClassExW(&wc);

    // Creer la fenetre
    g_hMainWindow = CreateWindowExW(
        0,
        L"SshFromWindowsCheckerClass",
        L"SshFromWindowsChecker - Auditeur OpenSSH Windows",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1000, 630,
        nullptr, nullptr, hInstance, nullptr
    );

    ShowWindow(g_hMainWindow, nCmdShow);
    UpdateWindow(g_hMainWindow);

    // Boucle de messages
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    LogMessage(L"Fermeture de SshFromWindowsChecker");
    return static_cast<int>(msg.wParam);
}
