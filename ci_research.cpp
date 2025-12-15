#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <vector>
#include <string>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")

// ci.dll exports (user-mode code integrity)
typedef LONG (WINAPI *pCiCheckSignedFile)(
    PVOID Hash,
    ULONG HashSize,
    PVOID SignerCert,
    PVOID TimeStampCert,
    PVOID PolicyInfo,
    PVOID OriginInfo
);

typedef LONG (WINAPI *pCiVerifyHashInCatalog)(
    PVOID Hash,
    ULONG HashSize,
    ULONG Flags,
    PVOID CatalogContext,
    PVOID CatalogInfo
);

// grandfather date in FILETIME
const ULONGLONG GRANDFATHER_FILETIME = 0x01D0C6D5B9A10000ULL;

// useful registry paths for DSE
const wchar_t* CI_REG_PATH = L"SYSTEM\\CurrentControlSet\\Control\\CI";
const wchar_t* DSE_REG_PATH = L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";

struct CIConfig {
    bool debugMode;
    bool testSigning;
    bool flightSigning;
    bool hvciEnabled;
    bool secureBootEnabled;
    DWORD ciOptions;
};

class CIResearcher {
public:
    CIResearcher() : hCIDll(nullptr) {}
    ~CIResearcher() { if (hCIDll) FreeLibrary(hCIDll); }

    void analyze() {
        printf("\n========================================\n");
        printf("    CI.SYS / DSE RESEARCH HELPER\n");
        printf("========================================\n\n");

        analyzeCIRegistrySettings();
        analyzeCIDllExports();
        analyzeSecureBoot();
        findGrandfatherReferences();
        printResearchTargets();
    }

private:
    HMODULE hCIDll;
    CIConfig config;

    void analyzeCIRegistrySettings() {
        printf("[REGISTRY SETTINGS]\n\n");

        // check code integrity settings
        HKEY hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, CI_REG_PATH, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {

            // DebugFlags
            DWORD debugFlags = 0, size = sizeof(DWORD);
            if (RegQueryValueExW(hKey, L"DebugFlags", nullptr, nullptr, (LPBYTE)&debugFlags, &size) == ERROR_SUCCESS) {
                printf("  CI\\DebugFlags: 0x%08X\n", debugFlags);
                config.debugMode = (debugFlags != 0);
            }

            // check for test signing mode indicators
            DWORD testSigning = 0;
            size = sizeof(DWORD);
            if (RegQueryValueExW(hKey, L"TestSigning", nullptr, nullptr, (LPBYTE)&testSigning, &size) == ERROR_SUCCESS) {
                printf("  CI\\TestSigning: %d\n", testSigning);
                config.testSigning = (testSigning != 0);
            }

            RegCloseKey(hKey);
        }

        // check DeviceGuard settings (HVCI)
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, DSE_REG_PATH, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {

            DWORD enableVBS = 0, size = sizeof(DWORD);
            if (RegQueryValueExW(hKey, L"EnableVirtualizationBasedSecurity", nullptr, nullptr,
                (LPBYTE)&enableVBS, &size) == ERROR_SUCCESS) {
                printf("  DeviceGuard\\EnableVBS: %d\n", enableVBS);
            }

            DWORD hvciPolicy = 0;
            size = sizeof(DWORD);
            if (RegQueryValueExW(hKey, L"HypervisorEnforcedCodeIntegrity", nullptr, nullptr,
                (LPBYTE)&hvciPolicy, &size) == ERROR_SUCCESS) {
                printf("  DeviceGuard\\HVCI: %d\n", hvciPolicy);
                config.hvciEnabled = (hvciPolicy != 0);
            }

            RegCloseKey(hKey);
        }

        // check BCD options via registry
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"BCD00000000\\Objects\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\\Elements\\16000049",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            BYTE val[4];
            DWORD size = sizeof(val);
            if (RegQueryValueExW(hKey, L"Element", nullptr, nullptr, val, &size) == ERROR_SUCCESS) {
                printf("  BCD testsigning: %s\n", val[0] ? "ENABLED" : "disabled");
                config.testSigning = (val[0] != 0);
            }
            RegCloseKey(hKey);
        }

        // check nointegritychecks
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"BCD00000000\\Objects\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\\Elements\\16000048",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            BYTE val[4];
            DWORD size = sizeof(val);
            if (RegQueryValueExW(hKey, L"Element", nullptr, nullptr, val, &size) == ERROR_SUCCESS) {
                printf("  BCD nointegritychecks: %s\n", val[0] ? "ENABLED" : "disabled");
            }
            RegCloseKey(hKey);
        }

        printf("\n");

        // overall assessment
        if (config.testSigning) {
            printf("  [!] TEST SIGNING MODE ENABLED\n");
            printf("      Any properly signed test cert will load!\n");
        }

        if (config.hvciEnabled) {
            printf("  [!] HVCI ENABLED - Kernel memory is protected\n");
            printf("      Exploitation will be significantly harder\n");
        }

        printf("\n");
    }

    void analyzeCIDllExports() {
        printf("[CI.DLL ANALYSIS]\n\n");

        hCIDll = LoadLibraryW(L"ci.dll");
        if (!hCIDll) {
            printf("  [-] failed to load ci.dll: %d\n", GetLastError());
            return;
        }

        printf("  ci.dll loaded at: 0x%p\n\n", hCIDll);

        // enumerate interesting exports
        const char* interestingExports[] = {
            "CiCheckSignedFile",
            "CiValidateFileObject",
            "CiVerifyHashInCatalog",
            "CiGetPEInformation",
            "CiFindPageHashesInCatalog",
            "CiFreePolicyInfo",
            "CiGetCertPublisherName",
            "CiSetFileCache",
            "CiValidateImageHeader",
            "CiValidateImageData",
            nullptr
        };

        printf("  Interesting exports:\n");
        for (int i = 0; interestingExports[i]; i++) {
            FARPROC addr = GetProcAddress(hCIDll, interestingExports[i]);
            if (addr) {
                printf("    %s: 0x%p\n", interestingExports[i], addr);
            }
        }

        printf("\n");

        // try to find version info
        DWORD handle;
        DWORD size = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\ci.dll", &handle);
        if (size > 0) {
            std::vector<BYTE> verInfo(size);
            if (GetFileVersionInfoW(L"C:\\Windows\\System32\\ci.dll", 0, size, verInfo.data())) {
                VS_FIXEDFILEINFO* fileInfo;
                UINT len;
                if (VerQueryValueW(verInfo.data(), L"\\", (LPVOID*)&fileInfo, &len)) {
                    printf("  ci.dll version: %d.%d.%d.%d\n",
                        HIWORD(fileInfo->dwFileVersionMS),
                        LOWORD(fileInfo->dwFileVersionMS),
                        HIWORD(fileInfo->dwFileVersionLS),
                        LOWORD(fileInfo->dwFileVersionLS));
                }
            }
        }

        printf("\n");
    }

    void analyzeSecureBoot() {
        printf("[SECURE BOOT STATUS]\n\n");

        // check firmware type
        FIRMWARE_TYPE firmwareType;
        if (GetFirmwareType(&firmwareType)) {
            printf("  Firmware: %s\n",
                firmwareType == FirmwareTypeUefi ? "UEFI" :
                firmwareType == FirmwareTypeBios ? "Legacy BIOS" : "Unknown");
        }

        // check secure boot via GetFirmwareEnvironmentVariable
        BYTE secureBootEnabled = 0;
        DWORD result = GetFirmwareEnvironmentVariableW(
            L"SecureBoot",
            L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}",
            &secureBootEnabled,
            sizeof(secureBootEnabled));

        if (result > 0) {
            printf("  Secure Boot: %s\n", secureBootEnabled ? "ENABLED" : "DISABLED");
            config.secureBootEnabled = (secureBootEnabled != 0);

            if (!secureBootEnabled) {
                printf("\n  [+] SECURE BOOT DISABLED!\n");
                printf("      DSE can potentially be bypassed via:\n");
                printf("      - Boot configuration modification\n");
                printf("      - EFI runtime service exploitation\n");
            }
        } else {
            printf("  Secure Boot: Unable to query (error %d)\n", GetLastError());
        }

        printf("\n");
    }

    void findGrandfatherReferences() {
        printf("[GRANDFATHER DATE ANALYSIS]\n\n");

        // the grandfather date as various formats
        printf("  Grandfather cutoff: July 29, 2015\n");
        printf("  As FILETIME:        0x%016llX\n", GRANDFATHER_FILETIME);
        printf("  As Unix timestamp:  1438128000\n");
        printf("\n");

        printf("  Search patterns for IDA:\n");
        printf("    FILETIME bytes:   00 00 A1 B9 D5 C6 D0 01\n");
        printf("    (little-endian)   reversed for searching\n");
        printf("\n");

        // break down the FILETIME for search
        ULARGE_INTEGER ft;
        ft.QuadPart = GRANDFATHER_FILETIME;
        printf("  Low DWORD:  0x%08X\n", ft.LowPart);
        printf("  High DWORD: 0x%08X\n", ft.HighPart);
        printf("\n");

        printf("  In CI.sys, look for:\n");
        printf("    - Comparisons with these values\n");
        printf("    - FileTimeToSystemTime calls near signature validation\n");
        printf("    - Branching based on timestamp < grandfather date\n");
        printf("\n");
    }

    void printResearchTargets() {
        printf("========================================\n");
        printf("    RESEARCH TARGETS & STRATEGY\n");
        printf("========================================\n\n");

        printf("[CI.SYS FUNCTIONS TO REVERSE]\n\n");

        printf("  1. CiValidateImageHeader\n");
        printf("     - Entry point for driver validation\n");
        printf("     - Called from nt!SeValidateImageHeader\n");
        printf("     - Trace: what inputs, what outputs, what errors\n");
        printf("\n");

        printf("  2. CiCheckSignedFile\n");
        printf("     - Main signature validation\n");
        printf("     - Look for return paths, error codes\n");
        printf("     - Find bypass conditions\n");
        printf("\n");

        printf("  3. MinCryptVerifySignedDataLMode\n");
        printf("     - PKCS#7 parsing\n");
        printf("     - ASN.1 decoding vulnerabilities\n");
        printf("     - Integer overflows, buffer issues\n");
        printf("\n");

        printf("  4. Timestamp validation\n");
        printf("     - Where is TSA cert validated?\n");
        printf("     - Is the chain checked?\n");
        printf("     - What makes a timestamp 'valid'?\n");
        printf("\n");

        printf("[KERNEL VARIABLES TO FIND]\n\n");

        printf("  CI!g_CiOptions\n");
        printf("    - Controls enforcement behavior\n");
        printf("    - Bit 0: CI enabled\n");
        printf("    - Bit 3: Test signing mode\n");
        printf("    - Bit 6: Flight signing\n");
        printf("\n");

        printf("  nt!g_CiEnabled\n");
        printf("    - Simple enable/disable flag\n");
        printf("    - If 0, DSE is disabled\n");
        printf("\n");

        printf("[POTENTIAL VULNERABILITY CLASSES]\n\n");

        printf("  1. Timestamp trust chain\n");
        printf("     - Your current exploit suggests TSA validation is weak\n");
        printf("     - Can you remove the code signing cert entirely?\n");
        printf("     - What if timestamp-only, no main signature?\n");
        printf("\n");

        printf("  2. ASN.1 parsing bugs\n");
        printf("     - Malformed lengths\n");
        printf("     - Nested structure depth\n");
        printf("     - Integer overflows in size calculations\n");
        printf("\n");

        printf("  3. Race conditions\n");
        printf("     - TOCTOU between validate and load\n");
        printf("     - File swap during catalog lookup\n");
        printf("\n");

        printf("  4. Error handling gaps\n");
        printf("     - Functions that return success on partial failure\n");
        printf("     - Default-allow vs default-deny\n");
        printf("\n");

        printf("  5. Catalog database manipulation\n");
        printf("     - Can you inject a catalog with minimal signature?\n");
        printf("     - Catalog trust chain requirements\n");
        printf("\n");

        printf("[NEXT STEPS]\n\n");

        printf("  1. Run sig_analyzer on your working signed driver\n");
        printf("     sig_analyzer.exe \"working driver\\UtilMod69.sys\"\n");
        printf("\n");

        printf("  2. Run mutation tests\n");
        printf("     fuzz_test.bat \"working driver\\UtilMod69.sys\"\n");
        printf("\n");

        printf("  3. Analyze which mutations still work\n");
        printf("     If any bypass, you've found a vulnerability\n");
        printf("\n");

        printf("  4. Load CI.sys in IDA\n");
        printf("     C:\\Windows\\System32\\drivers\\CI.dll (kernel version)\n");
        printf("     Search for grandfather date pattern\n");
        printf("     Trace validation logic\n");
        printf("\n");

        printf("  5. Focus on timestamp validation\n");
        printf("     Your fake TSA works - understand WHY\n");
        printf("     Find the minimum TSA requirements\n");
        printf("\n");
    }
};

int main() {
    CIResearcher researcher;
    researcher.analyze();
    return 0;
}
