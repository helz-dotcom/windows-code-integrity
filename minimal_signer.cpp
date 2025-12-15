#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mssip.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <time.h>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "advapi32.lib")

// RSA key size flags
#ifndef RSA2048BIT_KEY
#define RSA2048BIT_KEY (0x08000000)
#endif

// create a minimal self-signed certificate for testing
class MinimalSigner {
public:
    MinimalSigner() : hProv(0), hKey(0), pCertContext(nullptr) {}

    ~MinimalSigner() {
        if (pCertContext) CertFreeCertificateContext(pCertContext);
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
    }

    bool createSelfSignedCert(const char* subjectName) {
        printf("[+] creating self-signed certificate...\n");

        // create a crypto provider
        if (!CryptAcquireContextW(&hProv, L"MinimalSignerContainer",
            MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
            if (GetLastError() == NTE_EXISTS) {
                if (!CryptAcquireContextW(&hProv, L"MinimalSignerContainer",
                    MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0)) {
                    printf("[-] CryptAcquireContext failed: %d\n", GetLastError());
                    return false;
                }
            } else {
                printf("[-] CryptAcquireContext failed: %d\n", GetLastError());
                return false;
            }
        }

        // generate RSA key pair
        if (!CryptGenKey(hProv, AT_SIGNATURE, RSA2048BIT_KEY | CRYPT_EXPORTABLE, &hKey)) {
            printf("[-] CryptGenKey failed: %d\n", GetLastError());
            return false;
        }

        printf("[+] generated 2048-bit RSA key\n");

        // build the certificate subject name
        char certName[256];
        sprintf_s(certName, "CN=%s", subjectName);

        CERT_NAME_BLOB nameBlob = {0};
        if (!CertStrToNameA(X509_ASN_ENCODING, certName, CERT_X500_NAME_STR,
            nullptr, nullptr, &nameBlob.cbData, nullptr)) {
            printf("[-] CertStrToName size failed: %d\n", GetLastError());
            return false;
        }

        nameBlob.pbData = (BYTE*)malloc(nameBlob.cbData);
        if (!CertStrToNameA(X509_ASN_ENCODING, certName, CERT_X500_NAME_STR,
            nullptr, nameBlob.pbData, &nameBlob.cbData, nullptr)) {
            printf("[-] CertStrToName failed: %d\n", GetLastError());
            free(nameBlob.pbData);
            return false;
        }

        // set up the certificate extensions for code signing
        CERT_EXTENSION extensions[2];
        BYTE keyUsageBits = CERT_DIGITAL_SIGNATURE_KEY_USAGE;
        CRYPT_BIT_BLOB keyUsageBlob = { 1, &keyUsageBits, 0 };

        // key usage extension
        BYTE keyUsageEncoded[16];
        DWORD keyUsageEncodedSize = sizeof(keyUsageEncoded);
        CryptEncodeObjectEx(X509_ASN_ENCODING, X509_KEY_USAGE, &keyUsageBlob,
            0, nullptr, keyUsageEncoded, &keyUsageEncodedSize);

        extensions[0].pszObjId = (LPSTR)szOID_KEY_USAGE;
        extensions[0].fCritical = TRUE;
        extensions[0].Value.cbData = keyUsageEncodedSize;
        extensions[0].Value.pbData = keyUsageEncoded;

        // enhanced key usage - code signing
        LPSTR codeSigningOid = (LPSTR)szOID_PKIX_KP_CODE_SIGNING;
        CERT_ENHKEY_USAGE enhKeyUsage = { 1, &codeSigningOid };

        BYTE ekuEncoded[64];
        DWORD ekuEncodedSize = sizeof(ekuEncoded);
        CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &enhKeyUsage,
            0, nullptr, ekuEncoded, &ekuEncodedSize);

        extensions[1].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
        extensions[1].fCritical = FALSE;
        extensions[1].Value.cbData = ekuEncodedSize;
        extensions[1].Value.pbData = ekuEncoded;

        CERT_EXTENSIONS certExtensions = { 2, extensions };

        // create the self-signed certificate
        CRYPT_KEY_PROV_INFO keyProvInfo = {0};
        keyProvInfo.pwszContainerName = L"MinimalSignerContainer";
        keyProvInfo.pwszProvName = MS_ENH_RSA_AES_PROV_W;
        keyProvInfo.dwProvType = PROV_RSA_AES;
        keyProvInfo.dwKeySpec = AT_SIGNATURE;

        CRYPT_ALGORITHM_IDENTIFIER sigAlgo = {0};
        sigAlgo.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

        SYSTEMTIME startTime, endTime;
        GetSystemTime(&startTime);
        endTime = startTime;
        endTime.wYear += 10; // valid for 10 years

        pCertContext = CertCreateSelfSignCertificate(
            hProv,
            &nameBlob,
            0,
            &keyProvInfo,
            &sigAlgo,
            &startTime,
            &endTime,
            &certExtensions
        );

        free(nameBlob.pbData);

        if (!pCertContext) {
            printf("[-] CertCreateSelfSignCertificate failed: %d\n", GetLastError());
            return false;
        }

        printf("[+] created self-signed certificate: %s\n", subjectName);

        // get thumbprint
        BYTE thumbprint[20];
        DWORD thumbprintSize = sizeof(thumbprint);
        if (CertGetCertificateContextProperty(pCertContext, CERT_SHA1_HASH_PROP_ID,
            thumbprint, &thumbprintSize)) {
            printf("[+] thumbprint: ");
            for (int i = 0; i < 20; i++) printf("%02X", thumbprint[i]);
            printf("\n");
        }

        return true;
    }

    bool exportToPfx(const wchar_t* pfxPath, const wchar_t* password) {
        printf("[+] exporting to PFX...\n");

        // create an in-memory cert store
        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0,
            CERT_STORE_CREATE_NEW_FLAG, nullptr);
        if (!hStore) {
            printf("[-] CertOpenStore failed: %d\n", GetLastError());
            return false;
        }

        // add the certificate to the store
        if (!CertAddCertificateContextToStore(hStore, pCertContext,
            CERT_STORE_ADD_ALWAYS, nullptr)) {
            printf("[-] CertAddCertificateContextToStore failed: %d\n", GetLastError());
            CertCloseStore(hStore, 0);
            return false;
        }

        // export to PFX
        CRYPT_DATA_BLOB pfxBlob = {0};

        // first get size
        if (!PFXExportCertStoreEx(hStore, &pfxBlob, password,
            nullptr, EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY)) {
            printf("[-] PFXExportCertStoreEx size failed: %d\n", GetLastError());
            CertCloseStore(hStore, 0);
            return false;
        }

        pfxBlob.pbData = (BYTE*)malloc(pfxBlob.cbData);
        if (!PFXExportCertStoreEx(hStore, &pfxBlob, password,
            nullptr, EXPORT_PRIVATE_KEYS)) {
            printf("[-] PFXExportCertStoreEx failed: %d\n", GetLastError());
            free(pfxBlob.pbData);
            CertCloseStore(hStore, 0);
            return false;
        }

        // write to file
        HANDLE hFile = CreateFileW(pfxPath, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, 0, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(hFile, pfxBlob.pbData, pfxBlob.cbData, &written, nullptr);
            CloseHandle(hFile);
            printf("[+] exported to: %ls (%d bytes)\n", pfxPath, written);
        }

        free(pfxBlob.pbData);
        CertCloseStore(hStore, 0);
        return true;
    }

    bool exportToCer(const wchar_t* cerPath) {
        HANDLE hFile = CreateFileW(cerPath, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            printf("[-] failed to create .cer file: %d\n", GetLastError());
            return false;
        }

        DWORD written;
        WriteFile(hFile, pCertContext->pbCertEncoded, pCertContext->cbCertEncoded,
            &written, nullptr);
        CloseHandle(hFile);

        printf("[+] exported cert to: %ls (%d bytes)\n", cerPath, written);
        return true;
    }

private:
    HCRYPTPROV hProv;
    HCRYPTKEY hKey;
    PCCERT_CONTEXT pCertContext;
};

void printUsage() {
    printf("Minimal Self-Signed Certificate Generator\n\n");
    printf("Usage:\n");
    printf("  minimal_signer.exe create <subject> <output.pfx> [password]\n");
    printf("  minimal_signer.exe info <cert.pfx> <password>\n");
    printf("\n");
    printf("Examples:\n");
    printf("  minimal_signer.exe create \"Test Driver Cert\" test.pfx testpass\n");
    printf("\n");
    printf("After creating the cert, use signtool to sign:\n");
    printf("  signtool sign /fd SHA256 /f test.pfx /p testpass driver.sys\n");
    printf("\n");
    printf("Or use the relapse tools with this cert.\n");
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage();
        return 1;
    }

    if (strcmp(argv[1], "create") == 0) {
        if (argc < 4) {
            printUsage();
            return 1;
        }

        const char* subject = argv[2];
        wchar_t pfxPath[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, pfxPath, MAX_PATH);

        const wchar_t* password = L"test123";
        wchar_t customPassword[256];
        if (argc >= 5) {
            MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, customPassword, 256);
            password = customPassword;
        }

        MinimalSigner signer;

        if (!signer.createSelfSignedCert(subject)) {
            return 1;
        }

        if (!signer.exportToPfx(pfxPath, password)) {
            return 1;
        }

        // also export .cer
        wchar_t cerPath[MAX_PATH];
        wcscpy_s(cerPath, pfxPath);
        wchar_t* ext = wcsrchr(cerPath, L'.');
        if (ext) wcscpy_s(ext, 5, L".cer");
        signer.exportToCer(cerPath);

        printf("\n[+] certificate created successfully!\n");
        printf("\nNext steps:\n");
        printf("1. Sign a driver using the relapse tools with this cert\n");
        printf("2. Or use signtool with timestamp:\n");
        printf("   signtool sign /fd SHA256 /f %s /p <password> /tr <timestamp-url> driver.sys\n", argv[3]);

        return 0;
    }

    printUsage();
    return 1;
}
