#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <imagehlp.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <memory>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "imagehlp.lib")

// grandfather date: july 29, 2015 as FILETIME
const ULONGLONG GRANDFATHER_DATE = 0x01D0C6D5B9A10000ULL;

class PESignatureAnalyzer {
public:
    PESignatureAnalyzer() : fileBase(nullptr), fileSize(0), hFile(INVALID_HANDLE_VALUE), hMapping(nullptr) {}

    ~PESignatureAnalyzer() { close(); }

    bool open(const wchar_t* path) {
        hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            printf("[-] failed to open file: %d\n", GetLastError());
            return false;
        }

        fileSize = GetFileSize(hFile, nullptr);
        if (fileSize == INVALID_FILE_SIZE || fileSize < 1024) {
            printf("[-] invalid file size: %d\n", fileSize);
            CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
            return false;
        }

        hMapping = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!hMapping) {
            printf("[-] failed to create mapping: %d\n", GetLastError());
            CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
            return false;
        }

        fileBase = (BYTE*)MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
        if (!fileBase) {
            printf("[-] failed to map view: %d\n", GetLastError());
            CloseHandle(hMapping);
            CloseHandle(hFile);
            hMapping = nullptr;
            hFile = INVALID_HANDLE_VALUE;
            return false;
        }

        printf("[+] mapped file: %d bytes at 0x%p\n", fileSize, fileBase);
        return true;
    }

    void close() {
        if (fileBase) { UnmapViewOfFile(fileBase); fileBase = nullptr; }
        if (hMapping) { CloseHandle(hMapping); hMapping = nullptr; }
        if (hFile != INVALID_HANDLE_VALUE) { CloseHandle(hFile); hFile = INVALID_HANDLE_VALUE; }
    }

    bool analyze() {
        if (!fileBase) return false;

        printf("\n========================================\n");
        printf("    PE SIGNATURE STRUCTURE ANALYZER\n");
        printf("========================================\n\n");

        // validate DOS header
        if (fileSize < sizeof(IMAGE_DOS_HEADER)) {
            printf("[-] file too small for DOS header\n");
            return false;
        }

        auto dosHeader = (IMAGE_DOS_HEADER*)fileBase;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            printf("[-] invalid DOS signature: 0x%04X\n", dosHeader->e_magic);
            return false;
        }

        // validate PE header offset
        if (dosHeader->e_lfanew < 0 || (DWORD)dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > fileSize) {
            printf("[-] invalid e_lfanew: 0x%08X\n", dosHeader->e_lfanew);
            return false;
        }

        auto ntHeaders = (IMAGE_NT_HEADERS64*)(fileBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            printf("[-] invalid NT signature: 0x%08X\n", ntHeaders->Signature);
            return false;
        }

        bool is64 = ntHeaders->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        printf("[+] PE type: %s\n", is64 ? "PE64 (x64)" : "PE32 (x86)");

        // get security directory
        IMAGE_DATA_DIRECTORY securityDir;
        if (is64) {
            if (ntHeaders->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_SECURITY) {
                printf("[-] no security directory entry\n");
                return false;
            }
            securityDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        } else {
            auto ntHeaders32 = (IMAGE_NT_HEADERS32*)(fileBase + dosHeader->e_lfanew);
            if (ntHeaders32->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_SECURITY) {
                printf("[-] no security directory entry\n");
                return false;
            }
            securityDir = ntHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        }

        printf("[+] security directory offset: 0x%08X\n", securityDir.VirtualAddress);
        printf("[+] security directory size:   0x%08X (%d bytes)\n", securityDir.Size, securityDir.Size);

        if (securityDir.VirtualAddress == 0 || securityDir.Size == 0) {
            printf("[-] no embedded signature found\n");
            return false;
        }

        // validate security directory bounds
        if (securityDir.VirtualAddress + securityDir.Size > fileSize) {
            printf("[-] security directory exceeds file size\n");
            return false;
        }

        if (securityDir.Size < sizeof(DWORD) + sizeof(WORD) * 2 + 1) {
            printf("[-] security directory too small\n");
            return false;
        }

        // parse WIN_CERTIFICATE
        auto winCert = (WIN_CERTIFICATE*)(fileBase + securityDir.VirtualAddress);

        printf("\n[WIN_CERTIFICATE STRUCTURE]\n");
        printf("  dwLength:         0x%08X (%d bytes)\n", winCert->dwLength, winCert->dwLength);
        printf("  wRevision:        0x%04X\n", winCert->wRevision);
        printf("  wCertificateType: 0x%04X", winCert->wCertificateType);

        if (winCert->wCertificateType == WIN_CERT_TYPE_PKCS_SIGNED_DATA) {
            printf(" (PKCS_SIGNED_DATA - Authenticode)\n");
        } else if (winCert->wCertificateType == WIN_CERT_TYPE_X509) {
            printf(" (X509)\n");
        } else {
            printf(" (Unknown type)\n");
        }

        // calculate PKCS#7 blob size
        if (winCert->dwLength < offsetof(WIN_CERTIFICATE, bCertificate)) {
            printf("[-] invalid WIN_CERTIFICATE dwLength\n");
            return false;
        }

        DWORD pkcs7Size = winCert->dwLength - offsetof(WIN_CERTIFICATE, bCertificate);
        BYTE* pkcs7Data = winCert->bCertificate;

        printf("  PKCS#7 blob size: %d bytes\n", pkcs7Size);

        if (pkcs7Size < 10 || pkcs7Size > securityDir.Size) {
            printf("[-] invalid PKCS#7 size\n");
            return false;
        }

        // dump first bytes
        printf("\n[PKCS#7 HEADER - first 64 bytes]\n  ");
        for (DWORD i = 0; i < min(64UL, pkcs7Size); i++) {
            printf("%02X ", pkcs7Data[i]);
            if ((i + 1) % 16 == 0) printf("\n  ");
        }
        printf("\n");

        // store for later
        rawPkcs7.assign(pkcs7Data, pkcs7Data + pkcs7Size);

        // parse PKCS#7 using CryptoAPI
        parsePKCS7(pkcs7Data, pkcs7Size);

        // print research recommendations
        printResearchRecommendations();

        return true;
    }

    void dumpSignature(const wchar_t* outputPath) {
        if (rawPkcs7.empty()) {
            printf("[-] no signature to dump\n");
            return;
        }

        HANDLE hOut = CreateFileW(outputPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (hOut != INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(hOut, rawPkcs7.data(), (DWORD)rawPkcs7.size(), &written, nullptr);
            CloseHandle(hOut);
            printf("[+] dumped PKCS#7: %d bytes to %ls\n", written, outputPath);
        }
    }

private:
    BYTE* fileBase;
    DWORD fileSize;
    HANDLE hFile;
    HANDLE hMapping;
    std::vector<BYTE> rawPkcs7;

    void parsePKCS7(BYTE* data, DWORD size) {
        printf("\n[PKCS#7 ANALYSIS]\n");

        HCRYPTMSG hMsg = CryptMsgOpenToDecode(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, 0, 0, nullptr, nullptr);

        if (!hMsg) {
            printf("  [-] CryptMsgOpenToDecode failed: %d\n", GetLastError());
            return;
        }

        if (!CryptMsgUpdate(hMsg, data, size, TRUE)) {
            printf("  [-] CryptMsgUpdate failed: %d\n", GetLastError());
            CryptMsgClose(hMsg);
            return;
        }

        // get signer and cert counts
        DWORD signerCount = 0, certCount = 0;
        DWORD cbData = sizeof(DWORD);
        CryptMsgGetParam(hMsg, CMSG_SIGNER_COUNT_PARAM, 0, &signerCount, &cbData);
        cbData = sizeof(DWORD);
        CryptMsgGetParam(hMsg, CMSG_CERT_COUNT_PARAM, 0, &certCount, &cbData);

        printf("  Signers: %d, Certificates: %d\n", signerCount, certCount);

        // enumerate certificates
        printf("\n[CERTIFICATES IN SIGNATURE]\n");
        for (DWORD i = 0; i < certCount; i++) {
            cbData = 0;
            CryptMsgGetParam(hMsg, CMSG_CERT_PARAM, i, nullptr, &cbData);
            if (cbData == 0) continue;

            std::vector<BYTE> certData(cbData);
            if (!CryptMsgGetParam(hMsg, CMSG_CERT_PARAM, i, certData.data(), &cbData)) continue;

            PCCERT_CONTEXT cert = CertCreateCertificateContext(
                X509_ASN_ENCODING, certData.data(), cbData);
            if (!cert) continue;

            char subjectName[512] = {0};
            char issuerName[512] = {0};

            CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Subject,
                CERT_SIMPLE_NAME_STR, subjectName, sizeof(subjectName));
            CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Issuer,
                CERT_SIMPLE_NAME_STR, issuerName, sizeof(issuerName));

            printf("\n  [Cert %d]\n", i);
            printf("    Subject: %.60s\n", subjectName);
            printf("    Issuer:  %.60s\n", issuerName);

            SYSTEMTIME stBefore, stAfter;
            FileTimeToSystemTime(&cert->pCertInfo->NotBefore, &stBefore);
            FileTimeToSystemTime(&cert->pCertInfo->NotAfter, &stAfter);
            printf("    Valid:   %02d/%02d/%04d - %02d/%02d/%04d\n",
                stBefore.wMonth, stBefore.wDay, stBefore.wYear,
                stAfter.wMonth, stAfter.wDay, stAfter.wYear);

            if (strcmp(subjectName, issuerName) == 0) {
                printf("    [!] SELF-SIGNED\n");
            }

            CertFreeCertificateContext(cert);
        }

        // get signer info
        printf("\n[SIGNER INFO]\n");
        for (DWORD i = 0; i < signerCount; i++) {
            cbData = 0;
            CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, i, nullptr, &cbData);
            if (cbData == 0) continue;

            std::vector<BYTE> signerData(cbData);
            if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, i, signerData.data(), &cbData)) continue;

            CMSG_SIGNER_INFO* signerInfo = (CMSG_SIGNER_INFO*)signerData.data();

            printf("\n  [Signer %d]\n", i);
            printf("    Hash Algorithm: %s\n", signerInfo->HashAlgorithm.pszObjId);
            printf("    Authenticated Attrs: %d\n", signerInfo->AuthAttrs.cAttr);
            printf("    Unauthenticated Attrs: %d\n", signerInfo->UnauthAttrs.cAttr);
            printf("    Encrypted Hash: %d bytes\n", signerInfo->EncryptedHash.cbData);

            // look for timestamp in unauthenticated attributes
            for (DWORD j = 0; j < signerInfo->UnauthAttrs.cAttr; j++) {
                CRYPT_ATTRIBUTE* attr = &signerInfo->UnauthAttrs.rgAttr[j];

                printf("    Unauth[%d]: %s", j, attr->pszObjId);

                // countersignature (legacy timestamp)
                if (strcmp(attr->pszObjId, szOID_RSA_counterSign) == 0) {
                    printf(" (COUNTER_SIGNATURE)\n");
                    parseCounterSignature(attr);
                }
                // RFC3161 timestamp
                else if (strcmp(attr->pszObjId, "1.3.6.1.4.1.311.3.3.1") == 0) {
                    printf(" (RFC3161_TIMESTAMP)\n");
                    parseRFC3161Timestamp(attr);
                }
                else {
                    printf("\n");
                }
            }
        }

        CryptMsgClose(hMsg);
    }

    void parseCounterSignature(CRYPT_ATTRIBUTE* attr) {
        if (attr->cValue == 0) return;

        for (DWORD i = 0; i < attr->cValue; i++) {
            DWORD infoSize = 0;
            CMSG_SIGNER_INFO* csInfo = nullptr;

            if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                PKCS7_SIGNER_INFO, attr->rgValue[i].pbData, attr->rgValue[i].cbData,
                CRYPT_DECODE_ALLOC_FLAG, nullptr, &csInfo, &infoSize)) {

                // look for signing time
                for (DWORD j = 0; j < csInfo->AuthAttrs.cAttr; j++) {
                    if (strcmp(csInfo->AuthAttrs.rgAttr[j].pszObjId, szOID_RSA_signingTime) == 0) {
                        CRYPT_DATA_BLOB* val = &csInfo->AuthAttrs.rgAttr[j].rgValue[0];
                        FILETIME ft;
                        DWORD ftSize = sizeof(ft);

                        if (CryptDecodeObjectEx(X509_ASN_ENCODING, szOID_RSA_signingTime,
                            val->pbData, val->cbData, 0, nullptr, &ft, &ftSize)) {

                            SYSTEMTIME st;
                            FileTimeToSystemTime(&ft, &st);
                            printf("      Timestamp: %02d/%02d/%04d %02d:%02d:%02d UTC\n",
                                st.wMonth, st.wDay, st.wYear, st.wHour, st.wMinute, st.wSecond);

                            checkGrandfatherDate(&ft);
                        }
                    }
                }

                LocalFree(csInfo);
            }
        }
    }

    void parseRFC3161Timestamp(CRYPT_ATTRIBUTE* attr) {
        if (attr->cValue == 0) return;

        for (DWORD i = 0; i < attr->cValue; i++) {
            HCRYPTMSG hTsMsg = CryptMsgOpenToDecode(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0, 0, 0, nullptr, nullptr);

            if (!hTsMsg) continue;

            if (CryptMsgUpdate(hTsMsg, attr->rgValue[i].pbData, attr->rgValue[i].cbData, TRUE)) {
                // get TSA certificates
                DWORD certCount = 0, cbData = sizeof(DWORD);
                CryptMsgGetParam(hTsMsg, CMSG_CERT_COUNT_PARAM, 0, &certCount, &cbData);

                printf("      TSA Certificates: %d\n", certCount);

                for (DWORD j = 0; j < certCount; j++) {
                    cbData = 0;
                    CryptMsgGetParam(hTsMsg, CMSG_CERT_PARAM, j, nullptr, &cbData);
                    if (cbData == 0) continue;

                    std::vector<BYTE> certData(cbData);
                    if (!CryptMsgGetParam(hTsMsg, CMSG_CERT_PARAM, j, certData.data(), &cbData)) continue;

                    PCCERT_CONTEXT cert = CertCreateCertificateContext(
                        X509_ASN_ENCODING, certData.data(), cbData);
                    if (!cert) continue;

                    char subjectName[256] = {0};
                    char issuerName[256] = {0};

                    CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Subject,
                        CERT_SIMPLE_NAME_STR, subjectName, sizeof(subjectName));
                    CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Issuer,
                        CERT_SIMPLE_NAME_STR, issuerName, sizeof(issuerName));

                    printf("      TSA[%d]: %s\n", j, subjectName);

                    if (strcmp(subjectName, issuerName) == 0) {
                        printf("      [!!!] TSA IS SELF-SIGNED - UNTRUSTED!\n");
                    }

                    CertFreeCertificateContext(cert);
                }

                // try to extract timestamp from TSTInfo
                cbData = 0;
                CryptMsgGetParam(hTsMsg, CMSG_CONTENT_PARAM, 0, nullptr, &cbData);
                if (cbData > 0) {
                    std::vector<BYTE> content(cbData);
                    if (CryptMsgGetParam(hTsMsg, CMSG_CONTENT_PARAM, 0, content.data(), &cbData)) {
                        scanForTimestamp(content.data(), cbData);
                    }
                }
            }

            CryptMsgClose(hTsMsg);
        }
    }

    void scanForTimestamp(BYTE* data, DWORD size) {
        // scan for GeneralizedTime (tag 0x18, length 0x0F = 15 bytes) or UTCTime
        for (DWORD i = 0; i < size - 17; i++) {
            if (data[i] == 0x18 && data[i+1] == 0x0F) {
                char timeStr[20] = {0};
                memcpy(timeStr, &data[i+2], 15);

                int year, month, day, hour, min, sec;
                if (sscanf(timeStr, "%4d%2d%2d%2d%2d%2d", &year, &month, &day, &hour, &min, &sec) == 6) {
                    printf("      Timestamp Date: %02d/%02d/%04d %02d:%02d:%02d UTC\n",
                        month, day, year, hour, min, sec);

                    // check grandfather
                    if (year < 2015 || (year == 2015 && (month < 7 || (month == 7 && day < 29)))) {
                        printf("      [!!!] BEFORE GRANDFATHER DATE (July 29, 2015)\n");
                        printf("      [!!!] This signature may bypass DSE!\n");
                    }
                }
                break;
            }
        }
    }

    void checkGrandfatherDate(FILETIME* ft) {
        ULARGE_INTEGER uli;
        uli.LowPart = ft->dwLowDateTime;
        uli.HighPart = ft->dwHighDateTime;

        if (uli.QuadPart < GRANDFATHER_DATE) {
            printf("      [!!!] TIMESTAMP IS BEFORE GRANDFATHER DATE!\n");
            printf("      [!!!] This signature may bypass DSE!\n");
        }
    }

    void printResearchRecommendations() {
        printf("\n========================================\n");
        printf("    RESEARCH RECOMMENDATIONS\n");
        printf("========================================\n\n");

        printf("[VULNERABILITY INDICATORS]\n");
        printf("  If a self-signed TSA cert is accepted, this suggests\n");
        printf("  CI.sys doesn't validate the timestamp trust chain.\n\n");

        printf("[NEXT STEPS]\n");
        printf("  1. Use sig_mutator to test various mutations\n");
        printf("  2. Focus on timestamp manipulation\n");
        printf("  3. Analyze CI.sys in IDA - search for 0x01D0C6D5B9A10000\n");
        printf("  4. Look for where timestamp cert chain is (not) validated\n\n");

        printf("[IDA TARGETS]\n");
        printf("  CI.sys functions:\n");
        printf("    - CiValidateImageHeader\n");
        printf("    - CiCheckSignedFile\n");
        printf("    - MinCryptVerifySignedDataLMode\n");
        printf("    - I_MinCryptVerifyTimeStampSignature\n\n");

        printf("[GRANDFATHER DATE AS BYTES]\n");
        printf("  FILETIME: 00 00 A1 B9 D5 C6 D0 01 (little-endian)\n");
        printf("  Search for comparisons with this value in CI.sys\n\n");
    }
};

int main(int argc, char* argv[]) {
    printf("PE Signature Analyzer - Driver Signing Research Tool\n\n");

    if (argc < 2) {
        printf("Usage: %s <driver.sys> [-dump output.bin]\n", argv[0]);
        return 1;
    }

    wchar_t inputPath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, inputPath, MAX_PATH);

    PESignatureAnalyzer analyzer;

    if (!analyzer.open(inputPath)) {
        return 1;
    }

    if (!analyzer.analyze()) {
        return 1;
    }

    // check for dump option
    for (int i = 2; i < argc - 1; i++) {
        if (strcmp(argv[i], "-dump") == 0) {
            wchar_t dumpPath[MAX_PATH];
            MultiByteToWideChar(CP_UTF8, 0, argv[i+1], -1, dumpPath, MAX_PATH);
            analyzer.dumpSignature(dumpPath);
            break;
        }
    }

    return 0;
}
