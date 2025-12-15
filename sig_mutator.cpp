#include <windows.h>
#include <wintrust.h>
#include <wincrypt.h>
#include <imagehlp.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <functional>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "imagehlp.lib")

// mutation types
enum MutationType {
    MUT_ZERO_ENCRYPTED_DIGEST,      // zero the signature bytes
    MUT_ZERO_CERT_SIGNATURE,        // zero certificate signatures
    MUT_TRUNCATE_PKCS7,             // reduce pkcs7 size
    MUT_CHANGE_REVISION,            // change WIN_CERT revision
    MUT_CHANGE_CERT_TYPE,           // change certificate type
    MUT_OVERFLOW_LENGTH,            // integer overflow in length
    MUT_REMOVE_TIMESTAMP,           // strip timestamp
    MUT_MODIFY_TIMESTAMP_DATE,      // change timestamp to different date
    MUT_ZERO_CERT_CHAIN,            // remove/zero certificates
    MUT_CHANGE_HASH_OID,            // change digest algorithm OID
    MUT_MISMATCH_HASH,              // change the authenticode hash
    MUT_SELF_SIGN_LEAF,             // make leaf cert self-signed
    MUT_CUSTOM,                     // custom byte modifications
};

struct PEInfo {
    BYTE* fileBase;
    DWORD fileSize;
    DWORD securityDirOffset;
    DWORD securityDirSize;
    WIN_CERTIFICATE* winCert;
    BYTE* pkcs7Data;
    DWORD pkcs7Size;
    bool is64;
};

class SignatureMutator {
public:
    bool loadFile(const wchar_t* path) {
        HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            printf("[-] failed to open: %d\n", GetLastError());
            return false;
        }

        DWORD size = GetFileSize(hFile, nullptr);
        originalData.resize(size);

        DWORD bytesRead;
        ReadFile(hFile, originalData.data(), size, &bytesRead, nullptr);
        CloseHandle(hFile);

        printf("[+] loaded %d bytes\n", size);

        return parseStructure();
    }

    bool parseStructure() {
        if (originalData.size() < sizeof(IMAGE_DOS_HEADER)) return false;

        BYTE* base = originalData.data();
        auto dosHeader = (IMAGE_DOS_HEADER*)base;

        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            printf("[-] invalid DOS signature\n");
            return false;
        }

        auto ntHeaders = (IMAGE_NT_HEADERS64*)(base + dosHeader->e_lfanew);
        pe.is64 = ntHeaders->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

        IMAGE_DATA_DIRECTORY* securityDir;
        if (pe.is64) {
            securityDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        } else {
            auto ntHeaders32 = (IMAGE_NT_HEADERS32*)(base + dosHeader->e_lfanew);
            securityDir = &ntHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        }

        if (securityDir->VirtualAddress == 0) {
            printf("[-] no signature in file\n");
            return false;
        }

        pe.fileBase = base;
        pe.fileSize = (DWORD)originalData.size();
        pe.securityDirOffset = securityDir->VirtualAddress;
        pe.securityDirSize = securityDir->Size;
        pe.winCert = (WIN_CERTIFICATE*)(base + securityDir->VirtualAddress);
        pe.pkcs7Data = pe.winCert->bCertificate;
        pe.pkcs7Size = pe.winCert->dwLength - offsetof(WIN_CERTIFICATE, bCertificate);

        printf("[+] signature at offset 0x%X, size 0x%X\n",
            pe.securityDirOffset, pe.securityDirSize);
        printf("[+] PKCS#7 blob: %d bytes\n", pe.pkcs7Size);

        return true;
    }

    bool applyMutation(MutationType type, const std::vector<BYTE>& customData = {}) {
        mutatedData = originalData;

        // recalculate pointers for mutated data
        BYTE* base = mutatedData.data();
        auto dosHeader = (IMAGE_DOS_HEADER*)base;
        auto ntHeaders = (IMAGE_NT_HEADERS64*)(base + dosHeader->e_lfanew);

        IMAGE_DATA_DIRECTORY* securityDir;
        if (pe.is64) {
            securityDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        } else {
            auto ntHeaders32 = (IMAGE_NT_HEADERS32*)(base + dosHeader->e_lfanew);
            securityDir = &ntHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        }

        WIN_CERTIFICATE* cert = (WIN_CERTIFICATE*)(base + securityDir->VirtualAddress);
        BYTE* pkcs7 = cert->bCertificate;
        DWORD pkcs7Len = cert->dwLength - offsetof(WIN_CERTIFICATE, bCertificate);

        switch (type) {
            case MUT_ZERO_ENCRYPTED_DIGEST:
                return mutZeroEncryptedDigest(pkcs7, pkcs7Len);

            case MUT_ZERO_CERT_SIGNATURE:
                return mutZeroCertSignatures(pkcs7, pkcs7Len);

            case MUT_TRUNCATE_PKCS7:
                return mutTruncatePkcs7(cert, securityDir);

            case MUT_CHANGE_REVISION:
                printf("[*] changing wRevision from 0x%04X to 0x0100\n", cert->wRevision);
                cert->wRevision = 0x0100;
                return true;

            case MUT_CHANGE_CERT_TYPE:
                printf("[*] changing wCertificateType from 0x%04X to 0x0001 (X509)\n",
                    cert->wCertificateType);
                cert->wCertificateType = 0x0001;
                return true;

            case MUT_OVERFLOW_LENGTH:
                printf("[*] setting dwLength to 0xFFFFFFFF (overflow test)\n");
                cert->dwLength = 0xFFFFFFFF;
                return true;

            case MUT_REMOVE_TIMESTAMP:
                return mutRemoveTimestamp(pkcs7, pkcs7Len);

            case MUT_MODIFY_TIMESTAMP_DATE:
                return mutModifyTimestampDate(pkcs7, pkcs7Len, customData);

            case MUT_ZERO_CERT_CHAIN:
                return mutZeroCertChain(pkcs7, pkcs7Len);

            case MUT_CHANGE_HASH_OID:
                return mutChangeHashOID(pkcs7, pkcs7Len);

            case MUT_MISMATCH_HASH:
                return mutMismatchHash(pkcs7, pkcs7Len);

            case MUT_CUSTOM:
                if (customData.size() >= 3) {
                    DWORD offset = customData[0] | (customData[1] << 8);
                    BYTE value = customData[2];
                    printf("[*] custom mutation: offset 0x%X = 0x%02X\n", offset, value);
                    if (offset < pkcs7Len) {
                        pkcs7[offset] = value;
                        return true;
                    }
                }
                return false;

            default:
                return false;
        }
    }

    bool saveFile(const wchar_t* path) {
        HANDLE hFile = CreateFileW(path, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            printf("[-] failed to create: %d\n", GetLastError());
            return false;
        }

        DWORD written;
        WriteFile(hFile, mutatedData.data(), (DWORD)mutatedData.size(), &written, nullptr);
        CloseHandle(hFile);

        printf("[+] saved mutated file: %d bytes\n", written);
        return true;
    }

    void extractPkcs7(const wchar_t* path) {
        HANDLE hFile = CreateFileW(path, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, 0, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(hFile, pe.pkcs7Data, pe.pkcs7Size, &written, nullptr);
            CloseHandle(hFile);
            printf("[+] extracted PKCS#7: %d bytes\n", written);
        }
    }

    void injectPkcs7(const wchar_t* pkcs7Path) {
        // load new pkcs7
        HANDLE hFile = CreateFileW(pkcs7Path, GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return;

        DWORD size = GetFileSize(hFile, nullptr);
        std::vector<BYTE> newPkcs7(size);

        DWORD bytesRead;
        ReadFile(hFile, newPkcs7.data(), size, &bytesRead, nullptr);
        CloseHandle(hFile);

        printf("[+] loaded new PKCS#7: %d bytes\n", size);

        // rebuild file with new signature
        rebuildWithNewSignature(newPkcs7);
    }

private:
    std::vector<BYTE> originalData;
    std::vector<BYTE> mutatedData;
    PEInfo pe;

    bool mutZeroEncryptedDigest(BYTE* pkcs7, DWORD len) {
        printf("[*] searching for EncryptedDigest in PKCS#7...\n");

        // the encrypted digest is typically a large OCTET STRING near the end
        // of the SignerInfo structure. We scan for ASN.1 OCTET STRING tags
        // with significant length (RSA signatures are 128-512 bytes)

        int found = 0;
        for (DWORD i = 0; i < len - 4; i++) {
            // look for OCTET STRING (0x04) with long-form length
            if (pkcs7[i] == 0x04 && pkcs7[i+1] == 0x82) {
                DWORD sigLen = (pkcs7[i+2] << 8) | pkcs7[i+3];
                if (sigLen >= 128 && sigLen <= 512 && i + 4 + sigLen <= len) {
                    printf("    found potential signature at offset 0x%X, len %d\n", i, sigLen);
                    printf("    zeroing %d bytes...\n", sigLen);
                    memset(&pkcs7[i+4], 0, sigLen);
                    found++;
                }
            }
        }

        printf("[+] zeroed %d potential signature blocks\n", found);
        return found > 0;
    }

    bool mutZeroCertSignatures(BYTE* pkcs7, DWORD len) {
        printf("[*] zeroing certificate signature fields...\n");

        // certificates in PKCS#7 are X.509, which end with the signature
        // we look for BIT STRING (0x03) with the typical RSA/ECDSA signature sizes

        int found = 0;
        for (DWORD i = 0; i < len - 4; i++) {
            if (pkcs7[i] == 0x03 && pkcs7[i+1] == 0x82) {
                DWORD sigLen = (pkcs7[i+2] << 8) | pkcs7[i+3];
                if (sigLen >= 128 && sigLen <= 520 && i + 4 + sigLen <= len) {
                    printf("    found cert signature at offset 0x%X, len %d\n", i, sigLen);
                    // zero the signature bytes (skip the "unused bits" byte)
                    memset(&pkcs7[i+5], 0, sigLen - 1);
                    found++;
                }
            }
        }

        printf("[+] zeroed %d certificate signatures\n", found);
        return found > 0;
    }

    bool mutTruncatePkcs7(WIN_CERTIFICATE* cert, IMAGE_DATA_DIRECTORY* secDir) {
        // try various truncation sizes
        DWORD origLen = cert->dwLength;
        DWORD newLen = origLen / 2; // start at half

        printf("[*] truncating PKCS#7 from %d to %d bytes\n", origLen, newLen);

        cert->dwLength = newLen;
        secDir->Size = newLen;

        return true;
    }

    bool mutRemoveTimestamp(BYTE* pkcs7, DWORD len) {
        printf("[*] attempting to remove timestamp...\n");

        // timestamps are in UnauthenticatedAttributes
        // OID 1.2.840.113549.1.9.6 (countersignature) or
        // OID 1.3.6.1.4.1.311.3.3.1 (RFC3161)

        // scan for these OID patterns
        BYTE counterSigOid[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06};
        BYTE rfc3161Oid[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01};

        bool found = false;
        for (DWORD i = 0; i < len - 15; i++) {
            if (memcmp(&pkcs7[i], counterSigOid, sizeof(counterSigOid)) == 0 ||
                memcmp(&pkcs7[i], rfc3161Oid, sizeof(rfc3161Oid)) == 0) {
                printf("    found timestamp OID at offset 0x%X\n", i);
                // zero out a chunk around this area
                DWORD start = (i > 20) ? i - 20 : 0;
                DWORD end = min(i + 500, len);
                printf("    zeroing bytes 0x%X to 0x%X\n", start, end);
                memset(&pkcs7[start], 0, end - start);
                found = true;
            }
        }

        return found;
    }

    bool mutModifyTimestampDate(BYTE* pkcs7, DWORD len, const std::vector<BYTE>& newDate) {
        printf("[*] scanning for timestamp dates...\n");

        // look for GeneralizedTime (0x18) or UTCTime (0x17)
        for (DWORD i = 0; i < len - 17; i++) {
            if ((pkcs7[i] == 0x18 && pkcs7[i+1] == 0x0F) ||  // GeneralizedTime 15 bytes
                (pkcs7[i] == 0x17 && pkcs7[i+1] == 0x0D)) {  // UTCTime 13 bytes

                char oldTime[20] = {0};
                int timeLen = pkcs7[i+1];
                memcpy(oldTime, &pkcs7[i+2], timeLen);

                printf("    found timestamp at 0x%X: %s\n", i, oldTime);

                // replace with pre-grandfather date: 20140715120000Z
                const char* fakeDate = (pkcs7[i] == 0x18) ?
                    "20140715120000Z" : "140715120000Z";

                printf("    replacing with: %s\n", fakeDate);
                memcpy(&pkcs7[i+2], fakeDate, timeLen);
            }
        }

        return true;
    }

    bool mutZeroCertChain(BYTE* pkcs7, DWORD len) {
        printf("[*] zeroing certificate data in PKCS#7...\n");

        // parse using CryptoAPI to find cert boundaries
        HCRYPTMSG hMsg = CryptMsgOpenToDecode(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, 0, 0, nullptr, nullptr);

        if (!hMsg || !CryptMsgUpdate(hMsg, pkcs7, len, TRUE)) {
            printf("[-] failed to parse PKCS#7\n");
            if (hMsg) CryptMsgClose(hMsg);
            return false;
        }

        DWORD certCount = 0;
        DWORD cbData = sizeof(DWORD);
        CryptMsgGetParam(hMsg, CMSG_CERT_COUNT_PARAM, 0, &certCount, &cbData);

        printf("    found %d certificates\n", certCount);

        // we can't easily zero certs in-place without breaking ASN.1 structure
        // instead, look for certificate patterns and corrupt them

        // X.509 certs start with SEQUENCE { SEQUENCE { version, serialNumber, ...
        // pattern: 30 82 xx xx 30 82 yy yy
        int corrupted = 0;
        for (DWORD i = 0; i < len - 8; i++) {
            if (pkcs7[i] == 0x30 && pkcs7[i+1] == 0x82 &&
                pkcs7[i+4] == 0x30 && pkcs7[i+5] == 0x82) {

                DWORD certLen = (pkcs7[i+2] << 8) | pkcs7[i+3];
                if (certLen > 200 && certLen < 3000 && i + 4 + certLen <= len) {
                    printf("    found X.509 cert at 0x%X, len %d\n", i, certLen);

                    // corrupt the inner content but keep structure
                    for (DWORD j = i + 100; j < min(i + certLen, i + 500); j++) {
                        pkcs7[j] ^= 0xFF;
                    }
                    corrupted++;
                }
            }
        }

        CryptMsgClose(hMsg);
        printf("[+] corrupted %d certificates\n", corrupted);
        return corrupted > 0;
    }

    bool mutChangeHashOID(BYTE* pkcs7, DWORD len) {
        printf("[*] looking for hash algorithm OIDs...\n");

        // SHA256 OID: 2.16.840.1.101.3.4.2.1 = 60 86 48 01 65 03 04 02 01
        // SHA1 OID:   1.3.14.3.2.26 = 2B 0E 03 02 1A

        BYTE sha256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
        BYTE sha1[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};

        int replaced = 0;
        for (DWORD i = 0; i < len - 10; i++) {
            if (memcmp(&pkcs7[i], sha256, sizeof(sha256)) == 0) {
                printf("    found SHA256 OID at 0x%X, replacing with SHA1\n", i);
                // this won't work directly due to length differences
                // just corrupt it to see error handling
                memset(&pkcs7[i], 0x00, sizeof(sha256));
                replaced++;
            }
        }

        return replaced > 0;
    }

    bool mutMismatchHash(BYTE* pkcs7, DWORD len) {
        printf("[*] looking for authenticode hash to corrupt...\n");

        // the hash is in SpcIndirectDataContent, typically a 32-byte (SHA256)
        // or 20-byte (SHA1) OCTET STRING

        // scan for likely hash locations (OCTET STRING with hash-like size)
        for (DWORD i = 0; i < len - 35; i++) {
            if (pkcs7[i] == 0x04) { // OCTET STRING
                DWORD hashLen = 0;

                if (pkcs7[i+1] == 0x20) { // 32 bytes = SHA256
                    hashLen = 32;
                } else if (pkcs7[i+1] == 0x14) { // 20 bytes = SHA1
                    hashLen = 20;
                }

                if (hashLen > 0 && i + 2 + hashLen <= len) {
                    // verify it looks like a hash (high entropy)
                    int nonzero = 0;
                    for (DWORD j = 0; j < hashLen; j++) {
                        if (pkcs7[i + 2 + j] != 0) nonzero++;
                    }

                    if (nonzero > hashLen / 2) {
                        printf("    found potential hash at 0x%X (%d bytes)\n", i, hashLen);
                        printf("    original: ");
                        for (DWORD j = 0; j < min(hashLen, 16UL); j++) {
                            printf("%02X", pkcs7[i + 2 + j]);
                        }
                        printf("...\n");

                        // flip some bits
                        pkcs7[i + 2] ^= 0xFF;
                        pkcs7[i + 3] ^= 0xFF;

                        printf("    corrupted first 2 bytes\n");
                        return true;
                    }
                }
            }
        }

        return false;
    }

    void rebuildWithNewSignature(const std::vector<BYTE>& newPkcs7) {
        // calculate new file size
        DWORD peSize = pe.securityDirOffset; // everything before signature
        DWORD newCertSize = sizeof(DWORD) + sizeof(WORD) + sizeof(WORD) + newPkcs7.size();

        // align to 8 bytes
        newCertSize = (newCertSize + 7) & ~7;

        mutatedData.resize(peSize + newCertSize);
        memcpy(mutatedData.data(), originalData.data(), peSize);

        // update PE headers
        BYTE* base = mutatedData.data();
        auto dosHeader = (IMAGE_DOS_HEADER*)base;
        auto ntHeaders = (IMAGE_NT_HEADERS64*)(base + dosHeader->e_lfanew);

        IMAGE_DATA_DIRECTORY* securityDir;
        if (pe.is64) {
            securityDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        } else {
            auto ntHeaders32 = (IMAGE_NT_HEADERS32*)(base + dosHeader->e_lfanew);
            securityDir = &ntHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        }

        securityDir->VirtualAddress = peSize;
        securityDir->Size = newCertSize;

        // write new WIN_CERTIFICATE
        WIN_CERTIFICATE* newCert = (WIN_CERTIFICATE*)(base + peSize);
        newCert->dwLength = newCertSize;
        newCert->wRevision = 0x0200;
        newCert->wCertificateType = 0x0002;
        memcpy(newCert->bCertificate, newPkcs7.data(), newPkcs7.size());

        printf("[+] rebuilt PE with new signature\n");
        printf("    new total size: %zu bytes\n", mutatedData.size());
    }
};

void printUsage() {
    printf("Signature Mutator - Driver Signing Fuzzing Tool\n\n");
    printf("Usage:\n");
    printf("  sig_mutator.exe <input.sys> <output.sys> <mutation>\n\n");
    printf("Mutations:\n");
    printf("  zero-sig       Zero the EncryptedDigest (RSA signature)\n");
    printf("  zero-certsig   Zero all certificate signatures\n");
    printf("  truncate       Truncate PKCS#7 blob to half size\n");
    printf("  rev1           Change WIN_CERT revision to 1.0\n");
    printf("  x509           Change cert type to X509\n");
    printf("  overflow       Set dwLength to 0xFFFFFFFF\n");
    printf("  no-timestamp   Remove/corrupt timestamp\n");
    printf("  old-timestamp  Change timestamp to pre-2015 date\n");
    printf("  zero-certs     Corrupt certificate chain\n");
    printf("  bad-hash-oid   Corrupt hash algorithm OID\n");
    printf("  bad-hash       Corrupt authenticode hash\n");
    printf("\n");
    printf("Other commands:\n");
    printf("  sig_mutator.exe <input.sys> -extract <output.pkcs7>\n");
    printf("  sig_mutator.exe <input.sys> -inject <new.pkcs7> <output.sys>\n");
    printf("\n");
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage();
        return 1;
    }

    wchar_t inputPath[MAX_PATH], outputPath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, inputPath, MAX_PATH);

    SignatureMutator mutator;
    if (!mutator.loadFile(inputPath)) {
        return 1;
    }

    // handle special commands
    if (strcmp(argv[2], "-extract") == 0 && argc >= 4) {
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, outputPath, MAX_PATH);
        mutator.extractPkcs7(outputPath);
        return 0;
    }

    if (strcmp(argv[2], "-inject") == 0 && argc >= 5) {
        wchar_t pkcs7Path[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, pkcs7Path, MAX_PATH);
        MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, outputPath, MAX_PATH);
        mutator.injectPkcs7(pkcs7Path);
        mutator.saveFile(outputPath);
        return 0;
    }

    if (argc < 4) {
        printUsage();
        return 1;
    }

    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, outputPath, MAX_PATH);
    const char* mutation = argv[3];

    MutationType type;
    if (strcmp(mutation, "zero-sig") == 0) type = MUT_ZERO_ENCRYPTED_DIGEST;
    else if (strcmp(mutation, "zero-certsig") == 0) type = MUT_ZERO_CERT_SIGNATURE;
    else if (strcmp(mutation, "truncate") == 0) type = MUT_TRUNCATE_PKCS7;
    else if (strcmp(mutation, "rev1") == 0) type = MUT_CHANGE_REVISION;
    else if (strcmp(mutation, "x509") == 0) type = MUT_CHANGE_CERT_TYPE;
    else if (strcmp(mutation, "overflow") == 0) type = MUT_OVERFLOW_LENGTH;
    else if (strcmp(mutation, "no-timestamp") == 0) type = MUT_REMOVE_TIMESTAMP;
    else if (strcmp(mutation, "old-timestamp") == 0) type = MUT_MODIFY_TIMESTAMP_DATE;
    else if (strcmp(mutation, "zero-certs") == 0) type = MUT_ZERO_CERT_CHAIN;
    else if (strcmp(mutation, "bad-hash-oid") == 0) type = MUT_CHANGE_HASH_OID;
    else if (strcmp(mutation, "bad-hash") == 0) type = MUT_MISMATCH_HASH;
    else {
        printf("[-] unknown mutation: %s\n", mutation);
        return 1;
    }

    if (!mutator.applyMutation(type)) {
        printf("[-] mutation failed\n");
        return 1;
    }

    mutator.saveFile(outputPath);

    printf("\n[+] done! test loading with:\n");
    printf("    sc create test type=kernel binPath=\"%s\"\n", argv[2]);
    printf("    sc start test\n");

    return 0;
}
