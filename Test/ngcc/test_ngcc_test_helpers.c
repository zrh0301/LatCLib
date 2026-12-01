#include "test_tempfile.h"
#include "test_kat_digest.h"
#include <string.h>

static int line_endings(void)
{
    unsigned char mixed[] = {'0', 'A', '\r', '\n', 'B', '\n', 'C', '\r',
                              'D', 0, 0x1a, 0xff, '\r'};
    const unsigned char expected[] = {'0', 'A', '\n', 'B', '\n', 'C', '\r',
                                       'D', 0, 0x1a, 0xff, '\r'};
    unsigned char lf_only[] = "A0\nB1\n";
    const unsigned char lf_expected[] = "A0\nB1\n";
    unsigned char all_bytes[256], original[256];
    for (size_t i = 0; i < sizeof(all_bytes); ++i)
        original[i] = all_bytes[i] = (unsigned char)i;
    if (pqc_test_normalize_crlf(mixed, sizeof(mixed)) != sizeof(expected) ||
        memcmp(mixed, expected, sizeof(expected)) != 0 ||
        pqc_test_normalize_crlf(lf_only, sizeof(lf_only)) != sizeof(lf_expected) ||
        memcmp(lf_only, lf_expected, sizeof(lf_expected)) != 0 ||
        pqc_test_normalize_crlf(all_bytes, sizeof(all_bytes)) != sizeof(original) ||
        memcmp(all_bytes, original, sizeof(original)) != 0 ||
        pqc_test_normalize_crlf(NULL, 0) != 0) {
        fputs("FAIL: KAT normalization changed bytes other than CRLF pairs\n", stderr);
        return 1;
    }
    return 0;
}

static int temporary_file(void)
{
    const unsigned char input[] = {0, 10, 13, 10, 26, 255};
    unsigned char output[sizeof(input)];
    FILE *stream = pqc_test_tmpfile();
    if (stream == NULL)
        return 1;
#ifdef _WIN32
    wchar_t path[32768];
    HANDLE handle = (HANDLE)_get_osfhandle(_fileno(stream));
    if (!GetFinalPathNameByHandleW(handle, path, 32768, FILE_NAME_NORMALIZED)) {
        fclose(stream);
        return 1;
    }
#endif
    int failed = fwrite(input, 1, sizeof(input), stream) != sizeof(input) ||
                  fseek(stream, 0, SEEK_SET) != 0 ||
                  fread(output, 1, sizeof(output), stream) != sizeof(output) ||
                  memcmp(input, output, sizeof(input)) != 0;
    failed |= fclose(stream) != 0;
#ifdef _WIN32
    failed |= GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
#endif
    if (failed)
        fputs("FAIL: KAT temporary-file round trip or removal failed\n", stderr);
    return failed;
}

static int canonical_digest(void)
{
    FILE *f = pqc_test_tmpfile();
    char strict[65], nolen[65];
    if (f == NULL)
        return 1;
    const char input[] = "\r\nCount = 0 \t\r\nSeed_Len = 2\r\nSeed = ABCD\t\n\n";
    int failed = fwrite(input, 1, sizeof(input) - 1, f) != sizeof(input) - 1 ||
        pqc_test_kat_digest(f, 0, strict) != 0 ||
        pqc_test_kat_digest(f, 1, nolen) != 0 ||
        strcmp(strict, "9185360c545874cf1c5c01a8931418107f09721b21cbc457a5b9dfee39ac9e71") != 0 ||
        strcmp(nolen, "609f262a7df7224b93327a2cb5a246afdd084dde1e2492a4a025f1056f1c6e59") != 0;
    failed |= fclose(f) != 0;
    return failed;
}

int main(void)
{
    if (line_endings() || temporary_file() || pqc_test_sha256_selftest() || canonical_digest())
        return 1;
    puts("PASS: KAT CRLF normalization preserves LF/lone CR/binary bytes; temporary file round trip passed");
    return 0;
}
