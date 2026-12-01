#ifndef PQC_TEST_TEMPFILE_H
#define PQC_TEST_TEMPFILE_H

#include <stdio.h>

/* KAT fixtures can acquire CRLF line endings on checkout. Normalize only CRLF
 * pairs, leaving lone CR bytes and every other byte unchanged. */
static size_t pqc_test_normalize_crlf(unsigned char *data, size_t length)
{
    size_t written = 0;
    for (size_t read = 0; read < length; ++read) {
        if (data[read] == '\r' && read + 1 < length && data[read + 1] == '\n')
            continue;
        data[written++] = data[read];
    }
    return written;
}

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>

/* The Windows CRT tmpfile() can target a drive root that ordinary users cannot
 * write. Use the user's temporary directory and remove the file on close. */
static FILE *pqc_test_tmpfile(void)
{
    wchar_t directory[MAX_PATH], path[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, directory);
    if (length == 0 || length >= MAX_PATH ||
        GetTempFileNameW(directory, L"pqc", 0, path) == 0)
        return NULL;

    HANDLE handle = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE,
                                0, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                                NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        DeleteFileW(path);
        return NULL;
    }
    int descriptor = _open_osfhandle((intptr_t)handle, _O_RDWR | _O_BINARY);
    if (descriptor == -1) {
        CloseHandle(handle);
        return NULL;
    }
    FILE *stream = _fdopen(descriptor, "w+b");
    if (stream == NULL)
        _close(descriptor);
    return stream;
}
#else
static FILE *pqc_test_tmpfile(void)
{
    return tmpfile();
}
#endif

#endif
