/* HTTP/3 header block (QPACK) parser: parses consecutive header blocks until the buffer ends. */
#include <stdlib.h>
#include <string.h>
#include "h3zero.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    uint8_t* buffer;
    uint8_t* parsed;
    uint8_t* bytes_max;

    /* h3zero accepts a field section of at most H3ZERO_MAX_FIELD_SECTION_SIZE bytes (h3zero.h). */
    if (size == 0 || size > H3ZERO_MAX_FIELD_SECTION_SIZE) {
        return -1;
    }
    /* Exact-size heap copy, as h3zero mallocs each HEADERS frame: ASan reports any read past it. */
    buffer = (uint8_t*)malloc(size);
    if (buffer == NULL) {
        return 0;
    }
    memcpy(buffer, data, size);
    parsed = buffer;
    bytes_max = buffer + size;
    while (parsed != NULL && parsed < bytes_max) {
        h3zero_header_parts_t parts;

        memset(&parts, 0, sizeof(parts));
        parsed = h3zero_parse_qpack_header_frame(parsed, bytes_max, &parts);
        h3zero_release_header_parts(&parts);
    }
    free(buffer);
    return 0;
}
