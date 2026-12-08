#include "sutram.h"

#include <stdio.h>

#if !defined(SUTRAM_ABI_VERSION) || SUTRAM_ABI_VERSION < 1
#error "sutram.h must define a positive ABI version"
#endif

#if !defined(SUTRAM_VERSION_MAJOR) || !defined(SUTRAM_VERSION_MINOR) || \
    !defined(SUTRAM_VERSION_PATCH)
#error "sutram.h must define all three package version components"
#endif

_Static_assert(_Generic(&sutram_abi_version, uint32_t (*)(void): 1, default: 0),
               "sutram_abi_version must have signature uint32_t (void)");

int main(void) {
    if (sutram_abi_version() != SUTRAM_ABI_VERSION) {
        fputs("Library ABI version does not match sutram.h\n", stderr);
        return 1;
    }

    const char *version = sutram_version();
    unsigned int major, minor, patch;
    if (version == NULL || sscanf(version, "%u.%u.%u", &major, &minor, &patch) != 3 ||
        major != SUTRAM_VERSION_MAJOR || minor != SUTRAM_VERSION_MINOR ||
        patch != SUTRAM_VERSION_PATCH) {
        fputs("Library package version does not match sutram.h\n", stderr);
        return 1;
    }
    return 0;
}
