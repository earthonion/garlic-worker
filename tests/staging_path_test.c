#include <assert.h>
#include <string.h>
#include "../src/ps5/staging_path.h"

int main(void) {
    char a[256], b[256];
    assert(garlic_staging_path(a, sizeof(a), 0, 0, "SAVEDATASARC0000") == 0);
    assert(garlic_staging_path(b, sizeof(b), 3, 0, "SAVEDATASARC0000") == 0);
    assert(strcmp(a, b) != 0);
    assert(strcmp(a, "/data/save_files/_work_0_SAVEDATASARC0000") == 0);
    assert(garlic_staging_path(b, sizeof(b), 0, 1, "SAVEDATASARC0000") == 0);
    assert(strcmp(a, b) != 0);
    assert(garlic_staging_path(b, sizeof(b), 8, 0, "save") < 0);
    assert(garlic_staging_path(b, sizeof(b), 0, 0, "../save") < 0);
    assert(garlic_staging_path(b, 8, 0, 0, "save") < 0);
    return 0;
}
