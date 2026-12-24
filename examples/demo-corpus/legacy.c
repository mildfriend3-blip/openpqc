#include <openssl/evp.h>

void legacy_hash(void) {
    const EVP_MD *md = EVP_sha1();
    (void)md;
}
