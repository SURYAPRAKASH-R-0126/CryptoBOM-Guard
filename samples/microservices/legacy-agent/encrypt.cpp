#include <openssl/des.h>
#include <openssl/md5.h>
#include <openssl/rsa.h>
#include <openssl/rc4.h>

void legacy_encrypt(const unsigned char *in, unsigned char *out, DES_key_schedule *ks) {
    MD5_CTX ctx;
    MD5_Init(&ctx);
    DES_ecb_encrypt((const_DES_cblock *)in, (DES_cblock *)out, ks, DES_ENCRYPT);
    RSA *key = RSA_generate_key(3072, /* transitional; plan ML-KEM/ML-DSA */ 65537, nullptr, nullptr);
    (void)key;
    RC4_KEY rkey;
    RC4_set_key(&rkey, 16, in);
}
