#ifndef XENON_EXPANSION_H_
#define XENON_EXPANSION_H_

#include <stdint.h>

#define EXPANSION_HXPR 0x48585052 // >=13110, generic
#define EXPANSION_HXPC 0x48585043 // >=13110, CPU-key bound
#define EXPANSION_SIGM 0x5349474D // <=12625, generic
#define EXPANSION_SIGC 0x53494743 // <=12625, CPU-key bound

// below flags are for CPUkey expansions only, required on retail, optional on devkit
#define EXP_FLAG_CPUKEY_SIGNED 1    // signature field is HMAC_SHA1 with the cpukey
#define EXP_FLAG_CPUKEY_ENCRYPTED 2 // AES key is cpukey

typedef struct _xenon_expansion_hdr_t
{
    uint32_t magic;
    uint32_t flags;
    uint32_t size;
    uint8_t hash[0x14]; // SHA-1 hash between [exp_id, EOF]
    uint8_t iv[0x10]; // IV used for AES decryption between [exp_id, EOF] (key is 1BL key)
    uint8_t signature[0x100]; // EXCRYPT_SIG for HXPR/HXPC, PKCS#1 for SIGM/SIGC, between [magic, iv]
    uint32_t exp_id;
    uint32_t security_flags; // required 0x30 security flags set
    uint32_t min_version;
    uint32_t max_version;
    uint32_t padding[2];
    uint64_t restricted_privileges; // required XEKEY_RESTRICTED_PRIVILEGES flags set
    uint32_t kernel_exp_offset;
    uint32_t kernel_exp_size;
    uint32_t hv_exp_offset;
    uint32_t hv_exp_size;
} xenon_expansion_hdr_t;

typedef struct _hv_expansion_t
{
    uint32_t entrypoint;
    uint32_t offset;
    uint32_t size;
    uint32_t padding;
} hv_expansion_t;

typedef struct _kernel_expansion_t
{
    uint32_t text_offset;
    uint32_t data_offset; // sigh... text_size = data_offset - text_offset. BOO.
    uint32_t data_size;
    uint32_t padding;
} kernel_expansion_t;

#endif // XENON_EXPANSION_H_
