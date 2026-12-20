/*
    command-expansion.c - Xbox 360 hypervisor/kernel expansion tools
    Copyright 2026 Emma https://ipg.gay/

    This file is part of xenon-bltool.

    xenon-bltool is free software: you can redistribute it and/or modify it under the terms of
    the GNU General Public License as published by the Free Software Foundation, version 2 of
    the License.

    xenon-bltool is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
    without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
    See the GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along with xenon-bltool.
    If not, see <https://www.gnu.org/licenses/>.
*/

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include "1bl-keys.h"
#include "xenon-bootloader.h"
#include "xenon-expansion.h"
#include "utility.h"

// "out" must be 5 bytes not 4
static void fourcc_to_str(uint32_t fourcc, char *out) {
    out[0] = (char)((fourcc >> 24) & 0xFF);
    out[1] = (char)((fourcc >> 16) & 0xFF);
    out[2] = (char)((fourcc >> 8) & 0xFF);
    out[3] = (char)(fourcc & 0xFF);
    out[4] = 0;
}

static uint32_t str_to_fourcc(const char *str) {
    return (str[0] << 24) | (str[1] << 16) | (str[2] << 8) | str[3];
}

static size_t aes_fwrite(const EXCRYPT_AES_STATE *state, uint8_t *iv, void *buffer, size_t size, size_t count, FILE *file) {
    if (state == NULL || iv == NULL) {
        return fwrite(buffer, size, count, file);
    }
    void *encbuf = malloc(size * count);
    if (encbuf == NULL)
        return -1;
    ExCryptAesCbc(state, (const uint8_t *)buffer, size * count, encbuf, iv, 1);
    size_t r = fwrite(encbuf, size, count, file);
    free(encbuf);
    return r;
}

int do_expansion_build_command(int argc, char **argv) {
    if (argc < 4)
    {
        printf("usage: expansion build [HXPR|HXPRE] [expansion ID] [output_file.bin] (--hv hvcode.bin) (--text kernelcode.bin) (--data kerneldata.bin)\n");
        return -1;
    }
    // static arguments
    const char *exp_type_str = argv[1];
    const char *expansion_id = argv[2];
    uint32_t fourcc = 0;
    if (strlen(expansion_id) != 4) {
        printf("invalid expansion ID!\n");
        return -1;
    } else {
        fourcc = str_to_fourcc(expansion_id);
        printf("expansion ID: '%s' (0x%08x)\n", expansion_id, fourcc);
    }
    const char *output_file_str = argv[3];
    // parameterised arguments
    const char *hv_file_str = get_parameter_argument(argc-4, argv+4, "--hv");
    const char *text_file_str = get_parameter_argument(argc-4, argv+4, "--text");
    const char *data_file_str = get_parameter_argument(argc-4, argv+4, "--data");
    bool has_hv_segment = hv_file_str != NULL;
    bool has_kernel_segment = text_file_str != NULL || data_file_str != NULL;

    if (!has_hv_segment && !has_kernel_segment) {
        printf("please provide either HV code (--hv) or kernel code (--text)\n");
        return -1;
    }

    // check the type we're making
    bool sign_sigm = false;
    bool encrypt_hxpr = false;
    // TODO: implement support for SIGM (fakesigned with factory key for dev/test)
    if (strcasecmp(exp_type_str, "SIGM") == 0) {
        sign_sigm = true;
        printf("unsupported expansion type, signed SIGM is not supported yet\n");
        return -1;
    }
    else if (strcasecmp(exp_type_str, "HXPR") == 0) {
        printf("building unencrypted unsigned 'HXPR' expansion for Freeboot\n");
    } else if (strcasecmp(exp_type_str, "HXPRE") == 0) {
        encrypt_hxpr = true;
        printf("building encrypted unsigned 'HXPR' expansion for RGLoader\n");
    } else {
        printf("unsupported expansion type, only HXPR is supported\n");
        return -1;
    }
    // TODO: add encryption support for RGLoader or replaced key

    // load the HV segment
    void *hv_seg_buf = NULL;
    size_t hv_seg_size = 0;
    if (hv_file_str != NULL) {
        hv_seg_buf = file_to_buf(hv_file_str, &hv_seg_size);
        if (hv_seg_buf == NULL) {
            printf("failed to load HV code from file '%s'\n", hv_file_str);
            return -1;
        }
        printf("HV code: 0x%zx\n", hv_seg_size);
    }
    // load the kernel .text segment
    void *text_seg_buf = NULL;
    size_t text_seg_size = 0;
    if (text_file_str != NULL) {
        text_seg_buf = file_to_buf(text_file_str, &text_seg_size);
        if (text_seg_buf == NULL) {
            printf("failed to load kernel code from file '%s'\n", text_file_str);
            if (hv_seg_buf != NULL)
                free(hv_seg_buf);
            return -1;
        }
        printf("kernel .text: 0x%zx\n", text_seg_size);
    }
    // load the kernel .data segment
    void *data_seg_buf = NULL;
    size_t data_seg_size = 0;
    if (data_file_str != NULL) {
        data_seg_buf = file_to_buf(data_file_str, &data_seg_size);
        if (data_seg_buf == NULL) {
            printf("failed to load kernel data from file '%s'\n", data_file_str);
            if (hv_seg_buf != NULL)
                free(hv_seg_buf);
            if (text_seg_buf != NULL)
                free(text_seg_buf);
            return -1;
        }
        printf("kernel .data: 0x%zx\n", data_seg_size);
    }

    // TODO: alignment checks on all the segments loaded
    // file will be garbage if unaligned but that's the end user's problem not mine

    // build the file
    xenon_expansion_hdr_t header = {0};
    header.magic = sign_sigm ? BE(EXPANSION_SIGM) : BE(EXPANSION_HXPR);
    header.size = 0; // fill in later
    header.exp_id = BE(fourcc);
    hv_expansion_t hv_hdr = {0};
    kernel_expansion_t kernel_hdr = {0};
    if (has_hv_segment) {
        // hv segment comes right after the header
        header.hv_exp_offset = BE(sizeof(xenon_expansion_hdr_t));
        header.hv_exp_size = BE(sizeof(hv_expansion_t) + hv_seg_size);
        // build the HV expansion header
        hv_hdr.entrypoint = BE(sizeof(hv_expansion_t)); // TODO adjustable entrypoint if possible
        hv_hdr.offset = BE(sizeof(hv_expansion_t));
        hv_hdr.size = BE(hv_seg_size);
    }
    if (has_kernel_segment) {
        header.kernel_exp_offset = BE(BE(header.hv_exp_offset) + BE(header.hv_exp_size));
        header.kernel_exp_size = BE(sizeof(kernel_expansion_t) + text_seg_size + data_seg_size);
        // build the kernel expansion header
        kernel_hdr.text_offset = BE(sizeof(kernel_expansion_t));
        kernel_hdr.data_offset = BE(sizeof(kernel_expansion_t) + text_seg_size);
        kernel_hdr.data_size = BE(data_seg_size);
    }
    header.size = BE(sizeof(xenon_expansion_hdr_t) + BE(header.hv_exp_size) + BE(header.kernel_exp_size));
    // sorry about above stupid double endian swaps.
    // build the hash of the decrypted data
    EXCRYPT_SHA_STATE shaState = {0};
    ExCryptShaInit(&shaState);
    ExCryptShaUpdate(&shaState, (const uint8_t *)&header.exp_id, sizeof(xenon_expansion_hdr_t) - 0x130); // hash is of the part after the signature
    if (has_hv_segment) {
        ExCryptShaUpdate(&shaState, (const uint8_t *)&hv_hdr, sizeof(hv_expansion_t));
        ExCryptShaUpdate(&shaState, (const uint8_t *)hv_seg_buf, hv_seg_size);
    }
    if (has_kernel_segment) {
        ExCryptShaUpdate(&shaState, (const uint8_t *)&kernel_hdr, sizeof(kernel_expansion_t));
        if (text_seg_buf != NULL)
            ExCryptShaUpdate(&shaState, (const uint8_t *)text_seg_buf, text_seg_size);
        if (data_seg_buf != NULL)
            ExCryptShaUpdate(&shaState, (const uint8_t *)data_seg_buf, text_seg_size);
    }
    ExCryptShaFinal(&shaState, header.hash, sizeof(header.hash));

    // if we're building a signed SIGM for dev/testkit then sign it
    if (sign_sigm) {
        uint8_t signed_hash[0x14];
        ExCryptSha((const uint8_t *)&header, 0x30, NULL, 0, NULL, 0, signed_hash, sizeof(signed_hash));
        ExCryptBnDwLePkcs1Format(signed_hash, 1, header.signature, sizeof(header.signature));
        // TODO rest of owl...
    }

    // if we're encrypting an unsigned HXPR set up encryption state
    EXCRYPT_AES_STATE *encState = NULL;
    uint8_t encIv[0x10] = {0x78, 0x65, 0x6E, 0x6F, 0x6E, 0x2D, 0x62, 0x6C, 0x74, 0x6F, 0x6F, 0x6C, 0x21, 0x20, 0x3A, 0x29}; // TODO random IV
    EXCRYPT_AES_STATE aesState = {0};
    if (encrypt_hxpr) {
        memcpy(header.iv, encIv, sizeof(encIv));
        ExCryptAesKey(&aesState, key_1bl);
        encState = &aesState;
    }

    // write it to the output file
    FILE *fo = fopen(output_file_str, "wb");
    if (fo == NULL) {
        printf("failed to open output file '%s' for writing\n", output_file_str);
        if (hv_seg_buf != NULL)
            free(hv_seg_buf);
        if (text_seg_buf != NULL)
            free(text_seg_buf);
        if (data_seg_buf != NULL)
            free(data_seg_buf);
        return -1;
    }
    // TODO error checking
    // write the unencrypted part of the header
    fwrite(&header, 0x130, 1, fo);
    // then the encrypted part if we're encrypting (falls back to unencrypted)
    aes_fwrite(encState, encIv, &header.exp_id, sizeof(xenon_expansion_hdr_t) - 0x130, 1, fo);
    if (has_hv_segment) {
        aes_fwrite(encState, encIv, &hv_hdr, sizeof(hv_expansion_t), 1, fo);
        aes_fwrite(encState, encIv, hv_seg_buf, hv_seg_size, 1, fo);
    }
    if (has_kernel_segment) {
        aes_fwrite(encState, encIv, &kernel_hdr, sizeof(kernel_expansion_t), 1, fo);
        if (text_seg_buf != NULL)
            aes_fwrite(encState, encIv, text_seg_buf, text_seg_size, 1, fo);
        if (data_seg_buf != NULL)
            aes_fwrite(encState, encIv, data_seg_buf, data_seg_size, 1, fo);
    }

    printf("successfully written to '%s'\n", output_file_str);

    // clean up
    fclose(fo);
    if (hv_seg_buf != NULL)
        free(hv_seg_buf);
    if (text_seg_buf != NULL)
        free(text_seg_buf);
    if (data_seg_buf != NULL)
        free(data_seg_buf);

    return 0;
}

int do_expansion_info_command(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: expansion info [input_file.bin]\n");
        return -1;
    }
    // lazy info command... can do better but meh this works
    size_t exp_size = 0;
    void *exp_buf = file_to_buf(argv[1], &exp_size);
    if (exp_buf == NULL) {
        printf("failed to load file\n");
        return -1;
    }
    if (exp_size < sizeof(xenon_expansion_hdr_t)) {
        printf("file isn't the right size\n");
        free(exp_buf);
        return -1;
    }
    xenon_expansion_hdr_t *header = (xenon_expansion_hdr_t *)exp_buf;
    if (BE(header->magic) == EXPANSION_HXPR) {
        printf("'HXPR' expansion (>= 13110, generic)\n");
    } else if (BE(header->magic) == EXPANSION_HXPC) {
        printf("'HXPC' expansion (>= 13110, CPU-key bound)\n");
    } else if (BE(header->magic) == EXPANSION_SIGM) {
        printf("'SIGM' expansion (< 12625, generic)\n");
    } else if (BE(header->magic) == EXPANSION_SIGC) {
        printf("'SIGC' expansion (< 12625, CPU-key bound)\n");
    } else {
        printf("invalid file format\n");
        free(exp_buf);
        return -1;
    }
    printf("data hash: ");
    hexdump(header->hash, sizeof(header->hash));
    // TODO validate signature here... also validate the hash lol
    if (header->padding[0] == 0 || header->padding[1] == 0) {
        printf("expansion is unencrypted\n");
        char exp_code[5] = {0};
        fourcc_to_str(BE(header->exp_id),  exp_code);
        printf("expansion ID: '%s'\n", exp_code);
        if (header->security_flags != 0)
            printf("required HV security flags: 0x%08x\n", BE(header->security_flags));
        if (header->min_version != 0)
            printf("minimum build: %i\n", BE(header->min_version));
        if (header->max_version != 0)
            printf("maximum build: %i\n", BE(header->max_version));
        if (header->restricted_privileges != 0)
            printf("required keyvault restricted privileges: 0x%016llx\n", BE64(header->restricted_privileges));
        if (header->kernel_exp_offset != 0)
            printf("expansion has a kernel segment (size: 0x%x)\n", BE(header->kernel_exp_size));
        if (header->hv_exp_offset != 0)
            printf("expansion has a hypervisor segment (size: 0x%x)\n", BE(header->hv_exp_size));
    } else {
        printf("body is encrypted\n");//TODO decrypt
    }

    free(exp_buf);

    return 0;
}

int do_expansion_command(int argc, char **argv) {
    if (argc < 2)
    {
        printf("usage: expansion [build|info]\n");
        return -1;
    }
    if (strcasecmp(argv[1], "build") == 0)
        return do_expansion_build_command(argc - 1, argv + 1);
    else if (strcasecmp(argv[1], "info") == 0)
        return do_expansion_info_command(argc - 1, argv + 1);
    else
        printf("invalid verb!\nusage: expansion [build|info]\n");
    return -1;
}
