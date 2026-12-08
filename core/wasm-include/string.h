/* The few declarations the FrodoKEM reference code needs where there is no C library.
   The functions themselves come with the Rust runtime. */
#ifndef ECPQAI_WASM_STRING_H
#define ECPQAI_WASM_STRING_H
#include <stddef.h>
void *memcpy(void *destination, const void *source, size_t length);
void *memmove(void *destination, const void *source, size_t length);
void *memset(void *destination, int value, size_t length);
int memcmp(const void *first, const void *second, size_t length);
#endif
