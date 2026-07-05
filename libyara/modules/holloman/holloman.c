/*
Copyright (c) 2024. The YARA Authors. All Rights Reserved.
*/

#include <yara/modules.h>
#include <yara/mem.h>

#include "holloman.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MODULE_NAME holloman


static void fp_to_hex(const uint8_t fp[16], char hex[33])
{
  for (int i = 0; i < 16; i++)
    snprintf(hex + i * 2, 3, "%02x", fp[i]);
  hex[32] = '\0';
}

static bool hex_to_fp(const char* hex, uint8_t fp[16])
{
  if (hex == NULL || strlen(hex) != 32)
    return false;
  for (int i = 0; i < 16; i++)
  {
    unsigned int byte;
    if (sscanf(hex + i * 2, "%02x", &byte) != 1)
      return false;
    fp[i] = (uint8_t) byte;
  }
  return true;
}

static int hamming_distance(const uint8_t a[16], const uint8_t b[16])
{
  int dist = 0;
  for (int i = 0; i < 16; i++)
  {
    uint8_t x = a[i] ^ b[i];
    x = x - ((x >> 1) & 0x55);
    x = (x & 0x33) + ((x >> 2) & 0x33);
    x = (x + (x >> 4)) & 0x0F;
    dist += x;
  }
  return dist;
}

// Compute fingerprint of scanned file by reading all memory blocks.
static int compute_scanned_fp(YR_SCAN_CONTEXT* context, uint8_t fp[16])
{
  YR_MEMORY_BLOCK* block;

  // Use foreach_memory_block from context's iterator
  // It reinitializes each time, so we copy data to a single buffer.
  size_t total_size = 0;
  foreach_memory_block(context->iterator, block)
  {
    total_size += block->size;
  }

  if (total_size == 0)
    return -1;

  uint8_t* buffer = (uint8_t*) yr_malloc(total_size);
  if (buffer == NULL)
    return -1;

  size_t offset = 0;
  foreach_memory_block(context->iterator, block)
  {
    const uint8_t* data = yr_fetch_block_data(block);
    if (data != NULL)
    {
      memcpy(buffer + offset, data, block->size);
      offset += block->size;
    }
  }

  int rc = holloman_fingerprint_buffer(buffer, total_size, fp);
  yr_free(buffer);
  return rc;
}


define_function(fingerprint)
{
  YR_SCAN_CONTEXT* context = yr_scan_context();
  uint8_t fp[16];
  if (compute_scanned_fp(context, fp) != 0)
    return_string(YR_UNDEFINED);
  char hex[33];
  fp_to_hex(fp, hex);
  return_string(hex);
}


define_function(fingerprint_file)
{
  SIZED_STRING* path = sized_string_argument(1);
  if (path == NULL || path->length == 0)
    return_string(YR_UNDEFINED);
  char* path_str = (char*) yr_malloc(path->length + 1);
  if (path_str == NULL) return_string(YR_UNDEFINED);
  memcpy(path_str, path->c_string, path->length);
  path_str[path->length] = '\0';
  uint8_t fp[16];
  int rc = holloman_fingerprint_file(path_str, fp);
  yr_free(path_str);
  if (rc != 0) return_string(YR_UNDEFINED);
  char hex[33];
  fp_to_hex(fp, hex);
  return_string(hex);
}


define_function(cluster_id)
{
  SIZED_STRING* cid = sized_string_argument(1);
  if (cid == NULL || cid->length < 34) return_integer(0);
  const char* dot = (const char*) memchr(cid->c_string, '.', cid->length);
  if (dot == NULL) return_integer(0);
  size_t hex_len = cid->length - (dot - (const char*) cid->c_string) - 1;
  if (hex_len != 32) return_integer(0);
  uint8_t target_fp[16];
  if (!hex_to_fp(dot + 1, target_fp)) return_integer(0);
  YR_SCAN_CONTEXT* context = yr_scan_context();
  uint8_t fp[16];
  if (compute_scanned_fp(context, fp) != 0) return_integer(0);
  for (int i = 0; i < 16; i++)
    if (fp[i] != target_fp[i]) return_integer(0);
  return_integer(1);
}


define_function(distance)
{
  SIZED_STRING* hex_arg = sized_string_argument(1);
  if (hex_arg == NULL || hex_arg->length != 32)
    return_integer(YR_UNDEFINED);
  uint8_t target_fp[16];
  if (!hex_to_fp(hex_arg->c_string, target_fp))
    return_integer(YR_UNDEFINED);
  YR_SCAN_CONTEXT* context = yr_scan_context();
  uint8_t fp[16];
  if (compute_scanned_fp(context, fp) != 0)
    return_integer(YR_UNDEFINED);
  return_integer(hamming_distance(fp, target_fp));
}


define_function(distance_to)
{
  SIZED_STRING* hex1 = sized_string_argument(1);
  SIZED_STRING* hex2 = sized_string_argument(2);
  if (hex1 == NULL || hex1->length != 32 ||
      hex2 == NULL || hex2->length != 32)
    return_integer(YR_UNDEFINED);
  uint8_t fp1[16], fp2[16];
  if (!hex_to_fp(hex1->c_string, fp1) || !hex_to_fp(hex2->c_string, fp2))
    return_integer(YR_UNDEFINED);
  return_integer(hamming_distance(fp1, fp2));
}


define_function(avx2_available)
{
  return_integer(holloman_is_avx2_available());
}


begin_declarations
  declare_function("fingerprint", "", "s", fingerprint);
  declare_function("fingerprint_file", "s", "s", fingerprint_file);
  declare_function("cluster_id", "s", "i", cluster_id);
  declare_function("distance", "s", "i", distance);
  declare_function("distance_to", "ss", "i", distance_to);
  declare_function("avx2_available", "", "i", avx2_available);
end_declarations


int module_initialize(YR_MODULE* module)
{
  return holloman_init(13);
}


int module_finalize(YR_MODULE* module)
{
  return holloman_cleanup();
}


int module_load(
    YR_SCAN_CONTEXT* context,
    YR_OBJECT* module_object,
    void* module_data,
    size_t module_data_size)
{
  return ERROR_SUCCESS;
}


int module_unload(YR_OBJECT* module_object)
{
  return ERROR_SUCCESS;
}
