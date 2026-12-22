/* Windows has no credential store provider yet. Report that plainly, as the web
   host does, so applications offer no feature that needs a device key. */
#include "../json/host.h"
#include "services.h"
#include <string.h>

static int kind_request(ZxRuntime *runtime, ZxValue body) {
  static const char kind[] = "kind";
  if (body.type != ZX_OBJECT) {
    return 0;
  }
  ZxValue op = zx_get(runtime, body, zx_utf8(runtime, "op"));
  if (op.type != ZX_STRING || op.heap->length != strlen(kind)) {
    return 0;
  }
  for (size_t i = 0; i < op.heap->length; i++) {
    if (op.heap->text[i] != (unsigned char)kind[i]) {
      return 0;
    }
  }
  return 1;
}

static ZxValue call(ZxRuntime *runtime, void *state, ZxValue request) {
  (void)state;
  if (request.type != ZX_STRING || request.heap->length > 8500) {
    return zx_utf8(runtime, "{\"state\":\"error\"}");
  }
  ZiranJsonHostResult body = ziran_json_host_read(runtime, request);
  if (body.error) {
    return zx_utf8(runtime, "{\"state\":\"error\"}");
  }
  return zx_utf8(
      runtime, kind_request(runtime, body.value)
                   ? "{\"state\":\"done\",\"value\":\"windows\"}"
                   : "{\"state\":\"unavailable\",\"available\":false,\"saved\":false}");
}

void zx_device_secret_prepare(ZxRuntime *runtime, void *platform) {
  (void)platform;
  zx_register_service(runtime, "device-secret", call, NULL, NULL);
}
