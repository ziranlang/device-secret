#include "services.h"

#ifdef __ANDROID__
#include "android.h"

static ZxValue call(ZxRuntime *runtime, void *service, ZxValue request) {
  return zx_java_call(runtime, service, request);
}

void zx_device_secret_prepare(ZxRuntime *runtime, void *platform) {
  zx_register_service(
      runtime, "device-secret", call,
      zx_java_window_service(platform, "com/ziran/modules/DeviceSecrets"),
      zx_java_dispose);
}
#else
#include "../json/host.h"
#include <errno.h>
#include <fcntl.h>
#include <libsecret/secret.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static const char failed[] = "{\"state\":\"error\"}";
static const char working[] = "{\"state\":\"pending\"}";
static const char missing[] = "{\"state\":\"missing\"}";
static const char unavailable[] =
    "{\"state\":\"unavailable\",\"available\":false,\"saved\":false}";

typedef struct {
  char schema[96], attribute[48], scope[96], label[128], value[65];
  gboolean create, finished;
  const char *problem;
  GMutex lock;
  GCancellable *cancellable;
  GThread *thread;
} SecretJob;

typedef enum {
  CREDENTIAL_STATUS,
  CREDENTIAL_SAVE,
  CREDENTIAL_UNLOCK,
  CREDENTIAL_FORGET
} CredentialOperation;

typedef struct {
  CredentialOperation operation;
  char alias[96], file[96], label[128], value[1024];
  const char *problem;
  gboolean available, saved, finished;
  GMutex lock;
  GCancellable *cancellable;
  GThread *thread;
} CredentialJob;

typedef struct {
  SecretJob local;
  CredentialJob credential;
} DeviceSecrets;

static const SecretSchema credential_schema = {
    .name = "org.ziran.DeviceCredential",
    .flags = SECRET_SCHEMA_NONE,
    .attributes = {{"alias", SECRET_SCHEMA_ATTRIBUTE_STRING},
                   {"file", SECRET_SCHEMA_ATTRIBUTE_STRING}}};

static ZxValue field(ZxRuntime *runtime, ZxValue object, const char *name) {
  return object.type == ZX_OBJECT ? zx_get(runtime, object, zx_utf8(runtime, name))
                                  : zx_void();
}

static int equals(ZxValue value, const char *text) {
  if (value.type != ZX_STRING || value.heap->length != strlen(text)) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    if (value.heap->text[i] != (unsigned char)text[i]) {
      return 0;
    }
  }
  return 1;
}

static int token(ZxValue value, char *buf, size_t capacity) {
  if (value.type != ZX_STRING || value.heap->length == 0 ||
      value.heap->length >= capacity) {
    return 0;
  }
  for (size_t i = 0; i < value.heap->length; i++) {
    unsigned c = value.heap->text[i];
    if (!(c < 128 && (g_ascii_isalnum(c) || c == '_' || c == '-' || c == '.'))) {
      return 0;
    }
    buf[i] = (char)c;
  }
  buf[value.heap->length] = 0;
  return buf[0] != '.';
}

/* Replies are raw JSON data. A value with no RFC 8259 form is a defect in
 * this provider: fail with its name instead of dropping it. */
static ZxValue device_secret_wire(ZxRuntime *r, ZxValue data) {
  ZiranJsonHostResult written = ziran_json_host_write(r, data);
  if (written.error) {
    zx_error("device-secret JSON data: %s", written.error);
  }
  return written.value;
}

static ZxValue answer(ZxRuntime *r, const char *value) {
  ZxValue keys[] = {zx_utf8(r, "state"), zx_utf8(r, "value")};
  ZxValue values[] = {zx_utf8(r, "done"), zx_utf8(r, value)};
  return device_secret_wire(r, zx_object(r, keys, values, 2));
}

static gboolean credential_text(ZxRuntime *runtime, ZxValue raw, char *result,
                                size_t capacity) {
  if (raw.type != ZX_STRING || !raw.heap->length || raw.heap->length >= capacity) {
    return FALSE;
  }
  size_t length;
  char *value = zx_to_utf8_bytes(runtime, raw, &length);
  gboolean valid = length < capacity && !memchr(value, 0, length);
  if (valid) {
    memcpy(result, value, length + 1);
  }
  OPENSSL_cleanse(value, length);
  free(value);
  return valid;
}

static gboolean credential_file(ZxRuntime *runtime, ZxValue raw, char *result,
                                size_t capacity) {
  if (!credential_text(runtime, raw, result, capacity) || !strcmp(result, ".") ||
      !strcmp(result, "..")) {
    return FALSE;
  }
  for (const char *c = result; *c; c++) {
    if (!g_ascii_isalnum(*c) && *c != '.' && *c != '_' && *c != '-') {
      return FALSE;
    }
  }
  return TRUE;
}

static void credential_find(CredentialJob *job, GError **error) {
  SecretService *service =
      secret_service_get_sync(SECRET_SERVICE_NONE, job->cancellable, error);
  if (!service) {
    return;
  }
  GHashTable *attributes = secret_attributes_build(&credential_schema, "alias",
                                                   job->alias, "file", job->file, NULL);
  gboolean forgetting = job->operation == CREDENTIAL_FORGET;
  SecretSearchFlags flags =
      forgetting ? SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK : SECRET_SEARCH_NONE;
  GList *items = secret_service_search_sync(service, &credential_schema, attributes,
                                            flags, job->cancellable, error);
  if (!*error) {
    job->available = TRUE;
    job->saved = items != NULL;
    job->problem = NULL;
    if (forgetting) {
      for (GList *item = items; item; item = item->next) {
        if (secret_item_get_locked(item->data) ||
            !secret_item_delete_sync(item->data, job->cancellable, error)) {
          job->problem = failed;
          break;
        }
      }
    }
  }
  g_list_free_full(items, g_object_unref);
  g_hash_table_unref(attributes);
  g_object_unref(service);
}

static gpointer credential_work(gpointer data) {
  CredentialJob *job = data;
  GError *error = NULL;
  job->problem = failed;
  if (job->operation == CREDENTIAL_SAVE) {
    if (secret_password_store_sync(&credential_schema, SECRET_COLLECTION_DEFAULT,
                                   job->label, job->value, job->cancellable, &error,
                                   "alias", job->alias, "file", job->file, NULL)) {
      job->problem = NULL;
    }
    OPENSSL_cleanse(job->value, sizeof job->value);
  } else if (job->operation == CREDENTIAL_UNLOCK) {
    char *value =
        secret_password_lookup_sync(&credential_schema, job->cancellable, &error,
                                    "alias", job->alias, "file", job->file, NULL);
    if (value) {
      size_t length = strlen(value);
      if (length > 0 && length < sizeof job->value) {
        memcpy(job->value, value, length + 1);
        job->problem = NULL;
      }
      secret_password_free(value);
    }
  } else {
    credential_find(job, &error);
  }
  g_clear_error(&error);
  g_mutex_lock(&job->lock);
  job->finished = TRUE;
  g_mutex_unlock(&job->lock);
  return NULL;
}

static void credential_finish(CredentialJob *job) {
  if (job->thread) {
    g_cancellable_cancel(job->cancellable);
    g_thread_join(job->thread);
    job->thread = NULL;
  }
  g_cancellable_reset(job->cancellable);
  job->available = FALSE;
  job->saved = FALSE;
  job->finished = FALSE;
  OPENSSL_cleanse(job->value, sizeof job->value);
}

static ZxValue credential_poll(ZxRuntime *runtime, CredentialJob *job) {
  if (!job->thread) {
    return zx_utf8(runtime, failed);
  }
  g_mutex_lock(&job->lock);
  gboolean finished = job->finished;
  g_mutex_unlock(&job->lock);
  if (!finished) {
    return zx_utf8(runtime, working);
  }
  ZxValue result;
  if (job->operation == CREDENTIAL_STATUS) {
    result = zx_utf8(runtime,
                     !job->available ? unavailable
                     : job->saved
                         ? "{\"state\":\"done\",\"available\":true,\"saved\":true}"
                         : "{\"state\":\"done\",\"available\":true,\"saved\":false}");
  } else if (job->problem) {
    result = zx_utf8(runtime, job->problem);
  } else if (job->operation == CREDENTIAL_UNLOCK) {
    result = answer(runtime, job->value);
  } else {
    result = zx_utf8(runtime, "{\"state\":\"done\"}");
  }
  credential_finish(job);
  return result;
}

static ZxValue credential_request(ZxRuntime *runtime, CredentialJob *job, ZxValue body,
                                  CredentialOperation operation) {
  if (job->thread ||
      !token(field(runtime, body, "alias"), job->alias, sizeof job->alias) ||
      !credential_file(runtime, field(runtime, body, "file"), job->file,
                       sizeof job->file)) {
    return zx_utf8(runtime, failed);
  }
  if (operation == CREDENTIAL_SAVE &&
      (!credential_text(runtime, field(runtime, body, "title"), job->label,
                        sizeof job->label) ||
       !credential_text(runtime, field(runtime, body, "value"), job->value,
                        sizeof job->value))) {
    return zx_utf8(runtime, failed);
  }
  job->operation = operation;
  job->thread = g_thread_new("device-credential", credential_work, job);
  return zx_utf8(runtime, working);
}

// Serialize application processes creating the same key. Keep the lock in the
// owner's runtime directory so ephemeral lock files cannot enter app documents.
static int lock_for(SecretJob *job) {
  const char *runtime_dir = g_get_user_runtime_dir();
  if (!runtime_dir || !*runtime_dir) {
    return -1;
  }
  int directory = open(runtime_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (directory < 0) {
    return -1;
  }
  struct stat mode;
  if (fstat(directory, &mode) != 0 || mode.st_uid != getuid() ||
      (mode.st_mode & 0077)) {
    close(directory);
    return -1;
  }
  char *name = g_strdup_printf("ziran-secret.%s.%s.%s.lock", job->schema,
                               job->attribute, job->scope);
  int file = openat(directory, name, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_free(name);
  close(directory);
  if (file < 0) {
    return -1;
  }
  if (fstat(file, &mode) == 0 && S_ISREG(mode.st_mode) && mode.st_uid == getuid() &&
      !(mode.st_mode & 0077)) {
    while (!g_cancellable_is_cancelled(job->cancellable)) {
      if (flock(file, LOCK_EX | LOCK_NB) == 0) {
        return file;
      }
      if (errno != EWOULDBLOCK && errno != EINTR) {
        break;
      }
      g_usleep(50000);
    }
  }
  close(file);
  return -1;
}

static int expected_hex(const char *value) {
  if (strlen(value) != 64) {
    return 0;
  }
  for (size_t i = 0; i < 64; i++) {
    if (!g_ascii_isxdigit((guchar)value[i])) {
      return 0;
    }
  }
  return 1;
}

static gpointer get_secret(gpointer data) {
  SecretJob *job = data;
  const char *problem = failed;
  int file = job->create ? lock_for(job) : -1;
  if (!job->create || file >= 0) {
    const SecretSchema schema = {
        .name = job->schema,
        .flags = SECRET_SCHEMA_NONE,
        .attributes = {{job->attribute, SECRET_SCHEMA_ATTRIBUTE_STRING}}};
    GError *error = NULL;
    char *existing = secret_password_lookup_sync(&schema, job->cancellable, &error,
                                                 job->attribute, job->scope, NULL);
    if (!error) {
      if (existing) {
        if (expected_hex(existing)) {
          memcpy(job->value, existing, sizeof job->value);
          problem = NULL;
        }
      } else if (job->create) {
        unsigned char key[32];
        if (RAND_bytes(key, sizeof key) == 1) {
          static const char digits[] = "0123456789abcdef";
          for (size_t i = 0; i < sizeof key; i++) {
            job->value[i * 2] = digits[key[i] >> 4];
            job->value[i * 2 + 1] = digits[key[i] & 15];
          }
          if (secret_password_store_sync(&schema, SECRET_COLLECTION_DEFAULT, job->label,
                                         job->value, job->cancellable, &error,
                                         job->attribute, job->scope, NULL)) {
            problem = NULL;
          }
        }
        OPENSSL_cleanse(key, sizeof key);
      } else {
        problem = missing;
      }
    }
    if (existing) {
      secret_password_free(existing);
    }
    g_clear_error(&error);
  }
  if (file >= 0) {
    close(file);
  }
  g_mutex_lock(&job->lock);
  job->problem = problem;
  job->finished = TRUE;
  g_mutex_unlock(&job->lock);
  return NULL;
}

static void finish(SecretJob *job) {
  if (job->thread) {
    g_cancellable_cancel(job->cancellable);
    g_thread_join(job->thread);
    job->thread = NULL;
  }
  g_cancellable_reset(job->cancellable);
  job->finished = FALSE;
  OPENSSL_cleanse(job->value, sizeof job->value);
}

static ZxValue path(ZxRuntime *runtime, ZxValue data) {
  char variable[48], directory[72];
  if (!token(field(runtime, data, "override"), variable, sizeof variable) ||
      !token(field(runtime, data, "directory"), directory, sizeof directory)) {
    return zx_utf8(runtime, failed);
  }
  const char *override = g_getenv(variable);
  if (override && *override) {
    return answer(runtime, override);
  }
  const char *xdg = g_getenv("XDG_DATA_HOME"), *home = g_getenv("HOME");
  if ((!xdg || !*xdg) && (!home || !*home)) {
    return zx_utf8(runtime, failed);
  }
  char *output = xdg && *xdg
                     ? g_build_filename(xdg, directory, NULL)
                     : g_build_filename(home, ".local", "share", directory, NULL);
  ZxValue result = answer(runtime, output);
  g_free(output);
  return result;
}

static ZxValue call(ZxRuntime *runtime, void *state, ZxValue request) {
  DeviceSecrets *secrets = state;
  SecretJob *job = &secrets->local;
  CredentialJob *credential = &secrets->credential;
  if (request.type != ZX_STRING || request.heap->length > 8500) {
    return zx_utf8(runtime, failed);
  }
  ZxValue body = ziran_json_host_read(runtime, request).value,
          op = field(runtime, body, "op");
  if (equals(op, "kind")) {
    return answer(runtime, "linux");
  }
  if (equals(op, "root")) {
    return path(runtime, body);
  }
  if (equals(op, "local")) {
    if (job->thread) {
      return zx_utf8(runtime, failed);
    }
    if (!token(field(runtime, body, "schema"), job->schema, sizeof job->schema) ||
        !token(field(runtime, body, "attribute"), job->attribute,
               sizeof job->attribute) ||
        !token(field(runtime, body, "scope"), job->scope, sizeof job->scope)) {
      return zx_utf8(runtime, failed);
    }
    ZxValue raw = field(runtime, body, "label");
    if (raw.type != ZX_STRING || raw.heap->length > sizeof job->label) {
      return zx_utf8(runtime, failed);
    }
    size_t length;
    char *label = zx_to_utf8_bytes(runtime, raw, &length);
    int valid = length < sizeof job->label && !memchr(label, 0, length);
    if (valid) {
      memcpy(job->label, label, length + 1);
    }
    free(label);
    if (!valid) {
      return zx_utf8(runtime, failed);
    }
    job->create = zx_truth(field(runtime, body, "create"));
    job->thread = g_thread_new("device-secret", get_secret, job);
    return zx_utf8(runtime, working);
  }
  if (equals(op, "local-poll")) {
    if (!job->thread) {
      return zx_utf8(runtime, failed);
    }
    g_mutex_lock(&job->lock);
    int finished = job->finished;
    g_mutex_unlock(&job->lock);
    if (!finished) {
      return zx_utf8(runtime, working);
    }
    ZxValue response =
        job->problem ? zx_utf8(runtime, job->problem) : answer(runtime, job->value);
    finish(job);
    return response;
  }
  if (equals(op, "status")) {
    return credential_request(runtime, credential, body, CREDENTIAL_STATUS);
  }
  if (equals(op, "save")) {
    return credential_request(runtime, credential, body, CREDENTIAL_SAVE);
  }
  if (equals(op, "unlock")) {
    return credential_request(runtime, credential, body, CREDENTIAL_UNLOCK);
  }
  if (equals(op, "forget")) {
    return credential_request(runtime, credential, body, CREDENTIAL_FORGET);
  }
  if (equals(op, "poll")) {
    return credential_poll(runtime, credential);
  }
  if (equals(op, "cancel")) {
    credential_finish(credential);
    return zx_utf8(runtime, "{\"state\":\"done\"}");
  }
  return zx_utf8(runtime, unavailable);
}

static void dispose(void *state) {
  DeviceSecrets *secrets = state;
  finish(&secrets->local);
  credential_finish(&secrets->credential);
  g_object_unref(secrets->local.cancellable);
  g_object_unref(secrets->credential.cancellable);
  g_mutex_clear(&secrets->local.lock);
  g_mutex_clear(&secrets->credential.lock);
  g_free(secrets);
}

void zx_device_secret_prepare(ZxRuntime *runtime, void *platform) {
  (void)platform;
  DeviceSecrets *secrets = g_new0(DeviceSecrets, 1);
  secrets->local.cancellable = g_cancellable_new();
  secrets->credential.cancellable = g_cancellable_new();
  g_mutex_init(&secrets->local.lock);
  g_mutex_init(&secrets->credential.lock);
  zx_register_service(runtime, "device-secret", call, secrets, dispose);
}
#endif
