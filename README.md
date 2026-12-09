# Tao device secrets

The `device-secret` host service gives an application access to its OS keyring
and, on Android, its screen-lock credential prompt. Werkzeug selects its existing
schema, aliases and file names when calling this module.

Requests and replies are JSON strings. A reply has a `state` and may include a
`value`. Consumers poll operations that return `pending` and consume the
result once. Keep secret values in process memory and discard them after use.

| Operation | Platform | Input and result |
| --- | --- | --- |
| `kind` | Linux, Android, web | Returns `linux`, `android`, or `web` in `value`. |
| `root` | Linux | Resolves the named `override` environment variable or XDG data subdirectory `directory`. |
| `local` | Linux | Looks up a 32-byte key by `schema`, `attribute` and `scope`. Set `create` and give a `label` to store a missing key. |
| `local-poll` | Linux | Returns the completed local key in hexadecimal, `missing`, or an error. |
| `local` | Android | Looks up a 32-byte key wrapped by `alias` in a private `file`. Set `create` to store a missing key. Returns the key in hexadecimal. |
| `status` | Android | Takes `alias` and `file`, reports `available` and `saved`. |
| `save`, `unlock` | Android | Takes `alias`, `file`, prompt `title` and `reason`. `save` also takes a UTF-8 `value`. Both require successful device authentication. |
| `poll`, `cancel` | Android | Gets or cancels the current credential request. Unlock returns the stored UTF-8 value. |
| `forget` | Android | Removes the private credential `file`. |

The Linux provider requires Secret Service and libcrypto. Android uses a
separate AES-GCM key for authenticated credentials and for local key wrapping.
The Android files contain the hexadecimal nonce, ciphertext and GCM tag and
retain mode 0600. The web host reports that OS credential storage is unavailable.
