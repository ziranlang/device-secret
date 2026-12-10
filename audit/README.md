# Device secret source review

The review covers Linux Secret Service lookup and creation, Android Keystore
and credential confirmation, the browser provider, and the service and package
descriptors. The machine-readable report records the source fingerprints and
findings. Werkzeug's host calls were checked to identify where the application
chooses aliases, paths, and which guest may request credential actions.

On Linux the service uses libsecret and lets the desktop keyring manage item
protection. Key creation uses 32 bytes from OpenSSL and serializes callers
using a user-owned runtime lock file. The request chooses the schema and
lookup attributes. The host must supply these values itself. The lock
coordinates cooperating callers and the desktop Secret Service governs
access to items in the login session. [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest-single/)

Android keeps local wrapping and credential-confirmed access in separate
aliases. The provider checks the user-authentication requirement when it
reuses an alias. Credential save and unlock go through the system prompt and
the Keystore enforces a 15-second authentication window for newly generated
credential keys. The stored envelope uses AES-GCM with a 12-byte provider IV
and 128-bit tag. Its readback check compares the file with the submitted
ciphertext after the atomic write. Hardware enforcement and key size depend
on the device provider. [Android Keystore key metadata](https://developer.android.com/reference/android/security/keystore/KeyInfo),
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

The service exposes secrets as strings to trusted callers. Native and Java
arrays are cleared on release where practical. Copies held in Java strings,
serialized replies, and the Tao runtime remain subject to their respective
memory lifetimes. The browser service identifies the platform and returns an
unavailable status for OS credential operations.

A private Linux Secret Service check covered creation, lookup and key
continuity. A private Android emulator check covered creating the local wrapped
key. Credential-confirmed save and unlock, cross-mode alias rejection, and
hardware-backed key behavior remain unverified in those integration checks.

The Android host dependency follow-up reviewed `5fa9ec2`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The SDK follow-up reviewed `768eac0`. Traced the new five-line typed ZX
entry through the Host service binding to the existing device-secret
provider. The entry selects the same named provider and leaves key
operations and storage in that provider.

The Linux credential follow-up reviewed `b51953d`. Credential jobs use the
fixed `org.ziran.DeviceCredential` schema and the caller's validated alias and
file as lookup attributes. The file is an attribute on Linux. Status searches
without loading the password. Save, unlock and forget use a cancellable worker,
and polling consumes a completed result once. Polling and teardown join the
worker before clearing its buffer. The returned Tao string keeps its usual
runtime lifetime.

Save writes to the default keyring. Status and forget search all collections
and forget can delete multiple matches. A failure or cancellation may follow
a committed storage operation. The application controls who may use the
alias and file, and the keyring controls unlock prompts.
[libsecret search](https://gnome.pages.gitlab.gnome.org/libsecret/method.Service.search_sync.html)

A private Secret Service check used two current Tao runtimes. It verified
empty status, save, presence, UTF-8 unlock, single-use polling, invalid file
rejection and forget. It used one unlocked test keyring. Prompt behavior,
multiple collections and interrupted writes remain open.

The manifest follow-up at `ea00e77b2e67` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.
