package com.ziran.modules;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.util.AtomicFile;
import com.ziran.app.ResultActivity;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

public final class DeviceSecrets {
    private static final String DONE = "{\"state\":\"done\"}";
    private static final String ERROR = "{\"state\":\"error\"}";
    private static final String MISSING = "{\"state\":\"missing\"}";
    private static final String PENDING = "{\"state\":\"pending\"}";
    private static final int KEEP_AUTH_SECONDS = 15;
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private final Context context;
    private final AtomicReference<Activity> window;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private Credential pending;
    private boolean closed;

    private static final class Credential {
        final String alias;
        final File file;
        final boolean save;
        final byte[] secret;
        String reply;

        Credential(String alias, File file, boolean save, byte[] secret) {
            this.alias = alias;
            this.file = file;
            this.save = save;
            this.secret = secret;
        }
    }

    public DeviceSecrets(Context context, AtomicReference<Activity> window) {
        this.context = context;
        this.window = window;
    }

    private static String hex(byte[] bytes) {
        char[] encoded = new char[2 * bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            encoded[2 * i] = HEX[(bytes[i] & 255) >>> 4];
            encoded[2 * i + 1] = HEX[bytes[i] & 15];
        }
        String result = new String(encoded);
        Arrays.fill(encoded, '\0');
        return result;
    }

    private static byte[] unhex(byte[] text) {
        if ((text.length & 1) != 0)
            throw new IllegalArgumentException();
        byte[] raw = new byte[text.length / 2];
        for (int i = 0; i < raw.length; i++) {
            int high = digit(text[i * 2]);
            int low = digit(text[i * 2 + 1]);
            if (high < 0 || low < 0) {
                Arrays.fill(raw, (byte) 0);
                throw new IllegalArgumentException();
            }
            raw[i] = (byte) ((high << 4) | low);
        }
        return raw;
    }

    private static int digit(byte value) {
        if (value >= '0' && value <= '9')
            return value - '0';
        if (value >= 'a' && value <= 'f')
            return value - 'a' + 10;
        return -1;
    }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private static SecretKey key(String alias, boolean create, boolean authenticated)
        throws Exception {
        SecretKey old = (SecretKey) store().getKey(alias, null);
        if (old != null) {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            KeyInfo policy = (KeyInfo) factory.getKeySpec(old, KeyInfo.class);
            if (policy.isUserAuthenticationRequired() != authenticated)
                throw new IllegalArgumentException();
            return old;
        }
        if (!create)
            return null;
        KeyGenParameterSpec.Builder spec =
            new KeyGenParameterSpec
                .Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);
        if (authenticated) {
            spec.setUserAuthenticationRequired(true);
            spec.setUserAuthenticationValidityDurationSeconds(KEEP_AUTH_SECONDS);
        }
        KeyGenerator generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(spec.build());
        return generator.generateKey();
    }

    private File file(JSONObject data) throws Exception {
        String name = data.getString("file");
        if (!name.matches("\\.[A-Za-z0-9][A-Za-z0-9-]{0,55}"))
            throw new IllegalArgumentException();
        File directory = context.getFilesDir().getCanonicalFile();
        File file = new File(directory, name);
        if (!file.equals(file.getCanonicalFile()))
            throw new IllegalArgumentException();
        return file;
    }

    private static String alias(JSONObject request) throws Exception {
        String name = request.getString("alias");
        if (!name.matches("[A-Za-z0-9_-]{1,72}"))
            throw new IllegalArgumentException();
        return name;
    }

    private static byte[] open(SecretKey key, File path, int maximum) throws Exception {
        if (key == null)
            throw new IllegalArgumentException();
        byte[] text = new byte[2 * (28 + maximum) + 1];
        byte[] sealed = null;
        try (FileInputStream stream = new AtomicFile(path).openRead()) {
            int used = 0;
            while (used < text.length) {
                int count = stream.read(text, used, text.length - used);
                if (count < 0)
                    break;
                used += count;
            }
            if (used < 56 || used == text.length)
                throw new IllegalArgumentException();
            byte[] encoded = Arrays.copyOf(text, used);
            try {
                sealed = unhex(encoded);
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 0, 12));
            return cipher.doFinal(sealed, 12, sealed.length - 12);
        } finally {
            Arrays.fill(text, (byte) 0);
            if (sealed != null)
                Arrays.fill(sealed, (byte) 0);
        }
    }

    private static void seal(SecretKey key, File path, byte[] value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        if (iv.length != 12)
            throw new IllegalArgumentException();
        byte[] ciphertext = cipher.doFinal(value);
        byte[] sealed = new byte[iv.length + ciphertext.length];
        byte[] encoded = null;
        AtomicFile storage = new AtomicFile(path);
        FileOutputStream output = null;
        try {
            System.arraycopy(iv, 0, sealed, 0, iv.length);
            System.arraycopy(ciphertext, 0, sealed, iv.length, ciphertext.length);
            encoded = hex(sealed).getBytes(StandardCharsets.US_ASCII);
            output = storage.startWrite();
            Os.fchmod(output.getFD(), 0600);
            output.write(encoded);
            storage.finishWrite(output);
            output = null;
            try (BufferedInputStream written =
                     new BufferedInputStream(storage.openRead())) {
                for (byte expected : encoded) {
                    if (written.read() != expected)
                        throw new IllegalStateException();
                }
                if (written.read() != -1)
                    throw new IllegalStateException();
            }
        } catch (Exception failure) {
            if (output != null)
                storage.failWrite(output);
            throw failure;
        } finally {
            Arrays.fill(ciphertext, (byte) 0);
            Arrays.fill(sealed, (byte) 0);
            if (encoded != null)
                Arrays.fill(encoded, (byte) 0);
        }
    }

    private KeyguardManager keyguard() {
        return (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
    }

    private boolean available() {
        KeyguardManager guard = keyguard();
        return Build.VERSION.SDK_INT >= 23 && guard != null && guard.isDeviceSecure();
    }

    private static String result(String value) throws Exception {
        return new JSONObject().put("state", "done").put("value", value).toString();
    }

    private String local(JSONObject request) throws Exception {
        if (Build.VERSION.SDK_INT < 23)
            return ERROR;
        final String alias = alias(request);
        final File file = file(request);
        byte[] data;
        if (file.exists()) {
            data = open(key(alias, false, false), file, 32);
        } else if (request.optBoolean("create", false)) {
            data = new byte[32];
            new SecureRandom().nextBytes(data);
            try {
                seal(key(alias, true, false), file, data);
            } catch (Exception failure) {
                Arrays.fill(data, (byte) 0);
                throw failure;
            }
        } else {
            return MISSING;
        }
        try {
            return data.length == 32 ? result(hex(data)) : ERROR;
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    private synchronized void complete(Credential job, int code) {
        if (pending != job || closed || job.reply != null)
            return;
        byte[] clear = null;
        try {
            if (code != Activity.RESULT_OK) {
                job.reply = ERROR;
                return;
            }
            SecretKey key = key(job.alias, job.save, true);
            if (job.save) {
                seal(key, job.file, job.secret);
                job.reply = DONE;
            } else {
                clear = open(key, job.file, 1023);
                String value = StandardCharsets.UTF_8.newDecoder()
                                   .decode(ByteBuffer.wrap(clear))
                                   .toString();
                job.reply = result(value);
            }
        } catch (Exception failure) {
            job.reply = ERROR;
        } finally {
            if (clear != null)
                Arrays.fill(clear, (byte) 0);
            Arrays.fill(job.secret, (byte) 0);
        }
    }

    private synchronized void prompt(Credential job, String title, String reason) {
        if (closed || pending != job)
            return;
        Activity host = window.get();
        KeyguardManager guard = keyguard();
        if (!(host instanceof ResultActivity) || guard == null) {
            complete(job, Activity.RESULT_CANCELED);
            return;
        }
        ResultActivity activity = (ResultActivity) host;
        int id = 0;
        try {
            Intent confirmation =
                guard.createConfirmDeviceCredentialIntent(title, reason);
            if (confirmation == null)
                throw new IllegalStateException();
            if (job.save && key(job.alias, true, true) == null)
                throw new IllegalStateException();
            id = activity.registerResult((code, data) -> complete(job, code));
            activity.startActivityForResult(confirmation, id);
        } catch (Exception failure) {
            if (id != 0)
                activity.removeResult(id);
            complete(job, Activity.RESULT_CANCELED);
        }
    }

    public synchronized String call(String input) {
        if (closed || input == null || input.length() > 8500)
            return ERROR;
        try {
            JSONObject data = new JSONObject(input);
            String op = data.getString("op");
            if (op.equals("kind"))
                return result("android");
            if (op.equals("local"))
                return local(data);
            if (op.equals("poll")) {
                if (pending == null)
                    return ERROR;
                if (pending.reply == null)
                    return PENDING;
                String response = pending.reply;
                cancel();
                return response;
            }
            if (op.equals("cancel")) {
                cancel();
                return DONE;
            }
            File file = file(data);
            String alias = alias(data);
            if (op.equals("status")) {
                return new JSONObject()
                    .put("state", "done")
                    .put("available", available())
                    .put("saved", file.length() > 0)
                    .toString();
            }
            if (op.equals("forget")) {
                cancel();
                store().deleteEntry(alias);
                new AtomicFile(file).delete();
                return file.exists() ? ERROR : DONE;
            }
            boolean saving = op.equals("save");
            if ((!saving && !op.equals("unlock")) || pending != null || !available()
                || (!saving && !file.isFile()))
                return ERROR;
            String title = data.getString("title"), reason = data.getString("reason");
            String value = saving ? data.getString("value") : "";
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            if ((saving && bytes.length == 0) || bytes.length >= 1024
                || value.indexOf('\0') >= 0) {
                Arrays.fill(bytes, (byte) 0);
                return ERROR;
            }
            Credential job = new Credential(alias, file, saving, bytes);
            pending = job;
            if (!ui.post(() -> prompt(job, title, reason))) {
                cancel();
                return ERROR;
            }
            ui.postDelayed(() -> complete(job, Activity.RESULT_CANCELED), 60000);
            return PENDING;
        } catch (Exception failure) {
            return ERROR;
        }
    }

    private void cancel() {
        if (pending != null) {
            Arrays.fill(pending.secret, (byte) 0);
            pending.reply = null;
            pending = null;
        }
    }

    public synchronized void close() {
        closed = true;
        cancel();
    }
}
