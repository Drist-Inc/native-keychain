package io.github.interceo.nativekeychain;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Optional read/remove helper for QtKeychain-compatible AndroidKeyStore records
 * (magic 0x514b4341 "QKCA", RSA-wrapped AES key + AES-GCM ciphertext).
 */
public final class NativeKeychainLegacy {
    private static final int QKCA_MAGIC = 0x514b4341;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BYTES = 16;

    private NativeKeychainLegacy() {}

    private static KeyStore openStore() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    public static byte[] read(String service, String key, byte[] record) {
        if (service == null || service.isEmpty() || key == null || key.isEmpty() || record == null) {
            return null;
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(record);
            if (input.remaining() < 8 || input.getInt() != QKCA_MAGIC) {
                return null;
            }
            int wrappedSize = input.getInt();
            if (wrappedSize <= 0 || wrappedSize > input.remaining() - GCM_IV_BYTES - GCM_TAG_BYTES) {
                return null;
            }
            Cipher unwrap = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            unwrap.init(Cipher.DECRYPT_MODE, openStore().getKey(service + "/" + key, null));
            byte[] secret = unwrap.doFinal(record, input.position(), wrappedSize);
            try {
                Cipher payload = Cipher.getInstance("AES/GCM/NoPadding");
                int ivOffset = input.position() + wrappedSize;
                payload.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(secret, "AES"),
                    new GCMParameterSpec(GCM_TAG_BYTES * 8, record, ivOffset, GCM_IV_BYTES)
                );
                return payload.doFinal(
                    record,
                    ivOffset + GCM_IV_BYTES,
                    record.length - ivOffset - GCM_IV_BYTES
                );
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    public static boolean remove(String service, String key) {
        if (service == null || service.isEmpty() || key == null || key.isEmpty()) {
            return false;
        }
        try {
            openStore().deleteEntry(service + "/" + key);
            return true;
        } catch (GeneralSecurityException | IOException e) {
            return false;
        }
    }
}
